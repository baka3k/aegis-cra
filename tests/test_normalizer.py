"""Unit tests for security_suite/normalizer.py (P05 + P04 AC-1/AC-2)."""

import datetime as dt
import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from security_suite import normalizer


class FakeMCP:
    def __init__(self, stats=None, entities=None, traces=None, offline=False):
        self._stats = stats
        self._entities = entities or {}
        self._traces = traces or {}
        self.is_offline = offline

    def graph_stats(self):
        return self._stats

    def get_entity(self, node_id):
        return self._entities.get(node_id)

    def trace_compliance(self, query_or_id, max_hops=2):
        return self._traces.get(query_or_id)


def _sarif_doc(tool_name: str, rule_id: str, uri: str, line: int, msg: str, props=None) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool_name}},
                "results": [
                    {
                        "ruleId": rule_id,
                        "message": {"text": msg},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": line, "startColumn": 1},
                                }
                            }
                        ],
                        "properties": props or {},
                    }
                ],
            }
        ],
    }


def _write_fresh_vuln_db(tmp_path: Path, age_hours: int = 1) -> Path:
    db_dir = tmp_path / "vuln-db" / "db"
    db_dir.mkdir(parents=True)
    ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=age_hours)).isoformat()
    db_dir.joinpath("metadata.json").write_text(json.dumps({"UpdatedAt": ts}), encoding="utf-8")
    return tmp_path / "vuln-db"


def test_cross_tool_dedup_via_finding_key(tmp_path: Path) -> None:
    vuln_db = _write_fresh_vuln_db(tmp_path, age_hours=1)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    mcp = FakeMCP(stats={"ingest_status": "complete", "frameworks_updated_at": now_iso})
    d1 = _sarif_doc("semgrep", "python.sql.sqli", "app/db.py", 10, "CWE-89 SQL injection")
    d2 = _sarif_doc("codeql", "py/sql-injection", "app/db.py", 10, "Possible CWE-89 query")
    out, _ = normalizer.enrich_sarif([d1, d2], "local", "web-api", "code_security", vuln_db, mcp)
    results = out["runs"][0]["results"]
    assert len(results) == 1
    assert set(results[0]["properties"]["cra_security"]["detected_by"]) == {"semgrep", "codeql"}


def test_three_tier_join_fallback_and_unmapped_cve(tmp_path: Path) -> None:
    vuln_db = _write_fresh_vuln_db(tmp_path, age_hours=1)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    mcp = FakeMCP(
        stats={"ingest_status": "complete", "frameworks_updated_at": now_iso},
        entities={},  # CVE absent from FalkorDB
        traces={
            "CWE-79": {
                "paths": [
                    {
                        "nodes": [
                            {"domain": "CRA", "ref_id": "1.1.2.f", "label": "Requirement"},
                            {"domain": "OWASP", "ref_id": "V1.2.4", "label": "ASVSRequirement"},
                        ],
                        "rels": [{"type": "BRIDGES_TO", "rationale": "curated_domain_bridge"}],
                    }
                ]
            }
        },
    )
    d_fallback = _sarif_doc("trivy", "CVE-2026-1111", "app/web.py", 5, "CVE-2026-1111 CWE-79 XSS")
    d_unmapped = _sarif_doc("osv-scanner", "CVE-2026-2222", "app/lib.py", 9, "CVE-2026-2222 unknown flaw")
    out, _ = normalizer.enrich_sarif([d_fallback, d_unmapped], "ci", "web-api", "code_security", vuln_db, mcp)
    by_cve = {r["properties"]["cra_security"]["cve_ids"][0]: r["properties"]["cra_security"] for r in out["runs"][0]["results"]}
    assert by_cve["CVE-2026-1111"]["cra_mappings"][0]["mapping_source"] == "cwe_fallback"
    assert "V1.2.4" in by_cve["CVE-2026-1111"]["remediation_ref"]
    assert by_cve["CVE-2026-2222"]["cra_mappings"][0]["mapping_source"] == "unmapped_cve"
    assert by_cve["CVE-2026-2222"]["status"] == "manual_review"


def test_split_freshness_and_fail_on_stale_exit_code(tmp_path: Path) -> None:
    vuln_db = _write_fresh_vuln_db(tmp_path, age_hours=72)  # >48h stale
    fresh_fw = dt.datetime.now(dt.timezone.utc).isoformat()
    mcp = FakeMCP(stats={"ingest_status": "complete", "frameworks_updated_at": fresh_fw})
    d = _sarif_doc("semgrep", "r1", "a.py", 1, "CWE-20")
    _, kb = normalizer.enrich_sarif([d], "local", "web-api", "code_security", vuln_db, mcp)
    assert kb["vuln_db_stale"] is True
    assert kb["frameworks_stale"] is False
    assert kb["mcp_offline"] is False


def test_secret_redaction_and_sarif_schema_validity(tmp_path: Path) -> None:
    vuln_db = _write_fresh_vuln_db(tmp_path, age_hours=1)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    mcp = FakeMCP(stats={"ingest_status": "complete", "frameworks_updated_at": now_iso})
    secret_msg = "Found AKIAIOSFODNN7EXAMPLE and api_key=supersecret123 https://x.test/a?token=myjwt"
    d = _sarif_doc("gitleaks", "aws-access-token", "cfg.py", 2, secret_msg)
    out, _ = normalizer.enrich_sarif([d], "local", "web-api", "code_security", vuln_db, mcp)
    serialized = json.dumps(out)
    assert "AKIAIOSFODNN7EXAMPLE" not in serialized
    assert "supersecret123" not in serialized
    assert "myjwt" not in serialized
    assert "<REDACTED>" in serialized

    ext = out["runs"][0]["results"][0]["properties"]["cra_security"]
    schema = json.loads(normalizer.SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(ext)


def test_schema_rejects_prod_pentest_without_roe_ref(tmp_path: Path) -> None:
    vuln_db = _write_fresh_vuln_db(tmp_path, age_hours=1)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    mcp = FakeMCP(stats={"ingest_status": "complete", "frameworks_updated_at": now_iso})
    d = _sarif_doc("nuclei", "http-test", "app.example.com", 1, "finding")
    with pytest.raises(ValueError, match="Schema validation failed"):
        normalizer.enrich_sarif([d], "production", "web-api", "pentest", vuln_db, mcp, roe_ref=None)


@pytest.mark.parametrize(
    "surface",
    [
        "web-api",
        "mobile",
        "firmware-iot",
        "cloud-iac",
        "cicd-supply-chain",
        "network-ot",
        "binary-dynamic",
    ],
)
def test_enrich_sarif_all_surfaces_valid_schema(tmp_path: Path, surface: str) -> None:
    vuln_db = _write_fresh_vuln_db(tmp_path, age_hours=1)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    mcp = FakeMCP(stats={"ingest_status": "complete", "frameworks_updated_at": now_iso})
    d = _sarif_doc("trivy", "rule-1", "infra/main.tf", 10, "CWE-20")
    out, _ = normalizer.enrich_sarif([d], "local", surface, "code_security", vuln_db, mcp)
    ext = out["runs"][0]["results"][0]["properties"]["cra_security"]
    assert ext["surface"] == surface
    schema = json.loads(normalizer.SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(ext)


def test_schema_rejects_unknown_surface(tmp_path: Path) -> None:
    vuln_db = _write_fresh_vuln_db(tmp_path, age_hours=1)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    mcp = FakeMCP(stats={"ingest_status": "complete", "frameworks_updated_at": now_iso})
    d = _sarif_doc("trivy", "rule-1", "infra/main.tf", 10, "CWE-20")
    with pytest.raises(ValueError, match="Schema validation failed"):
        normalizer.enrich_sarif([d], "local", "unknown-surface", "code_security", vuln_db, mcp)
