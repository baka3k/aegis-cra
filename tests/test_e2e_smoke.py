"""End-to-end offline smoke tests chaining schemas, normalizer, roe_guard, and skills (P09)."""

import datetime as dt
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cra_graphrag_mcp
from security_suite import normalizer, roe_guard


def test_e2e_normalizer_dedup_and_schema(tmp_path: Path) -> None:
    vuln_db = tmp_path / "vuln-db"
    (vuln_db / "db").mkdir(parents=True)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    (vuln_db / "db" / "metadata.json").write_text(json.dumps({"UpdatedAt": now_iso}), encoding="utf-8")

    s1 = tmp_path / "semgrep.sarif"
    s2 = tmp_path / "codeql.sarif"
    out_path = tmp_path / "enriched.sarif"
    s1.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "semgrep"}},
                        "results": [
                            {
                                "ruleId": "sqli-1",
                                "message": {"text": "CWE-89 token=SECRET_SHOULD_REDACT"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "api.py"}, "region": {"startLine": 42, "startColumn": 1}}}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    s2.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "codeql"}},
                        "results": [
                            {
                                "ruleId": "py/sql-injection",
                                "message": {"text": "CWE-89 query concatenation"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "api.py"}, "region": {"startLine": 42, "startColumn": 1}}}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    # CLI run against unreachable MCP port (verifies fail-closed mcp_offline=true + schema validity)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "security_suite.normalizer",
            "--input",
            str(s1),
            str(s2),
            "--output",
            str(out_path),
            "--env",
            "local",
            "--surface",
            "web-api",
            "--surface-mode",
            "code_security",
            "--mcp-url",
            "http://127.0.0.1:1/mcp",
            "--vuln-db-dir",
            str(vuln_db),
            "--timeout",
            "0.2",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    raw_out = out_path.read_text(encoding="utf-8")
    assert "SECRET_SHOULD_REDACT" not in raw_out
    data = json.loads(raw_out)
    results = data["runs"][0]["results"]
    assert len(results) == 1
    ext = results[0]["properties"]["cra_security"]
    assert set(ext["detected_by"]) == {"semgrep", "codeql"}
    assert ext["kb_snapshot"]["mcp_offline"] is True
    schema = json.loads((ROOT / "schemas" / "cra_security_sarif.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(ext)


def test_e2e_roe_guard_loopback_proxy_audit_and_replay(tmp_path: Path) -> None:
    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen unavailable on host")

    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    pub = key.with_suffix(".pub").read_text(encoding="utf-8").strip()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f"lead@test {pub}\n", encoding="utf-8")

    manifest_path = tmp_path / "roe.yaml"
    sig_path = tmp_path / "roe.yaml.sig"
    manifest = {
        "env": "production",
        "approver": "lead@test",
        "target_allowlist": ["app.example.com"],
        "excluded_paths": ["/admin"],
        "allowed_http_methods": ["GET", "HEAD", "OPTIONS"],
        "max_rps": 5,
        "blocked_payload_classes": [
            "time_based_sleep",
            "state_changing_write",
            "brute_force",
            "file_upload",
            "oob_ssrf",
            "dos_fuzz",
        ],
        "expiry_timestamp": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=12)).isoformat(),
        "signature_path": str(sig_path),
    }
    manifest_path.write_bytes(yaml.safe_dump(manifest).encode("utf-8"))
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "cra-roe", str(manifest_path)], check=True)

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "security_suite.roe_guard",
            "verify",
            "--manifest",
            str(manifest_path),
            "--allowed-signers",
            str(allowed),
            "--namespace",
            "cra-roe",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["verified"] is True

    # Verify check-cmd blocks nmap on production
    chk = subprocess.run(
        [
            sys.executable,
            "-m",
            "security_suite.roe_guard",
            "check-cmd",
            "--manifest",
            str(manifest_path),
            "--allowed-signers",
            str(allowed),
            "--namespace",
            "cra-roe",
            "--tool",
            "nmap",
            "--",
            "-sV",
            "app.example.com",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert chk.returncode == 4

    # Verify audit + replay output validate against SARIF schema
    verified_manifest, roe_ref = roe_guard.verify_roe_manifest(manifest_path, allowed, "cra-roe")
    audit_log = tmp_path / "roe_audit.jsonl"
    replay_out = tmp_path / "staging_replay.sarif"
    store = roe_guard.AuditAndReplayStore(audit_log, replay_out, roe_ref, "production", "web-api")
    policy = roe_guard.ROEPolicy(verified_manifest, roe_ref, store)
    st, reason, _ = policy.evaluate_request("POST", "http://app.example.com/api", {"Authorization": "Bearer X"})
    assert st == 403 and reason == "disallowed_http_method"
    store.log_event({"action": "blocked", "status": st, "reason": reason, "headers": roe_guard.redact_headers({"Authorization": "Bearer X"})})
    store.append_replay(reason, "POST", "http://app.example.com/api")
    assert "Bearer X" not in audit_log.read_text(encoding="utf-8")
    sarif = json.loads(replay_out.read_text(encoding="utf-8"))
    schema = json.loads((ROOT / "schemas" / "cra_security_sarif.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(sarif["runs"][0]["results"][0]["properties"]["cra_security"])


def test_e2e_skill_playbook_and_meta_contract() -> None:
    for rel in (
        "skills/code-security-agent/SKILL.md",
        "skills/pentest-agent/SKILL.md",
        "skills/cra-compliance-agent/SKILL.md",
        "skills/cra-compliance-agent/evidence-checklist.md",
        "skills/shared/surfaces/web-api.md",
        "skills/shared/surfaces/mobile.md",
        "skills/shared/surfaces/firmware-iot.md",
        "skills/shared/surfaces/cloud-iac.md",
        "skills/shared/surfaces/cicd-supply-chain.md",
        "skills/shared/surfaces/network-ot.md",
        "skills/shared/surfaces/binary-dynamic.md",
        "tests/benchmarks/README.md",
    ):
        p = ROOT / rel
        assert p.exists() and p.stat().st_size > 100, f"Missing or empty: {rel}"

    for restricted in ("skills/shared/surfaces/network-ot.md", "skills/shared/surfaces/binary-dynamic.md"):
        text = (ROOT / restricted).read_text(encoding="utf-8").lower()
        assert "staging" in text and "isolated lab" in text, f"Missing lab/staging restriction in {restricted}"

    checklist_text = (ROOT / "skills/cra-compliance-agent/evidence-checklist.md").read_text(encoding="utf-8")
    assert "Manual Review" in checklist_text

    # Verify graph_stats_meta keys exist in cra_graphrag_mcp source
    mcp_src = (ROOT / "cra_graphrag_mcp.py").read_text(encoding="utf-8")
    for key in ("dataset_timestamp", "last_ingested_at", "frameworks_updated_at", "ingest_status", "cve_mode", "cwe_fallback_used", "source_versions"):
        assert key in mcp_src
