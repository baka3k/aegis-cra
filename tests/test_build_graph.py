"""Unit tests for build_graph.py and ingest_graph_rag.py (P02)."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build_graph
import ingest_graph_rag


def test_select_latest_cve_zip_and_fail_fast(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        build_graph.select_latest_cve_zip(tmp_path, "delta")

    z1 = tmp_path / "2026-12-01_delta_CVEs_at_0400Z.zip"
    z2 = tmp_path / "2026-12-30_delta_CVEs_at_0400Z.zip"
    z1.write_bytes(b"")
    z2.write_bytes(b"")
    assert build_graph.select_latest_cve_zip(tmp_path, "delta") == z2

    z_full = tmp_path / "2026-12-29_all_CVEs_at_midnight.zip"
    z_full.write_bytes(b"")
    assert build_graph.select_latest_cve_zip(tmp_path, "full_hw_only") == z_full


def test_parse_containers_adp_merges_cvss_cwe_kev() -> None:
    raw = {
        "cveMetadata": {"cveId": "CVE-2026-9999", "state": "PUBLISHED", "datePublished": "2026-12-01T00:00:00Z"},
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": "CNA description preserved"}],
                "affected": [{"vendor": "Acme", "product": "RouterOS", "versions": [{"version": "1.0", "status": "affected"}]}],
                "references": [{"url": "https://example.com/cna"}],
            },
            "adp": [
                {
                    "problemTypes": [{"descriptions": [{"cweId": "CWE-79", "description": "XSS"}]}],
                    "metrics": [
                        {"cvssV3_1": {"baseScore": 8.8, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}},
                        {"other": {"type": "kev", "content": {"id": "CVE-2026-9999"}}},
                    ],
                    "references": [{"url": "https://example.com/adp"}],
                }
            ],
        },
    }
    parsed = build_graph.parse_cve_record(raw, {"CWE-1194"})
    assert parsed is not None
    assert parsed["description"] == "CNA description preserved"
    assert parsed["cvss_score"] == 8.8
    assert parsed["severity"] == "HIGH"
    assert parsed["is_kev"] is True
    assert parsed["cwe_ids"] == ["CWE-79"]
    assert "https://example.com/cna" in parsed["references"]
    assert "https://example.com/adp" in parsed["references"]


def test_truncate_caps_preserve_up_to_limits() -> None:
    affected = [
        {
            "vendor": f"v{i}",
            "product": f"p{i}",
            "versions": [{"version": f"1.{j}", "status": "affected"} for j in range(25)],
        }
        for i in range(120)
    ]
    refs = [{"url": f"https://example.com/{i}"} for i in range(30)]
    raw = {
        "cveMetadata": {"cveId": "CVE-2026-1234", "state": "PUBLISHED"},
        "containers": {"cna": {"affected": affected, "references": refs}},
    }
    parsed = build_graph.parse_cve_record(raw, set())
    assert parsed is not None
    assert len(parsed["affected"]) == build_graph.MAX_AFFECTED
    assert len(parsed["affected_versions"]) == build_graph.MAX_AFFECTED_VERSIONS
    assert len(parsed["references"]) == build_graph.MAX_REFERENCES


def test_cwe_merge_preserves_hw_view_and_loads_guides(tmp_path: Path) -> None:
    cwe_dir = tmp_path / "hardware" / "cwe"
    cwe_dir.mkdir(parents=True)
    cwe_dir.joinpath("cwec_latest.xml").write_text(
        """<?xml version="1.0"?>
        <Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7">
          <Weaknesses>
            <Weakness ID="1200" Name="Weak Security" Abstraction="Base" Status="Stable">
              <Description>Full catalog description</Description>
            </Weakness>
          </Weaknesses>
        </Weakness_Catalog>""",
        encoding="utf-8",
    )
    cs_dir = tmp_path / "owasp" / "CheatSheetSeries" / "cheatsheets"
    cs_dir.mkdir(parents=True)
    cs_dir.joinpath("SQL_Injection_Prevention_Cheat_Sheet.md").write_text("# SQLi Prevention\nUse parameterized queries.\n", encoding="utf-8")

    gb = build_graph.GraphBuilder()
    gb.add_node("CWE-1200", "CWE", ref_id="CWE-1200", in_hw_view=True, domain="Hardware", stub=True)
    fallback = gb.load_cwe_catalog(cwe_dir)
    assert fallback is False
    node = gb.nodes["CWE-1200"]
    assert node["in_hw_view"] is True
    assert node["description"] == "Full catalog description"
    assert "stub" not in node

    count = gb.load_guidance_docs(tmp_path)
    assert count == 1
    assert "cheatsheet:sql-injection-prevention-cheat-sheet" in gb.nodes


def test_cwe_xml_corrupt_sets_fallback(tmp_path: Path) -> None:
    cwe_dir = tmp_path / "hardware" / "cwe"
    cwe_dir.mkdir(parents=True)
    cwe_dir.joinpath("cwec_latest.xml").write_text("<broken><xml", encoding="utf-8")
    gb = build_graph.GraphBuilder()
    assert gb.load_cwe_catalog(cwe_dir) is True


def test_load_cwe_hardware_returns_set() -> None:
    gb = build_graph.GraphBuilder()
    hw_cwes = gb.load_cwe_hardware()
    assert isinstance(hw_cwes, set)
    assert len(hw_cwes) > 0
    assert all(cid.startswith("CWE-") for cid in hw_cwes)


def test_ingest_defaults_skip_cve_embed_and_writes_meta(tmp_path: Path) -> None:
    assert ingest_graph_rag.resolve_skip_cve_embed(embed_cves=False, skip_cve_embed_alias=False) is True
    assert ingest_graph_rag.resolve_skip_cve_embed(embed_cves=False, skip_cve_embed_alias=True) is True
    assert ingest_graph_rag.resolve_skip_cve_embed(embed_cves=True, skip_cve_embed_alias=False) is False

    stats_file = tmp_path / "stats.json"
    stats_file.write_text(json.dumps({"dataset_timestamp": "2026-12-30T00:00:00+00:00", "cve_mode": "delta"}), encoding="utf-8")
    loaded = ingest_graph_rag.load_stats(stats_file)
    meta_ip = ingest_graph_rag.build_dataset_meta(loaded, "in_progress")
    assert meta_ip["ingest_status"] == "in_progress"
    assert meta_ip["last_ingested_at"] is None
    meta_done = ingest_graph_rag.build_dataset_meta(loaded, "complete")
    assert meta_done["ingest_status"] == "complete"
    assert meta_done["last_ingested_at"] is not None
    assert meta_done["cwe_fallback_used"] is False
