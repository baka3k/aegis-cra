from __future__ import annotations

import json
import subprocess
from pathlib import Path

from security_suite.normalizer import enrich_sarif
from security_suite.scan import _build_scanner_cmd, render_markdown_report, run_scanners


def test_build_scanner_cmd_variants(tmp_path: Path) -> None:
    target = tmp_path / "app"
    target.mkdir()
    cache = tmp_path / "cache"
    cache.mkdir()
    out = tmp_path / "out.sarif"

    trivy_cmd = _build_scanner_cmd("trivy", target, out, vuln_db_dir=cache)
    assert trivy_cmd[:4] == ["trivy", "fs", "--format", "sarif"]
    assert "--cache-dir" in trivy_cmd

    gitleaks_cmd = _build_scanner_cmd("gitleaks", target, out)
    assert gitleaks_cmd[:3] == ["gitleaks", "dir", str(target)]
    assert "--report-format" in gitleaks_cmd

    osv_cmd = _build_scanner_cmd("osv-scanner", target, out)
    assert osv_cmd[:3] == ["osv-scanner", "scan", "source"]
    assert "-r" in osv_cmd


def test_run_scanners_skips_missing_and_parses_emitted_sarif(tmp_path: Path) -> None:
    target = tmp_path / "app"
    target.mkdir()
    raw_dir = tmp_path / "raw"

    def fake_which(name: str):
        return "/usr/bin/gitleaks" if name == "gitleaks" else None

    def fake_run(cmd, capture_output, text, timeout, check):
        idx = cmd.index("--report-path") + 1
        Path(cmd[idx]).write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "gitleaks"}},
                            "results": [
                                {
                                    "ruleId": "generic-api-key",
                                    "level": "error",
                                    "message": {"text": "Found secret ghp_1234567890abcdefghijklmnop"},
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "config.py"},
                                                "region": {"startLine": 7},
                                            }
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    files, statuses = run_scanners(
        target,
        raw_dir,
        ["trivy", "gitleaks"],
        which_fn=fake_which,
        run_fn=fake_run,
    )
    assert len(files) == 1
    assert files[0].name == "gitleaks.sarif"
    by_name = {s["scanner"]: s["status"] for s in statuses}
    assert by_name["trivy"] == "skipped"
    assert by_name["gitleaks"] == "ok"


def test_render_markdown_report_redacts_and_summarizes(tmp_path: Path) -> None:
    raw = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep"}},
                "results": [
                    {
                        "ruleId": "sql-injection",
                        "level": "error",
                        "message": {"text": "CWE-89 token=supersecret123"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/db.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }

    enriched, kb = enrich_sarif(
        [raw],
        env="local",
        surface="web-api",
        surface_mode="code_security",
        vuln_db_dir=tmp_path / "missing-cache",
        mcp_client=None,
    )
    md = render_markdown_report(
        enriched,
        kb,
        [{"scanner": "semgrep", "status": "ok", "detail": "semgrep.sarif"}],
        target=tmp_path / "repo",
        env="local",
        surface="web-api",
        surface_mode="code_security",
        sarif_path=tmp_path / "enriched.sarif",
    )
    assert "# Security Scan Report" in md
    assert "supersecret123" not in md
    assert "<REDACTED>" in md
    assert "`sql-injection`" in md
    assert "`src/db.py:42`" in md
    assert "| `error` | 1 |" in md
