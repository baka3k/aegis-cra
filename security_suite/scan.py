#!/usr/bin/env python3
"""End-to-end code/repo scanner wrapper: source -> SARIF -> normalizer -> report.md."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .normalizer import MCPBridgeClient, _atomic_write_json, enrich_sarif

SUPPORTED_SCANNERS = ("trivy", "gitleaks", "osv-scanner", "semgrep")

_LEVEL_ORDER = {"error": 0, "warning": 1, "note": 2, "none": 3}


def _build_scanner_cmd(
    name: str,
    target: Path,
    out_file: Path,
    vuln_db_dir: Optional[Path] = None,
) -> List[str]:
    if name == "trivy":
        cmd = [
            "trivy",
            "fs",
            "--format",
            "sarif",
            "--output",
            str(out_file),
            "--no-progress",
        ]
        if vuln_db_dir and vuln_db_dir.exists():
            cmd.extend(["--cache-dir", str(vuln_db_dir)])
        cmd.append(str(target))
        return cmd

    if name == "gitleaks":
        return [
            "gitleaks",
            "dir",
            str(target),
            "--report-format",
            "sarif",
            "--report-path",
            str(out_file),
            "--no-banner",
            "--exit-code",
            "0",
        ]

    if name == "osv-scanner":
        cmd = ["osv-scanner", "scan", "source", "--format", "sarif", "--output-file", str(out_file)]
        if target.is_dir():
            cmd.append("-r")
        cmd.append(str(target))
        return cmd

    if name == "semgrep":
        return ["semgrep", "scan", "--sarif", "--output", str(out_file), str(target)]

    raise ValueError(f"Unsupported scanner: {name}")


def run_scanners(
    target: Path,
    raw_dir: Path,
    scanners: List[str],
    vuln_db_dir: Optional[Path] = None,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    run_fn: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    timeout: int = 300,
) -> Tuple[List[Path], List[Dict[str, str]]]:
    """Run available scanners against target and return (sarif_files, scanner_statuses)."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    sarif_files: List[Path] = []
    statuses: List[Dict[str, str]] = []

    for name in scanners:
        if not which_fn(name):
            statuses.append({"scanner": name, "status": "skipped", "detail": "not installed"})
            continue

        out_file = raw_dir / f"{name}.sarif"
        cmd = _build_scanner_cmd(name, target, out_file, vuln_db_dir=vuln_db_dir)
        try:
            proc = run_fn(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except Exception as exc:
            statuses.append({"scanner": name, "status": "error", "detail": str(exc)})
            continue

        # osv-scanner returns 1 when vulnerabilities are found, 128 when no package files exist.
        if name == "osv-scanner" and proc.returncode == 128:
            statuses.append({"scanner": name, "status": "skipped", "detail": "no package manifests found"})
            continue

        ok_codes = {0, 1} if name == "osv-scanner" else {0}
        if proc.returncode not in ok_codes and not out_file.exists():
            detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip().splitlines()[-1][:200]
            statuses.append({"scanner": name, "status": "error", "detail": detail})
            continue

        if out_file.exists() and out_file.stat().st_size > 0:
            sarif_files.append(out_file)
            statuses.append({"scanner": name, "status": "ok", "detail": str(out_file.name)})
        else:
            statuses.append({"scanner": name, "status": "ok", "detail": "no findings file emitted"})

    return sarif_files, statuses


def _extract_location(result: Dict[str, Any]) -> str:
    locs = result.get("locations") or []
    if not locs:
        return "-"
    phys = (locs[0] or {}).get("physicalLocation") or {}
    uri = ((phys.get("artifactLocation") or {}).get("uri")) or "-"
    line = (phys.get("region") or {}).get("startLine")
    return f"{uri}:{line}" if line is not None else uri


def _md_escape(text: str, max_len: int = 120) -> str:
    cleaned = " ".join(str(text).splitlines()).replace("|", "\\|").strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned or "-"


def render_markdown_report(
    enriched_sarif: Dict[str, Any],
    kb_snapshot: Dict[str, Any],
    scanner_statuses: List[Dict[str, str]],
    *,
    target: Path,
    env: str,
    surface: str,
    surface_mode: str,
    sarif_path: Path,
) -> str:
    results = list((enriched_sarif.get("runs") or [{}])[0].get("results") or [])
    results.sort(key=lambda r: _LEVEL_ORDER.get(str(r.get("level", "warning")).lower(), 9))

    counts: Dict[str, int] = {"error": 0, "warning": 0, "note": 0, "none": 0}
    for r in results:
        lvl = str(r.get("level", "warning")).lower()
        counts[lvl] = counts.get(lvl, 0) + 1

    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# Security Scan Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Generated:** {now}",
        f"- **Surface / Mode / Env:** `{surface}` / `{surface_mode}` / `{env}`",
        f"- **Enriched SARIF:** `{sarif_path}`",
        f"- **Total Findings:** {len(results)}",
        "",
        "## Scanners",
        "",
        "| Scanner | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for st in scanner_statuses:
        lines.append(f"| `{st['scanner']}` | {st['status']} | {_md_escape(st.get('detail', ''))} |")

    lines.extend(
        [
            "",
            "## Knowledge Base Snapshot",
            "",
            f"- **MCP Offline:** `{kb_snapshot.get('mcp_offline')}`",
            f"- **Vuln DB Stale:** `{kb_snapshot.get('vuln_db_stale')}`",
            f"- **Frameworks Stale:** `{kb_snapshot.get('frameworks_stale')}`",
        ]
    )
    if kb_snapshot.get("mcp_offline") or kb_snapshot.get("vuln_db_stale") or kb_snapshot.get("frameworks_stale"):
        lines.append(
            "- **Note:** One or more KB freshness checks failed; affected compliance mappings are flagged for manual review."
        )

    lines.extend(
        [
            "",
            "## Summary by Severity",
            "",
            "| Level | Count |",
            "| --- | ---: |",
            f"| `error` | {counts.get('error', 0)} |",
            f"| `warning` | {counts.get('warning', 0)} |",
            f"| `note` | {counts.get('note', 0)} |",
            f"| `none` | {counts.get('none', 0)} |",
            "",
            "## Findings",
            "",
        ]
    )

    if not results:
        lines.append("No findings reported.")
        return "\n".join(lines) + "\n"

    lines.append("| Level | Rule | Location | CWE / CVE | CRA Mapping | Message |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for r in results:
        lvl = str(r.get("level", "warning")).lower()
        rule = _md_escape(r.get("ruleId") or "-", 40)
        loc = _md_escape(_extract_location(r), 60)
        ext = (r.get("properties") or {}).get("cra_security") or {}
        ids = ", ".join((ext.get("cwe_ids") or []) + (ext.get("cve_ids") or [])) or "-"
        cra_list = ext.get("cra_mappings") or []
        cra = ", ".join(str(m.get("id") or m.get("title") or m) for m in cra_list if m) if isinstance(cra_list, list) else "-"
        msg = _md_escape((r.get("message") or {}).get("text", ""), 100)
        lines.append(f"| `{lvl}` | `{rule}` | `{loc}` | {_md_escape(ids, 40)} | {_md_escape(cra or '-', 40)} | {msg} |")

    return "\n".join(lines) + "\n"


def _atomic_write_text(path: Path, text: str) -> None:
    if path.exists() and stat.S_ISLNK(os.lstat(path).st_mode):
        raise ValueError(f"Output path must not be a symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run local static/SCA/secret scanners against a code path, normalize SARIF, and emit report.md"
    )
    parser.add_argument("--target", type=Path, required=True, help="Directory or file to scan")
    parser.add_argument("--out-dir", type=Path, default=Path("scan-output"), help="Output directory for SARIF & report.md")
    parser.add_argument("--env", default="local", choices=["local", "staging", "production", "ci"])
    parser.add_argument(
        "--surface",
        default="web-api",
        choices=[
            "web-api",
            "mobile",
            "firmware-iot",
            "cloud-iac",
            "cicd-supply-chain",
            "network-ot",
            "binary-dynamic",
        ],
    )
    parser.add_argument("--surface-mode", default="code_security", choices=["code_security", "pentest", "compliance"])
    parser.add_argument("--scanners", nargs="+", choices=SUPPORTED_SCANNERS, default=list(SUPPORTED_SCANNERS))
    parser.add_argument("--mcp-url", default="http://127.0.0.1:8795/mcp")
    parser.add_argument("--vuln-db-dir", type=Path, default=Path(".cache/vuln-db"))
    parser.add_argument("--timeout", type=float, default=5.0, help="MCP request timeout in seconds")
    parser.add_argument("--scanner-timeout", type=int, default=300, help="Per-scanner timeout in seconds")
    parser.add_argument("--fail-on-stale", action="store_true")
    args = parser.parse_args()

    target = args.target.resolve()
    if not target.exists():
        print(f"ERROR: --target does not exist: {args.target}", file=sys.stderr)
        sys.exit(2)

    raw_dir = args.out_dir / "raw"
    sarif_files, statuses = run_scanners(
        target,
        raw_dir,
        args.scanners,
        vuln_db_dir=args.vuln_db_dir,
        timeout=args.scanner_timeout,
    )

    docs: List[Dict[str, Any]] = []
    for path in sarif_files:
        try:
            docs.append(json.loads(path.read_text(encoding="utf-8")))
        except Exception as exc:
            print(f"ERROR: failed to parse scanner SARIF {path}: {exc}", file=sys.stderr)
            sys.exit(2)

    if not docs:
        statuses.append({"scanner": "normalizer", "status": "ok", "detail": "no SARIF input; emitted empty report"})
        docs = [{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"results": []}]}]

    enriched_path = args.out_dir / "enriched.sarif"
    report_path = args.out_dir / "report.md"

    client = MCPBridgeClient(args.mcp_url, timeout=args.timeout)
    try:
        out_sarif, kb = enrich_sarif(
            docs,
            env=args.env,
            surface=args.surface,
            surface_mode=args.surface_mode,
            vuln_db_dir=args.vuln_db_dir,
            mcp_client=client,
        )
        _atomic_write_json(enriched_path, out_sarif)
        report = render_markdown_report(
            out_sarif,
            kb,
            statuses,
            target=target,
            env=args.env,
            surface=args.surface,
            surface_mode=args.surface_mode,
            sarif_path=enriched_path,
        )
        _atomic_write_text(report_path, report)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    finding_count = len((out_sarif.get("runs") or [{}])[0].get("results") or [])
    print(f"[scan] Findings: {finding_count}")
    print(f"[scan] SARIF:    {enriched_path}")
    print(f"[scan] Report:   {report_path}")

    if args.fail_on_stale and (kb["vuln_db_stale"] or kb["frameworks_stale"] or kb["mcp_offline"]):
        sys.exit(3)


if __name__ == "__main__":
    main()
