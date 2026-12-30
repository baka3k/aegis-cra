#!/usr/bin/env python3
"""SARIF-first enricher, cross-tool deduplicator, 3-tier KB join, and secret redactor (P05)."""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from jsonschema import Draft202012Validator

ROOT_DIR = Path(__file__).resolve().parent.parent
SARIF_SCHEMA_PATH = ROOT_DIR / "schemas" / "cra_security_sarif.schema.json"

VULN_DB_SLA_HOURS = 48
FRAMEWORKS_SLA_DAYS = 90
MAX_REDACT_DEPTH = 12

_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"npm_[A-Za-z0-9]{20,}"),
    re.compile(r"pypi-[A-Za-z0-9_-]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)((?:api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*[\"']?)[^\s\"'&;,]{4,}"),
]

_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def redact_text(text: str) -> str:
    """Apply linear-time regex secret redaction replacing values with <REDACTED>."""
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups == 1:
            out = pat.sub(r"\1<REDACTED>", out)
        else:
            out = pat.sub("<REDACTED>", out)
    # Also redact sensitive query params in inline URLs
    if "://" in out and "?" in out:
        def _clean_url(match: re.Match[str]) -> str:
            raw = match.group(0)
            parts = urllib.parse.urlsplit(raw)
            q_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            new_q = []
            for k, v in q_pairs:
                if re.search(r"(?i)(token|key|secret|pass|auth|sig)", k):
                    new_q.append((k, "<REDACTED>"))
                else:
                    new_q.append((k, v))
            netloc = parts.netloc
            if "@" in netloc:
                _, hostpart = netloc.rsplit("@", 1)
                netloc = f"<REDACTED>@{hostpart}"
            return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, urllib.parse.urlencode(new_q, safe="<>"), parts.fragment))

        out = re.sub(r"https?://[^\s\"'<>]+", _clean_url, out)
    return out


def redact_recursive(obj: Any, depth: int = 0) -> Any:
    """Recursively redact secrets in nested dicts/lists/strings with a depth cap."""
    if depth > MAX_REDACT_DEPTH:
        return "<REDACTED_DEPTH_CAP>"
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_recursive(item, depth + 1) for item in obj]
    if isinstance(obj, dict):
        return {k: redact_recursive(v, depth + 1) for k, v in obj.items()}
    return obj


def _parse_iso_utc(raw: str) -> dt.datetime:
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def read_vuln_db_freshness(vuln_db_dir: Path, now: Optional[dt.datetime] = None) -> Tuple[Optional[str], bool]:
    """Read UpdatedAt from .cache/vuln-db/db/metadata.json and check 48h SLA."""
    meta_path = vuln_db_dir / "db" / "metadata.json"
    if not meta_path.exists():
        return None, True
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        updated_at = data.get("UpdatedAt") or data.get("updated_at")
        if not updated_at:
            return None, True
        parsed = _parse_iso_utc(str(updated_at))
        ref_now = now or dt.datetime.now(dt.timezone.utc)
        stale = (ref_now - parsed) > dt.timedelta(hours=VULN_DB_SLA_HOURS)
        return str(updated_at), stale
    except Exception:
        return None, True


def check_frameworks_freshness(frameworks_updated_at: Optional[str], now: Optional[dt.datetime] = None) -> bool:
    """Return True if frameworks_updated_at is missing, invalid, or older than 90d."""
    if not frameworks_updated_at:
        return True
    try:
        parsed = _parse_iso_utc(str(frameworks_updated_at))
        ref_now = now or dt.datetime.now(dt.timezone.utc)
        return (ref_now - parsed) > dt.timedelta(days=FRAMEWORKS_SLA_DAYS)
    except Exception:
        return True


def _extract_location(result: Dict[str, Any]) -> Tuple[str, str]:
    """Return (normalized_target, location_or_purl)."""
    locs = result.get("locations") or []
    if locs and isinstance(locs, list):
        phys = (locs[0] or {}).get("physicalLocation") or {}
        art = phys.get("artifactLocation") or {}
        uri = str(art.get("uri") or "").strip().lower()
        region = phys.get("region") or {}
        line = region.get("startLine")
        col = region.get("startColumn")
        loc = f"{uri}:{line}:{col}" if line is not None else uri
        return uri or "unknown", loc or "unknown"
    props = result.get("properties") or {}
    purl = props.get("purl") or props.get("PkgID") or ""
    if purl:
        return str(purl).lower(), str(purl).lower()
    return "unknown", "unknown"


def _extract_ids(result: Dict[str, Any], rule_meta: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    blob = json.dumps(
        {
            "ruleId": result.get("ruleId"),
            "message": result.get("message"),
            "properties": result.get("properties"),
            "rule_meta": rule_meta,
        },
        ensure_ascii=False,
    )
    cwes = sorted({m.upper() for m in _CWE_RE.findall(blob)})
    cves = sorted({m.upper() for m in _CVE_RE.findall(blob)})
    return cwes, cves


def _extract_fixes(result: Dict[str, Any]) -> List[str]:
    refs: List[str] = []
    for fx in result.get("fixes") or []:
        if isinstance(fx, dict):
            desc = (fx.get("description") or {}).get("text")
            if desc:
                refs.append(str(desc))
    return refs


def compute_finding_key(
    normalized_target: str,
    location_or_purl: str,
    cwe_ids: List[str],
    cve_ids: List[str],
    rule_family: str,
) -> str:
    """Tool-agnostic finding key (MUST omit source_tool)."""
    family = ",".join(sorted(cwe_ids)) or ",".join(sorted(cve_ids)) or rule_family.lower()
    raw = f"{normalized_target}|{location_or_purl}|{family}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_tool_instance_id(source_tool: str, rule_id: str, location_or_purl: str) -> str:
    raw = f"{source_tool.lower()}|{rule_id}|{location_or_purl}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class MCPBridgeClient:
    """Streamable HTTP MCP client using fastmcp.Client with caching and 3-failure circuit breaker."""

    def __init__(self, mcp_url: str, timeout: float = 5.0) -> None:
        self.mcp_url = mcp_url
        self.timeout = timeout
        self._failures = 0
        self._open = False
        self._cache: Dict[str, Any] = {}

    @property
    def is_offline(self) -> bool:
        return self._open

    def _call_tool_sync(self, tool_name: str, args: Dict[str, Any]) -> Any:
        if self._open:
            return None
        cache_key = f"{tool_name}:{json.dumps(args, sort_keys=True)}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        async def _invoke() -> Any:
            from fastmcp import Client

            async with Client(self.mcp_url, timeout=self.timeout) as client:
                res = await client.call_tool(tool_name, args)
                # Extract JSON payload from CallToolResult
                if hasattr(res, "data") and res.data is not None:
                    return res.data
                if hasattr(res, "content") and res.content:
                    txt = getattr(res.content[0], "text", None)
                    if txt:
                        return json.loads(txt)
                return None

        last_exc: Optional[Exception] = None
        for _attempt in range(2):
            try:
                data = asyncio.run(_invoke())
                self._failures = 0
                self._cache[cache_key] = data
                return data
            except Exception as exc:
                last_exc = exc
        self._failures += 1
        if self._failures >= 3:
            self._open = True
        _ = last_exc
        return None

    def graph_stats(self) -> Optional[Dict[str, Any]]:
        data = self._call_tool_sync("graph_stats", {})
        return data if isinstance(data, dict) else None

    def get_entity(self, node_id: str) -> Optional[Dict[str, Any]]:
        data = self._call_tool_sync("get_entity", {"node_id": node_id})
        if isinstance(data, dict) and "error" not in data:
            return data
        return None

    def trace_compliance(self, query_or_id: str, max_hops: int = 2) -> Optional[Dict[str, Any]]:
        data = self._call_tool_sync("trace_compliance", {"query_or_id": query_or_id, "max_hops": max_hops})
        if isinstance(data, dict) and "error" not in data:
            return data
        return None


def _extract_cra_mappings_from_trace(trace: Optional[Dict[str, Any]], mapping_source: str, cve_id: Optional[str] = None, cwe_id: Optional[str] = None) -> Tuple[List[Dict[str, Any]], List[str]]:
    mappings: List[Dict[str, Any]] = []
    remediation_refs: List[str] = []
    if not trace or not isinstance(trace, dict):
        return mappings, remediation_refs
    seen_clauses = set()
    for p in trace.get("paths") or []:
        rels = p.get("rels") or []
        edge_type = rels[-1].get("type") if rels else None
        rationale = rels[-1].get("rationale") if rels else None
        for node in p.get("nodes") or []:
            domain = node.get("domain")
            ref_id = node.get("ref_id") or node.get("id")
            if domain == "CRA" and ref_id and ref_id not in seen_clauses:
                seen_clauses.add(ref_id)
                mappings.append(
                    {
                        "clause_id": str(ref_id),
                        "mapping_source": mapping_source,
                        "edge_type": edge_type,
                        "rationale": rationale,
                        "cve_id": cve_id,
                        "cwe_id": cwe_id,
                    }
                )
            if domain == "OWASP" and ref_id and node.get("label") in ("ASVSRequirement", "Guidance"):
                if str(ref_id) not in remediation_refs:
                    remediation_refs.append(str(ref_id))
    return mappings, remediation_refs


def enrich_sarif(
    sarif_docs: List[Dict[str, Any]],
    env: str,
    surface: str,
    surface_mode: str,
    vuln_db_dir: Path,
    mcp_client: Any,
    roe_ref: Optional[str] = None,
    schema_path: Path = SARIF_SCHEMA_PATH,
    max_results: int = 10000,
    now: Optional[dt.datetime] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Redact, deduplicate, enrich via 3-tier fallback join, and validate SARIF results."""
    vuln_db_updated_at, vuln_db_stale = read_vuln_db_freshness(vuln_db_dir, now=now)

    stats = mcp_client.graph_stats() if mcp_client is not None else None
    mcp_offline = (
        stats is None
        or stats.get("ingest_status") != "complete"
        or bool(getattr(mcp_client, "is_offline", False))
    )
    frameworks_updated_at = None if stats is None else stats.get("frameworks_updated_at")
    frameworks_stale = check_frameworks_freshness(frameworks_updated_at, now=now)

    kb_snapshot = {
        "vuln_db_updated_at": vuln_db_updated_at,
        "frameworks_updated_at": frameworks_updated_at,
        "vuln_db_stale": vuln_db_stale,
        "frameworks_stale": frameworks_stale,
        "mcp_offline": mcp_offline,
    }

    merged: Dict[str, Dict[str, Any]] = {}
    total_seen = 0

    for doc in sarif_docs:
        redacted_doc = redact_recursive(doc)
        for run in redacted_doc.get("runs") or []:
            driver = (run.get("tool") or {}).get("driver") or {}
            source_tool = str(driver.get("name") or "unknown")
            rules_by_id = {
                str(r.get("id")): r for r in (driver.get("rules") or []) if isinstance(r, dict) and r.get("id")
            }
            for result in run.get("results") or []:
                total_seen += 1
                if total_seen > max_results:
                    raise ValueError(f"Cumulative SARIF results exceed --max-results={max_results}")

                rule_id = str(result.get("ruleId") or "unknown")
                rule_meta = rules_by_id.get(rule_id, {})
                norm_target, loc_or_purl = _extract_location(result)
                cwe_ids, cve_ids = _extract_ids(result, rule_meta)
                rule_family = rule_id.split("/")[-1].split(".")[-1]
                fk = compute_finding_key(norm_target, loc_or_purl, cwe_ids, cve_ids, rule_family)
                tid = compute_tool_instance_id(source_tool, rule_id, loc_or_purl)

                if fk in merged:
                    ext = merged[fk]["properties"]["cra_security"]
                    if source_tool not in ext["detected_by"]:
                        ext["detected_by"].append(source_tool)
                    ext["cwe_ids"] = sorted(set(ext["cwe_ids"]) | set(cwe_ids))
                    ext["cve_ids"] = sorted(set(ext["cve_ids"]) | set(cve_ids))
                    for fx in _extract_fixes(result):
                        if fx not in ext["remediation_ref"]:
                            ext["remediation_ref"].append(fx)
                    continue

                # 3-tier join fallback: cve_direct -> cwe_fallback -> unmapped_cve
                cra_mappings: List[Dict[str, Any]] = []
                rem_refs = _extract_fixes(result)
                status = "open"

                if not mcp_offline and mcp_client is not None:
                    matched_direct = False
                    for cve in cve_ids:
                        ent = mcp_client.get_entity(cve)
                        if ent is not None:
                            tr = mcp_client.trace_compliance(cve, max_hops=2)
                            m_list, r_list = _extract_cra_mappings_from_trace(tr, "cve_direct", cve_id=cve)
                            if m_list:
                                cra_mappings.extend(m_list)
                                for rr in r_list:
                                    if rr not in rem_refs:
                                        rem_refs.append(rr)
                                matched_direct = True
                    if not matched_direct and cwe_ids:
                        for cwe in cwe_ids:
                            tr = mcp_client.trace_compliance(cwe, max_hops=2)
                            m_list, r_list = _extract_cra_mappings_from_trace(tr, "cwe_fallback", cwe_id=cwe)
                            cra_mappings.extend(m_list)
                            for rr in r_list:
                                if rr not in rem_refs:
                                    rem_refs.append(rr)
                    elif not matched_direct and cve_ids and not cwe_ids:
                        for cve in cve_ids:
                            cra_mappings.append(
                                {
                                    "mapping_source": "unmapped_cve",
                                    "cve_id": cve,
                                    "cwe_id": None,
                                    "edge_type": None,
                                    "rationale": "cve_not_in_falkordb_and_no_cwe",
                                }
                            )
                        status = "manual_review"
                    if frameworks_stale and cra_mappings:
                        status = "manual_review"
                else:
                    status = "manual_review"
                    if cve_ids and not cwe_ids:
                        for cve in cve_ids:
                            cra_mappings.append(
                                {
                                    "mapping_source": "unmapped_cve",
                                    "cve_id": cve,
                                    "cwe_id": None,
                                    "edge_type": None,
                                    "rationale": "mcp_offline",
                                }
                            )

                props = dict(result.get("properties") or {})
                ext = {
                    "finding_key": fk,
                    "tool_instance_id": tid,
                    "detected_by": [source_tool],
                    "environment": env,
                    "surface": surface,
                    "surface_mode": surface_mode,
                    "status": status,
                    "cwe_ids": cwe_ids,
                    "cve_ids": cve_ids,
                    "affected_component_purl": props.get("purl") or None,
                    "affected_component_cpe": props.get("cpe") or None,
                    "roe_ref": roe_ref,
                    "remediation_ref": rem_refs,
                    "evidence": {
                        "message": (result.get("message") or {}).get("text", ""),
                        "locations": result.get("locations") or [],
                    },
                    "cra_mappings": cra_mappings,
                    "kb_snapshot": dict(kb_snapshot),
                }
                new_result = dict(result)
                props["cra_security"] = ext
                new_result["properties"] = props
                merged[fk] = new_result

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for item in merged.values():
        ext = item["properties"]["cra_security"]
        errors = [e.message for e in validator.iter_errors(ext)]
        if errors:
            raise ValueError(f"Schema validation failed for finding {ext['finding_key']}: {'; '.join(errors)}")

    out_sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "security_suite.normalizer", "version": "0.1.0"}},
                "results": list(merged.values()),
            }
        ],
    }
    return out_sarif, kb_snapshot


def _atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    if path.exists() and stat.S_ISLNK(os.lstat(path).st_mode):
        raise ValueError(f"--output must not be a symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description="SARIF-first normalizer & CRA GraphRAG enricher")
    parser.add_argument("--input", nargs="+", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--env", required=True, choices=["local", "staging", "production", "ci"])
    parser.add_argument(
        "--surface",
        required=True,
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
    parser.add_argument("--surface-mode", required=True, choices=["code_security", "pentest", "compliance"])
    parser.add_argument("--mcp-url", default="http://127.0.0.1:8795/mcp")
    parser.add_argument("--vuln-db-dir", type=Path, default=Path(".cache/vuln-db"))
    parser.add_argument("--roe-ref", default=None)
    parser.add_argument("--fail-on-stale", action="store_true")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--max-input-bytes", type=int, default=52428800)
    parser.add_argument("--max-results", type=int, default=10000)
    args = parser.parse_args()

    if args.output.exists() and stat.S_ISLNK(os.lstat(args.output).st_mode):
        print(f"ERROR: --output cannot be a symlink: {args.output}", file=sys.stderr)
        sys.exit(2)

    docs: List[Dict[str, Any]] = []
    cum_bytes = 0
    for inp in args.input:
        try:
            st = os.lstat(inp)
        except OSError:
            print(f"ERROR: missing input file: {inp}", file=sys.stderr)
            sys.exit(2)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            print(f"ERROR: --input must be a regular non-symlink file: {inp}", file=sys.stderr)
            sys.exit(2)
        cum_bytes += st.st_size
        if cum_bytes > args.max_input_bytes:
            print(f"ERROR: cumulative input bytes exceed {args.max_input_bytes}", file=sys.stderr)
            sys.exit(2)
        try:
            docs.append(json.loads(inp.read_text(encoding="utf-8")))
        except Exception as exc:
            print(f"ERROR: failed to parse SARIF {inp}: {exc}", file=sys.stderr)
            sys.exit(2)

    client = MCPBridgeClient(args.mcp_url, timeout=args.timeout)
    try:
        out_sarif, kb = enrich_sarif(
            docs,
            env=args.env,
            surface=args.surface,
            surface_mode=args.surface_mode,
            vuln_db_dir=args.vuln_db_dir,
            mcp_client=client,
            roe_ref=args.roe_ref,
            max_results=args.max_results,
        )
        _atomic_write_json(args.output, out_sarif)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    if args.fail_on_stale and (kb["vuln_db_stale"] or kb["frameworks_stale"] or kb["mcp_offline"]):
        sys.exit(3)


if __name__ == "__main__":
    main()
