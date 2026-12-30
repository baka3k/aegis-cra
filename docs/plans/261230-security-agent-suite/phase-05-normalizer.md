---
id: P05
title: "Build SARIF-first normalizer"
type: feature
writes: [security_suite/normalizer.py, tests/test_normalizer.py]
reads: [schemas/cra_security_sarif.schema.json, cra_graphrag_mcp.py, security_suite/__init__.py]
depends_on: [P01, P04]
locks: []
contracts_out: ["cli:security_suite.normalizer"]
contracts_in: ["schema:cra_security_sarif", "api:graph_stats_meta"]
covers: [REQ-04]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "Given two SARIF findings from different tools for the same normalized target, location, and CWE, when normalizer.py runs, then it merges them under one finding_key with both tools listed in detected_by."
  - "Given a Trivy/OSV CVE missing from FalkorDB but carrying a CWE, when normalizer.py enriches it, then it applies cwe_fallback mapping; when both miss, it sets mapping_source='unmapped_cve' and status='manual_review'."
  - "Given vuln_db_updated_at is older than 48h or MCP is offline, when normalizer.py runs, then it sets vuln_db_stale=true (or mcp_offline=true) and exits 0 unless --fail-on-stale is passed."
  - "Given a SARIF snippet containing a secret pattern, when normalizer.py writes output JSON, then secret values are replaced with <REDACTED>."
open_questions: []
assumptions: ["MCP server runs at http://127.0.0.1:8795/mcp (overridable via --mcp-url)"]
---

## Context Links
- Design: `docs/designs/security-agent-suite.md` (`Technical Plan §3, §6–§7`)
- Contract: `schemas/cra_security_sarif.schema.json`

## Overview
Build `security_suite/normalizer.py` as a **SARIF-first** enricher and cross-tool deduplicator. It accepts native `SARIF 2.1.0` files (Semgrep, Gitleaks, Trivy, OSV-Scanner, Nuclei, ZAP, CodeQL), enriches them via `cra_security_graphrag` over Streamable HTTP (timeout + 1 retry), applies 3-tier fallback join, checks split freshness SLAs, and redacts secrets.

## Key Insights
- Keeping `normalizer.py` SARIF-first avoids writing 9 bespoke scanner adapters in v1.
- `finding_key = sha256(normalized_target + location_or_purl + cwe_or_cve_or_rule_family)` (omits `source_tool`); `tool_instance_id = sha256(source_tool + rule_id + location)`.

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `security_suite/normalizer.py` | Create | SARIF-first enricher, cross-tool deduplicator, 3-tier KB join, split freshness check, secret redactor |
| `tests/test_normalizer.py` | Create | Unit tests covering dedup, 3-tier fallback, split freshness, secret redaction, and JSON Schema validation |

## Interface & Data Contract
```text
CLI:
  .venv/bin/python -m security_suite.normalizer \
    --input a.sarif b.sarif \
    --output enriched.sarif \
    --env local|staging|production \
    --surface web-api|mobile|firmware-iot \
    --surface-mode code_security|pentest|compliance \
    --mcp-url http://127.0.0.1:8795/mcp \
    --vuln-db-dir .cache/vuln-db \
    [--roe-ref path#sha256] [--fail-on-stale] [--timeout 5] \
    [--max-input-bytes 52428800] [--max-results 10000]
MCP wire client:
  Use installed fastmcp.Client / mcp.client.streamable_http (JSON-RPC 2.0 Streamable HTTP)
  Per-run lookup cache by unique CVE/CWE + circuit breaker (open after 3 consecutive failures)
Freshness SLA mapping:
  vuln_db_updated_at   <- .cache/vuln-db/db/metadata.json ("UpdatedAt"); SLA 48h
  frameworks_updated_at <- graph_stats().frameworks_updated_at (from :DatasetMeta.last_ingested_at); SLA 90d
Exit codes:
  0 = success (including stale flag unless --fail-on-stale)
  2 = invalid input / schema validation failure / symlink --output
  3 = stale or offline KB when --fail-on-stale is set
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| MCP server unreachable or `ingest_status != "complete"` | Circuit-break after 3 failures, mark `mcp_offline=true`, keep `status='manual_review'`, exit `0` (or `3` with `--fail-on-stale`) |
| `--vuln-db-dir` missing/empty or `metadata.json` corrupt | `vuln_db_updated_at=null`, `vuln_db_stale=true`, exit `0` (or `3` with `--fail-on-stale`) |
| `vuln_db_updated_at` > 48h, `frameworks_updated_at` fresh | Only `vuln_db_stale=true`; framework traceability still proceeds |
| `frameworks_updated_at` > 90d or `null` | Set `frameworks_stale=true`; emit `status='manual_review'` on framework compliance mapping |
| `cve_id` absent from FalkorDB | Try `cwe_fallback`; if no CWE, emit `mapping_source='unmapped_cve'` + `status='manual_review'` |
| Secret token in any SARIF field (`message`, `snippet`, `contextRegion`, `codeFlows`, `evidence`, URL query) | Recursively replace matched secret with `<REDACTED>` **before** hashing, MCP calls, and output (iterative / depth-capped) |
| Cumulative `--input` bytes exceed `--max-input-bytes` or results exceed `--max-results` | Reject with exit `2` |

## Implementation Steps
1. Implement SARIF 2.1.0 loader with size/result caps, non-symlink `--output` check, and recursive linear-time secret redactor (applied **before** hashing, MCP calls, and output).
2. Compute `finding_key` (tool-agnostic) and `tool_instance_id`, merging duplicates into `detected_by[]`.
3. Add `fastmcp.Client` Streamable HTTP wrapper (`--timeout 5`, 1 retry, per-run CVE/CWE cache, 3-failure circuit breaker, redirects disabled) calling `graph_stats`, `get_entity`, and `trace_compliance`.
4. Read `vuln_db_updated_at` from `.cache/vuln-db/db/metadata.json` (`UpdatedAt`) and check split SLAs (`48h` / `90d`) plus `:DatasetMeta.ingest_status == "complete"`.
5. Implement 3-tier join (`cve_direct` -> `cwe_fallback` -> `unmapped_cve`), populate `remediation_ref` (`array<string>` from ASVS/CheatSheet/SARIF `fixes`, or `[]` when unmapped), and tag `edge_type`/`rationale`.
6. Validate output against `schemas/cra_security_sarif.schema.json`.
7. Write unit tests in `tests/test_normalizer.py` (including `test_schema_rejects_prod_pentest_without_roe_ref`).

## Test Scope
- Size: M
- `AC-1` -> `test_cross_tool_dedup_via_finding_key`
- `AC-2` -> `test_three_tier_join_fallback_and_unmapped_cve`
- `AC-3` -> `test_split_freshness_and_fail_on_stale_exit_code`
- `AC-4` -> `test_secret_redaction_and_sarif_schema_validity`, `test_schema_rejects_prod_pentest_without_roe_ref`

## Verification
- `.venv/bin/python -m py_compile security_suite/normalizer.py && .venv/bin/python -m pytest tests/test_normalizer.py -q` -> exit `0`

## Risk Assessment
- Over-aggressive dedup could merge two distinct bugs sharing the same CWE on the same line; including `normalized_location` (column/offset/endpoint+method/purl) minimizes collisions.
