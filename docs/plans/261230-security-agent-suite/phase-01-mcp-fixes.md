---
id: P01
title: "Fix MCP query defects"
type: feature
writes: [cra_graphrag_mcp.py, tests/test_graphrag_mcp.py]
reads: [ingest_graph_rag.py]
depends_on: [P02, P03]
locks: []
contracts_out: ["api:graph_stats_meta"]
contracts_in: ["schema:dataset_meta"]
covers: [REQ-01]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "Given a product linked to a child CWE of CWE-1194, when assess_product() is called, then IEC 62443 and CRA requirements bridged to CWE-1194 are returned."
  - "Given a CRA sub-requirement or ASVS framework ID, when trace_compliance() is called, then paths traverse CHILD_OF and HAS_CHAPTER edges."
  - "Given Qdrant has zero CVE vectors (--skip-cve-embed), when search_cves(query='openssl') is called, then it falls back to FalkorDB keyword matching instead of returning 0."
  - "When execute_cypher() runs a read query containing literal 'set' or 'delete', then the server shall execute it via FalkorDB ro_query with an effective LIMIT."
  - "When graph_stats() is called, then the server shall return dataset_timestamp, last_ingested_at, cve_mode, and source_versions from :DatasetMeta."
open_questions: []
assumptions: ["falkordb Python client supports ro_query or fallback GRAPH.RO_QUERY command"]
---

## Context Links
- Design: `docs/designs/security-agent-suite.md`
- Anchors: `cra_graphrag_mcp.py:232`, `:289`, `:338-359`, `:497-507`

## Overview
Fix all verified query defects in `cra_graphrag_mcp.py`, switch `execute_cypher()` to DB-enforced read-only execution, add FalkorDB fallback in `search_cves()`, expose `:DatasetMeta` freshness fields in `graph_stats()`, and mark `check_sbom_components()` as coarse/deprecated for exact SBOM version matching.

## Key Insights
- `assess_product()` line 289 currently matches `(v:CWEView)-[:CONTAINS_WEAKNESS]->(w)<-[:BRIDGES_TO]-(iec)`; `BRIDGES_TO` attaches to `v`, not `w`.
- When `--skip-cve-embed` is default, `search_cves()` lines 338-359 return `{"count": 0, "results": []}` unconditionally on Qdrant miss.

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `cra_graphrag_mcp.py` | Modify | Fix `assess_product()`, `trace_compliance()`, `search_cves()`, `execute_cypher()`, `graph_stats()`, and `check_sbom_components()` docstring |
| `tests/test_graphrag_mcp.py` | Create | Unit & regression tests for all 6 tool fixes (mocked FalkorDB/Qdrant + optional live integration marker) |

## Interface & Data Contract
```json
{
  "dataset_meta_in_graph_stats": {
    "dataset_timestamp": "2026-12-30T04:00:00Z",
    "last_ingested_at": "2026-12-30T05:00:00Z",
    "frameworks_updated_at": "2026-12-30T05:00:00Z",
    "ingest_status": "in_progress | complete",
    "cve_mode": "delta | full_hw_only | full_all",
    "cwe_fallback_used": false,
    "source_versions": { "cve_zip": "...", "cwe_xml": "..." }
  }
}
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| Query has no `LIMIT` in `execute_cypher()` | Strip comments/literals, reject `;` stacked queries/`UNION`/unbounded `-[*]-`, then append `LIMIT <effective_limit>` |
| Query already has `LIMIT N` > max | Replace/cap at `min(N, limit)` |
| Write keyword inside `'...'` string literal | Allowed by `g.ro_query(q, params, timeout=5000)`; genuine write blocked by FalkorDB |
| Qdrant returns 0 `CVE` points | `search_cves()` falls back to FalkorDB `CONTAINS` (min query length >= 3, mandatory `timeout=5000`) |
| `:DatasetMeta` node missing or `ingest_status != "complete"` | `graph_stats()` returns `null` freshness fields or non-`complete` status (triggers fail-closed downstream) |

## Implementation Steps
1. Update `trace_compliance()` `rel_filter` (`:232`) to add `CHILD_OF|HAS_CHAPTER`.
2. Split `assess_product()` (`:289`) OPTIONAL MATCH so `iec`/`cra` traverse from `v:CWEView {ref_id: 'CWE-1194'}` via `(:CWEView {ref_id: 'CWE-1194'})-[:CONTAINS_WEAKNESS]->(hw)<-[:RELATED_WEAKNESS*0..1]-(w)` while keeping direct `a:ASVSRequirement-[:ADDRESSES_CWE]->(w)`.
3. Add FalkorDB text fallback in `search_cves()` (`:338-359`) when Qdrant yields 0 CVE hits (min query length `>= 3`, `timeout=5000`), and apply structured filters before final limit.
4. Switch `execute_cypher()` (`:497-507`) to `g.ro_query(cypher, timeout=5000)` after stripping comments/string literals for validation AND stripping trailing comments/`;` from the executed query before appending `LIMIT <effective_limit>` (reject `UNION`, stacked `;`, unbounded `[*]`).
5. Read `:DatasetMeta {id: 'current'}` in `graph_stats()` (mapping `frameworks_updated_at = last_ingested_at`) and mark `check_sbom_components()` docstring as coarse/deprecated (use Trivy/OSV-Scanner offline DB for exact matching).
6. Write unit tests in `tests/test_graphrag_mcp.py`.

## Test Scope
- Size: M
- `AC-1` -> `test_assess_product_hw_view_controls`
- `AC-2` -> `test_trace_compliance_includes_child_and_chapter`
- `AC-3` -> `test_search_cves_fallback_without_qdrant_cves`
- `AC-4` -> `test_execute_cypher_ro_query_and_limit`
- `AC-5` -> `test_graph_stats_returns_dataset_meta`

## Verification
- `.venv/bin/python -m py_compile cra_graphrag_mcp.py && .venv/bin/python -m pytest tests/test_graphrag_mcp.py -q` -> exit `0`

## Risk Assessment
- FalkorDB client version may expose `ro_query` under slightly different signature; guard with a thin helper and test mock.
