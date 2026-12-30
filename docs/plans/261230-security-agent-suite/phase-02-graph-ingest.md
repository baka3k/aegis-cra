---
id: P02
title: "Upgrade graph builder ingest"
type: feature
writes: [build_graph.py, ingest_graph_rag.py, tests/test_build_graph.py]
reads: [scripts/sync_datasets.sh]
depends_on: [P03]
locks: []
contracts_out: ["schema:dataset_meta"]
contracts_in: []
covers: [REQ-02]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "Given any dated CVE zip in cra-datasets/cve/, when build_graph.py runs without hardcoded dates, then it selects the latest archive via ISO-prefix sort and fails fast if none match."
  - "Given a CVE record with CVSS/CWE/KEV in containers.adp, when build_graph.py parses the record, then it merges those fields without dropping cna values."
  - "Given CheatSheetSeries/cheatsheets/, owasp-fstm/, owasp-istg/, and cwec_latest.xml exist, when build_graph.py runs, then it emits structured nodes with stable IDs and preserves in_hw_view for CWE-1194 members."
  - "When ingest_graph_rag.py runs with no flags, then the ingestor shall skip CVE embeddings by default, honor --embed-cves to opt in, keep --skip-cve-embed as an alias, and write :DatasetMeta from stats.json."
open_questions: []
assumptions: ["cwec_latest.xml is downloaded into cra-datasets/hardware/cwe/ by scripts/sync_datasets.sh"]
---

## Context Links
- Anchors: `ingest_graph_rag.py:29-31, 285`, `scripts/sync_datasets.sh:38, 48-49`

## Overview
Upgrade `build_graph.py` and `ingest_graph_rag.py` (Phase 1) to dynamically discover CVE archives, parse `containers.adp`, raise silent truncation limits safely, ingest `CheatSheetSeries/cheatsheets/`, `owasp-fstm`, `owasp-istg`, and `cwec_latest.xml`, and emit `:DatasetMeta`.

## Key Insights
- Actual paths on disk are `cra-datasets/owasp/CheatSheetSeries/cheatsheets/`, `cra-datasets/hardware/owasp-fstm/`, and `cra-datasets/hardware/owasp-istg/`.
- `build_graph.py` has 3 `affected[:10]` loops (`:420` dead code, `:451`, `:498`).

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `build_graph.py` | Modify | Dynamic zip discovery, `containers.adp` merge, bounded truncate caps + dead-code cleanup, loaders for CheatSheet/FSTM/ISTG/`cwec_latest.xml`, metadata in `stats.json` |
| `ingest_graph_rag.py` | Modify | Add `STATS_PATH`, default skip CVE embeddings (`--embed-cves` opt-in, `--skip-cve-embed` alias), upsert `:DatasetMeta` node |
| `tests/test_build_graph.py` | Create | Unit tests for zip selection, `containers.adp`, truncate caps, `cwec_latest.xml` merge, and new dataset loaders |

## Interface & Data Contract
```json
{
  "node_schemas": {
    "DatasetMeta": {
      "id": "current",
      "dataset_timestamp": "ISO-8601 UTC",
      "last_ingested_at": "ISO-8601 UTC",
      "frameworks_updated_at": "ISO-8601 UTC",
      "ingest_status": "in_progress | complete",
      "cve_mode": "delta | full_hw_only | full_all",
      "cwe_fallback_used": false,
      "source_versions": {}
    },
    "CheatSheet": { "id": "cheatsheet:<slug>", "domain": "OWASP", "label": "Guidance", "path": "relative" },
    "HardwareGuide": { "id": "fstm:<slug>|istg:<slug>", "domain": "Hardware", "label": "Guidance", "path": "relative" }
  }
}
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| No CVE zip found | Fail fast with clear error (exit `1`) |
| `cwec_latest.xml` missing or invalid XML | Log warning, fall back to `1194.xml`, set `cwe_fallback_used: true` in `stats.json`/`:DatasetMeta` |
| CWE in both `cwec_latest.xml` and `1194.xml` | Merge full description, clear `stub=True`, keep `in_hw_view=true` |
| Huge CVE / zip bomb | Cap arrays at `affected[:100]`, `versions[:20]`, `affected_versions[:50]`, `references[:20]`, plus max decompressed entry byte cap |
| Legacy `stats.json` missing new metadata fields | `ingest_graph_rag.py` defaults missing fields to `null` instead of crashing |
| Crash mid-ingest between FalkorDB and Qdrant | `:DatasetMeta.ingest_status` stays `"in_progress"` until both stores complete |

## Implementation Steps
1. Replace hardcoded `2026-12-30_*` paths with `--cve-zip` override or `sorted(glob)[-1]` (fail fast if empty).
2. Merge `containers.adp` metrics/problemTypes/KEV flag into CVE record.
3. Remove dead `affected_pairs` loop (`:420`), raise caps to `100`/`20`/`50`/`20`, and guard zip/XML decompression with both per-entry AND cumulative archive byte caps.
4. Add loaders for `CheatSheetSeries/cheatsheets/`, `owasp-fstm`, `owasp-istg`, and `cwec_latest.xml` (catching XML parse errors identically to missing file and recording `cwe_fallback_used`).
5. Write `dataset_timestamp`, `cve_mode` (`"full_hw_only"` matching existing `:575`), `cwe_fallback_used`, and `source_versions` to `graph-output/stats.json` and JSONL via temp file + `os.replace()`.
6. Update `ingest_graph_rag.py` with `STATS_PATH`, default skip-CVE-embed (`--embed-cves` opt-in, keep `--skip-cve-embed` no-op alias), set `:DatasetMeta.ingest_status = "in_progress"` before writing, and flip to `"complete"` + `last_ingested_at`/`frameworks_updated_at` only after both FalkorDB and Qdrant succeed.
7. Add unit tests in `tests/test_build_graph.py` (including `test_truncate_caps_preserve_up_to_limits` and `test_cwe_xml_corrupt_sets_fallback`).

## Test Scope
- Size: M
- `AC-1` -> `test_select_latest_cve_zip_and_fail_fast`
- `AC-2` -> `test_parse_containers_adp_merges_cvss_cwe_kev`
- `AC-3` -> `test_cwe_merge_preserves_hw_view_and_loads_guides`, `test_cwe_xml_corrupt_sets_fallback`, `test_truncate_caps_preserve_up_to_limits`
- `AC-4` -> `test_ingest_defaults_skip_cve_embed_and_writes_meta`

## Verification
- `.venv/bin/python -m py_compile build_graph.py ingest_graph_rag.py && .venv/bin/python -m pytest tests/test_build_graph.py -q` -> exit `0`

## Risk Assessment
- Raising caps increases JSONL size modestly for kernel CVEs; capped at `100`/`50`/`20` to prevent runaway FalkorDB property growth.
