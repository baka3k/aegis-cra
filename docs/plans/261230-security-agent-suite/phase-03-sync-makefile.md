---
id: P03
title: "Update dataset sync Makefile"
type: feature
writes: [scripts/sync_datasets.sh, Makefile, README.md]
reads: []
depends_on: []
locks: [pkg:deps]
contracts_out: []
contracts_in: []
covers: [REQ-02, REQ-08]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "When scripts/sync_datasets.sh runs, then the script shall download and extract cwec_latest.xml into cra-datasets/hardware/cwe/ alongside 1194.xml."
  - "When make deps runs, then .venv shall contain pyyaml, pytest, and jsonschema in addition to existing dependencies."
  - "When make help is inspected, then Makefile shall expose .PHONY targets sync-vuln-db and test, guard security_suite/*.py in py_compile, and check new tools/DB in doctor."
  - "When README.md is read, then it shall document the default --skip-cve-embed behavior and Trivy/OSV-Scanner offline DB."
open_questions: []
assumptions: ["MITRE serves cwec_latest.xml.zip at https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"]
---

## Context Links
- Anchors: `Makefile:2, 26, 33, 48-55`, `scripts/sync_datasets.sh:44-49`

## Overview
Consolidate dataset downloading in `scripts/sync_datasets.sh` (adding `cwec_latest.xml`), update `Makefile` dependencies and targets (`sync-vuln-db`, `test`, `doctor`, `.PHONY`), and align `README.md`.

## Key Insights
- `Makefile:26` currently omits `pyyaml` (already imported by `build_graph.py`), `pytest`, and `jsonschema`.
- Keeping `cwec_latest.xml` inside `scripts/sync_datasets.sh` avoids splitting sync logic across two files.

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `scripts/sync_datasets.sh` | Modify | Download and unzip `cwec_latest.xml.zip` into `cra-datasets/hardware/cwe/` |
| `Makefile` | Modify | Update `.PHONY`, add `pyyaml pytest jsonschema` to `deps`, add `sync-vuln-db` (cache dir `.cache/vuln-db`) and `test` targets, update `doctor` & `py_compile` |
| `README.md` | Modify | Document `--skip-cve-embed` default, `--embed-cves`, `sync-vuln-db`, and `test` target |

## Interface & Data Contract
```text
Cache dir env var: VULN_DB_DIR ?= .cache/vuln-db
Targets:
  make sync-vuln-db   # trivy --cache-dir $(VULN_DB_DIR) image --download-db-only (+ osv-scanner note if installed)
  make test           # .venv/bin/python -m pytest tests/ -m "not integration" -q
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| `trivy` binary not installed | `make sync-vuln-db` prints install hint and exits `1`; `make doctor` logs `[WARN]` (non-fatal, does not set `missing=1`) |
| `cwec_latest.xml.zip` download truncated | Download to `.tmp` with `curl --fail --max-time 120`, validate via `unzip -tq`, extract to `.xml.tmp`, then atomically `mv` both (keeping prior valid XML) |
| `security_suite/` does not exist yet during `build` | `py_compile` uses optional glob guard so intermediate phases stay green |

## Implementation Steps
1. Append `cwec_latest.xml.zip` atomic download (`curl --fail --max-time 120` to `.tmp` -> `unzip -tq` -> `mv`) under section `3/4` of `scripts/sync_datasets.sh`.
2. Update `Makefile` `.PHONY` (`:2`), `deps` (`:26`), `build` (`:33`), `doctor` (`:48-55`, logging optional `trivy`/`osv-scanner`/`.cache/vuln-db` as `[WARN]`), and add `sync-vuln-db` & `test`.
3. Update `README.md` with new defaults and targets.

## Test Scope
- Size: S
- `AC-1` -> `bash -n scripts/sync_datasets.sh`
- `AC-2` -> `make deps && .venv/bin/python -c "import yaml, pytest, jsonschema"`
- `AC-3` -> `make -n sync-vuln-db test`
- `AC-4` -> `README.md` diff review

## Verification
- `bash -n scripts/sync_datasets.sh && make -n help sync-vuln-db test && .venv/bin/python -c "import yaml, pytest, jsonschema"` -> exit `0`

## Risk Assessment
- `trivy` / `osv-scanner` are external CLI binaries not installed via `uv`; `doctor` checks them gracefully.
