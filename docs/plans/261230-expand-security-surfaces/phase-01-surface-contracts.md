---
id: P01
title: "Extend surface enum contracts"
type: contract
writes:
  - schemas/cra_security_sarif.schema.json
  - security_suite/normalizer.py
  - security_suite/roe_guard.py
reads: []
depends_on: []
locks: []
contracts_out:
  - "schema:cra_security_sarif.surface"
contract_files:
  - "schemas/cra_security_sarif.schema.json#/properties/surface"
contracts_in: []
covers: [REQ-01, REQ-03, REQ-05]
inputs: []
acceptance_criteria:
  - "Given schemas/cra_security_sarif.schema.json, when validated with Draft202012Validator, then surface accepts web-api, mobile, firmware-iot, cloud-iac, cicd-supply-chain, network-ot, and binary-dynamic."
  - "Given normalizer.py and roe_guard.py CLI parsers, when invoked with any of the 7 --surface values, then argument parsing succeeds without breaking existing production blocks."
open_questions: []
assumptions:
  - "Existing SARIF extension schema version remains Draft 2020-12."
---

# P01: Extend surface enum contracts

## Context Links
- `schemas/cra_security_sarif.schema.json:47-49`
- `security_suite/normalizer.py:474`
- `security_suite/roe_guard.py:771`

## Overview
Expand the `surface` enum across the JSON schema and both CLI entrypoints (`normalizer.py` and `roe_guard.py`) to register the 4 new technical surfaces while preserving all existing validation and production safety invariants.

## Key Insights
- `normalizer.py` and `roe_guard.py` duplicate the `--surface` choices list; keep both synchronized with `schemas/cra_security_sarif.schema.json`.
- Extending `--surface` in `roe_guard.py` must NOT relax `check-cmd` or `proxy` production rules (`nmap` and non-HTTP `nuclei` tags remain blocked in `production`).

## File Changes
| File | Action | Purpose |
| :--- | :--- | :--- |
| `schemas/cra_security_sarif.schema.json` | Modify | Add 4 new surfaces to `properties.surface.enum` |
| `security_suite/normalizer.py` | Modify | Update `--surface` `choices` list |
| `security_suite/roe_guard.py` | Modify | Update `proxy --surface` `choices` list |

## Interface & Data Contract
```json
{
  "surface": {
    "type": "string",
    "enum": [
      "web-api",
      "mobile",
      "firmware-iot",
      "cloud-iac",
      "cicd-supply-chain",
      "network-ot",
      "binary-dynamic"
    ]
  }
}
```

## Edge Cases & Error Matrix
| Case | Expected Behavior |
| :--- | :--- |
| Unknown `--surface` value (e.g. `unknown`) | CLI exits non-zero; `Draft202012Validator` raises `ValidationError` |
| `roe_guard.py check-cmd --env production --tool nmap` | Still returns exit non-zero (`nmap is forbidden in production`) |

## Implementation Steps
1. Update `properties.surface.enum` in `schemas/cra_security_sarif.schema.json`.
2. Update `SUPPORTED_SURFACES` / `--surface` `choices` in `security_suite/normalizer.py` and `security_suite/roe_guard.py`.
3. Verify existing unit tests still pass unchanged.

## Test Scope
- Size: S
- `AC-1 -> tests/test_normalizer.py` (deferred to `P04`, backed by `P04.reads` + `P04.covers`)
- `AC-2 -> tests/test_roe_guard.py` (deferred to `P04`, backed by `P04.reads` + `P04.covers`)

## Verification
```bash
.venv/bin/python -c "import json, jsonschema; s=json.load(open('schemas/cra_security_sarif.schema.json')); jsonschema.Draft202012Validator.check_schema(s)"
.venv/bin/python -m pytest tests/test_normalizer.py tests/test_roe_guard.py -q
```
Expected: exit `0` (`jsonschema` validates schema and `roe_guard.py` production blocks pass).

## Risk Assessment
- Low risk: additive enum expansion; existing 3 surfaces and production guardrails remain untouched.
