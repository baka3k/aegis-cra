---
id: P04
title: "Add surface verification tests"
type: test
writes:
  - tests/test_normalizer.py
  - tests/test_roe_guard.py
  - tests/test_e2e_smoke.py
reads:
  - schemas/cra_security_sarif.schema.json
  - security_suite/normalizer.py
  - security_suite/roe_guard.py
  - skills/shared/surfaces/cloud-iac.md
  - skills/shared/surfaces/cicd-supply-chain.md
  - skills/shared/surfaces/network-ot.md
  - skills/shared/surfaces/binary-dynamic.md
  - skills/cra-compliance-agent/evidence-checklist.md
  - skills/code-security-agent/SKILL.md
  - skills/cra-compliance-agent/SKILL.md
  - skills/pentest-agent/SKILL.md
depends_on: [P01, P02, P03]
locks: []
contracts_out: []
contracts_in:
  - "schema:cra_security_sarif.surface"
covers: [REQ-01, REQ-03, REQ-04, REQ-05, REQ-06]
inputs: []
acceptance_criteria:
  - "Given tests/test_normalizer.py, when enrich_sarif runs for cloud-iac, cicd-supply-chain, network-ot, and binary-dynamic, then Draft202012Validator validates every output."
  - "Given tests/test_roe_guard.py, when production check-cmd runs for nmap or non-HTTP nuclei tags, then roe_guard.py still blocks them."
  - "Given tests/test_e2e_smoke.py, when test_e2e_skill_playbook_and_meta_contract runs, then all 7 surface playbooks and evidence-checklist.md exist and pass contract checks."
open_questions: []
assumptions: []
---

# P04: Add surface verification tests

## Context Links
- `tests/test_normalizer.py`
- `tests/test_roe_guard.py`
- `tests/test_e2e_smoke.py:210-225`

## Overview
Add automated unit and smoke tests verifying schema validation for all 7 surfaces, preserved production safety blocks in `roe_guard.py`, and presence/content of the new playbooks and CRA evidence checklist.

## Key Insights
- Reuse `Draft202012Validator` against `schemas/cra_security_sarif.schema.json` in `test_normalizer.py`.
- Keep tests fast and offline (`-m "not integration"`).

## File Changes
| File | Action | Purpose |
| :--- | :--- | :--- |
| `tests/test_normalizer.py` | Modify | Parametrized test validating all 7 surfaces against `cra_security_sarif.schema.json` |
| `tests/test_roe_guard.py` | Modify | Test new `--surface` values in `AuditAndReplayStore` + production `nmap`/non-HTTP block regression |
| `tests/test_e2e_smoke.py` | Modify | Add 4 new surface playbooks and `evidence-checklist.md` to `test_e2e_skill_playbook_and_meta_contract` |

## Interface & Data Contract
All tests run under `.venv/bin/python -m pytest tests/ -m "not integration" -q`.

## Edge Cases & Error Matrix
| Case | Expected Behavior |
| :--- | :--- |
| Invalid surface passed to `Draft202012Validator` | Fails schema validation |
| `nmap` in `production` with `--surface network-ot` | Blocked by `roe_guard.py` |

## Implementation Steps
1. Add parametrized surface validation test to `tests/test_normalizer.py`.
2. Add `roe_guard` surface & production block test to `tests/test_roe_guard.py`.
3. Update `test_e2e_skill_playbook_and_meta_contract` in `tests/test_e2e_smoke.py`.
4. Run full unit test suite and confirm exit `0`.

## Test Scope
- Size: M
- `AC-1 -> tests/test_normalizer.py::test_enrich_sarif_all_surfaces_valid_schema`
- `AC-2 -> tests/test_roe_guard.py::test_new_surfaces_preserve_production_blocks`
- `AC-3 -> tests/test_e2e_smoke.py::test_e2e_skill_playbook_and_meta_contract`

## Verification
```bash
.venv/bin/python -m pytest tests/ -m "not integration" -q
```
Expected: exit `0` with all tests passing.

## Risk Assessment
- Low risk: additive tests; verifies both new surfaces and regression safety on existing production guards.
