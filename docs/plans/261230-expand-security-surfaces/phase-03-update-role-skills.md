---
id: P03
title: "Update role skill allowlists"
type: feature
writes:
  - skills/code-security-agent/SKILL.md
  - skills/cra-compliance-agent/SKILL.md
  - skills/pentest-agent/SKILL.md
reads:
  - skills/shared/surfaces/cloud-iac.md
  - skills/shared/surfaces/cicd-supply-chain.md
  - skills/shared/surfaces/network-ot.md
  - skills/shared/surfaces/binary-dynamic.md
  - skills/cra-compliance-agent/evidence-checklist.md
depends_on: [P01, P02]
locks: []
contracts_out: []
contracts_in:
  - "schema:cra_security_sarif.surface"
covers: [REQ-02, REQ-03, REQ-04]
inputs: []
acceptance_criteria:
  - "Given code-security-agent/SKILL.md, when read, then it lists cloud-iac.md, cicd-supply-chain.md, and binary-dynamic.md and allowlists their static SARIF scanners."
  - "Given cra-compliance-agent/SKILL.md, when read, then it references evidence-checklist.md for procedural and physical evidence while preserving fail-closed Manual Review rules."
  - "Given pentest-agent/SKILL.md, when read, then it references network-ot.md for staging and lab-only non-HTTP checks while keeping production HTTP-only roe_guard.py rules."
open_questions: []
assumptions: []
---

# P03: Update role skill allowlists

## Context Links
- `skills/code-security-agent/SKILL.md`
- `skills/cra-compliance-agent/SKILL.md`
- `skills/pentest-agent/SKILL.md`

## Overview
Wire the 4 new surface playbooks and the CRA evidence checklist into the 3 existing role skills without relaxing any hard safety or fail-closed constraints.

## Key Insights
- Keep each role skill's `Minimal Tool Allowlist` explicit so agents only run approved scanners in their designated environment (`local`/`staging` vs `production`).

## File Changes
| File | Action | Purpose |
| :--- | :--- | :--- |
| `skills/code-security-agent/SKILL.md` | Modify | Add `cloud-iac`, `cicd-supply-chain`, `binary-dynamic` (static/local) references & SARIF scanners |
| `skills/cra-compliance-agent/SKILL.md` | Modify | Reference `cloud-iac`, `cicd-supply-chain`, and `evidence-checklist.md` |
| `skills/pentest-agent/SKILL.md` | Modify | Reference `network-ot.md` (staging/lab-only) and authenticated staging SPA DAST notes |

## Interface & Data Contract
Preserve frontmatter (`name`, `description`) and section structure (`Minimal Tool Allowlist`, `Hard Rules`, `Workflow`) in all 3 `SKILL.md` files.

## Edge Cases & Error Matrix
| Case | Expected Behavior |
| :--- | :--- |
| `pentest-agent` invoked against `production` with `network-ot` | Hard rule blocks non-HTTP tools; only `web-api` read-only HTTP allowed |

## Implementation Steps
1. Update `skills/code-security-agent/SKILL.md` allowlist (`checkov`, `kubescape`, `zizmor`, `actionlint`, `cosign`) and workflow playbook list.
2. Update `skills/cra-compliance-agent/SKILL.md` workflow to load `evidence-checklist.md` for procedural/physical CRA clauses.
3. Update `skills/pentest-agent/SKILL.md` workflow to reference `network-ot.md` and `binary-dynamic.md` as `staging`/lab-only.

## Test Scope
- Size: S
- `AC-1, AC-2, AC-3 -> tests/test_e2e_smoke.py` (deferred to `P04`, backed by `P04.reads` + `P04.covers`)

## Verification
```bash
rg -n "cloud-iac|cicd-supply-chain|network-ot|binary-dynamic|evidence-checklist" skills/
```
Expected: exit `0` with matches across all 3 role skills.

## Risk Assessment
- Low risk: additive skill documentation updates; no changes to `roe_guard.py` hard rules.
