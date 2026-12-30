---
id: P02
title: "Author new playbooks checklist"
type: feature
writes:
  - skills/shared/surfaces/cloud-iac.md
  - skills/shared/surfaces/cicd-supply-chain.md
  - skills/shared/surfaces/network-ot.md
  - skills/shared/surfaces/binary-dynamic.md
  - skills/cra-compliance-agent/evidence-checklist.md
reads:
  - skills/shared/surfaces/web-api.md
  - skills/shared/surfaces/firmware-iot.md
depends_on: [P01]
locks: []
contracts_out: []
contracts_in:
  - "schema:cra_security_sarif.surface"
covers: [REQ-02, REQ-03, REQ-04]
inputs:
  - skills/shared/surfaces/web-api.md
acceptance_criteria:
  - "Given cloud-iac.md and cicd-supply-chain.md, when read, then each specifies SARIF 2.1.0 scanner commands, normalizer.py invocation, and cra_security_graphrag queries."
  - "Given network-ot.md and binary-dynamic.md, when read, then both explicitly restrict active or dynamic tools to local, staging, or isolated lab environments."
  - "Given skills/cra-compliance-agent/evidence-checklist.md, when read, then it lists procedural, legal, and physical hardware CRA evidence items and enforces Manual Review when evidence is missing."
open_questions: []
assumptions:
  - "External scanners (checkov, kubescape, zizmor, frida, ghidra) are installed by the operator as needed."
---

# P02: Author new playbooks checklist

## Context Links
- `skills/shared/surfaces/web-api.md`
- `skills/shared/surfaces/firmware-iot.md`
- `skills/cra-compliance-agent/SKILL.md`

## Overview
Create 4 new surface playbooks (`cloud-iac`, `cicd-supply-chain`, `network-ot`, `binary-dynamic`) following the existing `web-api.md` structure, plus a structured CRA organizational/procedural/physical evidence checklist.

## Key Insights
- `cloud-iac` and `cicd-supply-chain` scanners (`trivy config`, `checkov`, `kubescape`, `zizmor`, `gitleaks`) natively emit SARIF 2.1.0, fitting `security_suite/normalizer.py` with zero custom adapters.
- `network-ot` and `binary-dynamic` require strict lab/staging-only guardrails so agents never run `nmap`, non-HTTP `nuclei`, or `frida` against production.
- `evidence-checklist.md` should reference existing `cra-datasets/zealience-Cyber-Resilience-Act/` and `cra-datasets/OpenChain-CRA-Compliance/` assets.

## File Changes
| File | Action | Purpose |
| :--- | :--- | :--- |
| `skills/shared/surfaces/cloud-iac.md` | Create | Cloud, IaC, and Kubernetes SARIF runner profiles & GraphRAG queries |
| `skills/shared/surfaces/cicd-supply-chain.md` | Create | CI/CD posture, `cosign` provenance, and auth SPA DAST notes |
| `skills/shared/surfaces/network-ot.md` | Create | Staging/lab-only network, AD, and non-HTTP OT/IoT protocol playbook |
| `skills/shared/surfaces/binary-dynamic.md` | Create | Local/lab-only dynamic mobile (`frida`/`objection`), `ghidra`, and fuzzing playbook |
| `skills/cra-compliance-agent/evidence-checklist.md` | Create | Structured procedural/legal/physical CRA evidence checklist (fail-closed) |

## Interface & Data Contract
Each playbook follows the 4-section contract used by `web-api.md`:
1. `## 1. Static / SCA Runner Profiles (SARIF 2.1.0)`
2. `## 2. Dynamic / Active Profiles`
3. `## 3. Knowledge Base Queries (cra_security_graphrag)`
4. `## 4. Safety Limits & Timeouts`

## Edge Cases & Error Matrix
| Case | Expected Behavior |
| :--- | :--- |
| Non-HTTP probe requested in `production` | Blocked by `network-ot.md` + `roe_guard.py`; log for staging replay |
| Physical/procedural CRA evidence missing | `evidence-checklist.md` mandates `Manual Review` (never `Pass`) |

## Implementation Steps
1. Author `cloud-iac.md`, `cicd-supply-chain.md`, `network-ot.md`, and `binary-dynamic.md` with exact CLI examples and `--surface` flags matching `P01`.
2. Author `skills/cra-compliance-agent/evidence-checklist.md` mapping CRA Annex I/IV procedural & physical clauses to required artifacts.

## Test Scope
- Size: S
- `AC-1, AC-2, AC-3 -> tests/test_e2e_smoke.py` (deferred to `P04`, backed by `P04.reads` + `P04.covers`)

## Verification
```bash
wc -c skills/shared/surfaces/*.md skills/cra-compliance-agent/evidence-checklist.md
```
Expected: all 5 new files exist and are non-empty (`> 500` bytes each).

## Risk Assessment
- Low risk: documentation/playbook files; safety boundaries are explicitly reinforced in `network-ot.md` and `binary-dynamic.md`.
