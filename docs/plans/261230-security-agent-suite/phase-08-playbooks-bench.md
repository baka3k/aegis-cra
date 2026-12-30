---
id: P08
title: "Author surface playbooks benchmarks"
type: feature
writes: [skills/shared/surfaces/web-api.md, skills/shared/surfaces/mobile.md, skills/shared/surfaces/firmware-iot.md, tests/benchmarks/README.md]
reads: [skills/code-security-agent/SKILL.md, skills/pentest-agent/SKILL.md, skills/cra-compliance-agent/SKILL.md]
depends_on: [P07]
locks: []
contracts_out: []
contracts_in: ["skill:code-security-agent", "skill:pentest-agent", "skill:cra-compliance-agent"]
covers: [REQ-07]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "When web-api.md is inspected, then it shall define the primary v1 vertical slice (Semgrep/Gitleaks/Trivy/OSV-Scanner plus nuclei/ZAP/ffuf via roe_guard proxy) with safe production flags."
  - "When mobile.md is inspected, then it shall cover MobSF static/jadx/Semgrep/OSV-Scanner, external OWASP MASVS/MASTG links, and mark MobSF dynamic as optional/manual on a local emulator."
  - "When firmware-iot.md is inspected, then it shall cover binwalk with timeout/size limit, Cppcheck, Semgrep C/C++, CWE-1194, OWASP FSTM, and OWASP ISTG guidance."
  - "When tests/benchmarks/README.md is inspected, then it shall document pinned open-source benchmark targets, ground-truth metrics (recall >= 80%, FP <= 20%), and dry-run ROE verification wording."
open_questions: []
assumptions: ["Benchmarks are cloned externally on demand rather than vendored into this repo"]
---

## Context Links
- Design: `docs/designs/security-agent-suite.md` (`Technical Plan §5`, `Verification Plan`)

## Overview
Create the three progressive-disclosure surface playbooks (`web-api`, `mobile`, `firmware-iot`) shared across all 3 role skills, plus `tests/benchmarks/README.md` with pinned open-source benchmarks and calibrated acceptance metrics.

## Key Insights
- `web-api` serves as the first end-to-end vertical slice; `mobile` and `firmware-iot` stay thin and reuse standard tools + already-synced docs (`owasp-fstm`, `owasp-istg`, `CWE-1194`).
- E2E dry-run verifies `0 ROE violations`; `0 production incidents` is tracked operationally post-rollout.

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `skills/shared/surfaces/web-api.md` | Create | Runner profiles, safe prod flags, ASVS 5.0 + CheatSheetSeries mapping |
| `skills/shared/surfaces/mobile.md` | Create | Static MobSF/jadx/Semgrep/OSV-Scanner, external MASVS/MASTG links, optional manual dynamic note |
| `skills/shared/surfaces/firmware-iot.md` | Create | `binwalk` (with `timeout`), Cppcheck, Semgrep C/C++, `CWE-1194` + `owasp-fstm`/`owasp-istg` checklist |
| `tests/benchmarks/README.md` | Create | Pinned open-source benchmark commands, ground-truth checklist, calibrated acceptance criteria |

## Interface & Data Contract
```text
Playbook sections (uniform across all 3 files):
  1. Static / SCA Runner Profiles (SARIF output flags)
  2. Dynamic / Active Profiles (staging vs production via roe_guard)
  3. Knowledge Base Queries (cra_security_graphrag mappings)
  4. Safety Limits & Timeouts
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| Large/nested firmware archive passed to `binwalk` | Enforce `timeout 120s`, max depth `3`, max extracted bytes `512MB`, and reject symlinks/ZipSlip paths |
| Missing `MASVS/MASTG` local dataset | Link out to official OWASP MASVS/MASTG URLs (no custom loader in v1) |

## Implementation Steps
1. Author `skills/shared/surfaces/web-api.md` (complete vertical slice).
2. Author `skills/shared/surfaces/mobile.md`.
3. Author `skills/shared/surfaces/firmware-iot.md`.
4. Author `tests/benchmarks/README.md` with pinned targets and calibrated metrics.

## Test Scope
- Size: S
- `AC-1..4` -> markdown existence and section check

## Verification
- `grep -q "roe_guard" skills/shared/surfaces/web-api.md && grep -q "MASVS" skills/shared/surfaces/mobile.md && grep -q "binwalk" skills/shared/surfaces/firmware-iot.md && grep -q "120s" skills/shared/surfaces/firmware-iot.md && grep -q "CWE-1194" skills/shared/surfaces/firmware-iot.md && grep -q "recall" tests/benchmarks/README.md && echo OK` -> `OK`

## Risk Assessment
- Benchmark recall/FP targets are evaluated after cloning external benchmark apps; pin exact release tags inside `tests/benchmarks/README.md`.
