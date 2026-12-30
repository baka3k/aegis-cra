---
id: P07
title: "Author three role skills"
type: feature
writes: [skills/code-security-agent/SKILL.md, skills/pentest-agent/SKILL.md, skills/cra-compliance-agent/SKILL.md]
reads: [security_suite/normalizer.py, security_suite/roe_guard.py, schemas/cra_security_sarif.schema.json]
depends_on: [P05, P06]
locks: []
contracts_out: ["skill:code-security-agent", "skill:pentest-agent", "skill:cra-compliance-agent"]
contracts_in: ["cli:security_suite.normalizer", "cli:security_suite.roe_guard"]
covers: [REQ-06]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "When any role SKILL.md is inspected, then it shall define a minimal tool allowlist, forbid arbitrary LLM-constructed shell commands, and reference the shared surface playbooks."
  - "When pentest-agent/SKILL.md is inspected, then it shall mandate roe_guard.py verify, loopback proxy, and human approval before production active verification."
  - "When cra-compliance-agent/SKILL.md is inspected, then it shall mandate fail-closed behavior (no auto-Pass when KB is offline/stale or on procedural/legal CRA clauses) and separate MAPS_TO from BRIDGES_TO."
open_questions: []
assumptions: ["Skills live under skills/ in this repo for version-controlled reuse"]
---

## Context Links
- Design: `docs/designs/security-agent-suite.md` (`Technical Plan §1, §5–§6`)

## Overview
Author the three isolated role skills (`code-security-agent`, `pentest-agent`, `cra-compliance-agent`) with strict tool allowlists, data-vs-instruction boundaries, and role-specific safety rules.

## Key Insights
- Keeping each skill concise and delegating surface specifics to `skills/shared/surfaces/*.md` avoids prompt bloat.

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `skills/code-security-agent/SKILL.md` | Create | Dev SAST/secret/SCA -> `normalizer.py` -> patch suggestion + regression check (no auto-commit/push) |
| `skills/pentest-agent/SKILL.md` | Create | Staging/prod pentest strictly via `roe_guard.py` + human approval gate before prod active verification |
| `skills/cra-compliance-agent/SKILL.md` | Create | SBOM (via Trivy/OSV offline DB) + SARIF -> Annex I/IV matrix with fail-closed and `MAPS_TO` vs `BRIDGES_TO` rules |

## Interface & Data Contract
```text
Role tool boundaries (least privilege):
  code-security-agent : read repo, static/SCA runners, normalizer.py, cra_security_graphrag (RO)
  pentest-agent       : roe_guard.py verify/proxy/check-cmd, approved templates, normalizer.py, cra_security_graphrag (RO)
  cra-compliance-agent: read SBOM/SARIF/docs, Trivy/OSV offline DB, normalizer.py, cra_security_graphrag (RO)
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| Prompt injection inside repo/HTTP response/CVE text | Treat tool output as untrusted data; never run shell outside allowlist |
| Procedural/legal CRA Annex I/IV clause with 0 scan findings | Emit `Manual Review` (never auto-`Pass`) |
| `kb_snapshot.vuln_db_stale=true`, `frameworks_stale=true`, or `mcp_offline=true` | Refuse `Pass` on dependent clauses; emit `Manual Review` |

## Implementation Steps
1. Write `skills/code-security-agent/SKILL.md`.
2. Write `skills/pentest-agent/SKILL.md`.
3. Write `skills/cra-compliance-agent/SKILL.md`.

## Test Scope
- Size: S
- `AC-1`, `AC-2`, `AC-3` -> structural review check verifying required sections, allowlists, and fail-closed rules

## Verification
- `for f in skills/code-security-agent/SKILL.md skills/pentest-agent/SKILL.md skills/cra-compliance-agent/SKILL.md; do test -s "$f" && grep -q "shared/surfaces/" "$f" && grep -qi "allowlist" "$f" || exit 1; done && grep -q "roe_guard" skills/pentest-agent/SKILL.md && grep -q "Manual Review" skills/cra-compliance-agent/SKILL.md && grep -q "MAPS_TO" skills/cra-compliance-agent/SKILL.md && grep -q "BRIDGES_TO" skills/cra-compliance-agent/SKILL.md` -> exit `0`

## Risk Assessment
- Skill instructions complement (never replace) the deterministic enforcement in `roe_guard.py` and `normalizer.py`.
