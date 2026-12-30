---
id: P09
title: "Run end-to-end smoke verification"
type: test
writes: [tests/test_e2e_smoke.py]
reads: [Makefile, schemas/cra_security_sarif.schema.json, schemas/roe_manifest.schema.json, cra_graphrag_mcp.py, security_suite/normalizer.py, security_suite/roe_guard.py, skills/code-security-agent/SKILL.md, skills/pentest-agent/SKILL.md, skills/cra-compliance-agent/SKILL.md, skills/shared/surfaces/web-api.md, tests/benchmarks/README.md]
depends_on: [P01, P03, P05, P06, P08]
locks: []
contracts_out: []
contracts_in: ["cli:security_suite.normalizer", "cli:security_suite.roe_guard", "api:graph_stats_meta"]
covers: [REQ-09]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "Given sample SARIF inputs from two tools, when test_e2e_smoke.py executes normalizer.py with a stub MCP Streamable HTTP server, then output validates against cra_security_sarif.schema.json with cross-tool dedup and 3-tier fallback."
  - "Given a temporary OpenSSH keypair and production ROE manifest, when test_e2e_smoke.py runs roe_guard.py proxy in loopback mode, then disallowed requests return 403 and emit redacted JSONL audit entries plus staging_replay.sarif."
  - "When test_e2e_smoke.py checks api:graph_stats_meta shape parity and required skill/playbook markers, then all assertions shall pass."
  - "When make test runs across all unit and smoke tests, then pytest shall exit 0."
open_questions: []
assumptions: ["Unit and smoke tests run offline without requiring live FalkorDB/Qdrant services"]
---

## Context Links
- Plan: `docs/plans/261230-security-agent-suite/plan.md`

## Overview
Add an automated end-to-end smoke test suite tying together `normalizer.py`, `roe_guard.py`, JSON Schema validation, and the `CWE-1194` GraphRAG contract without requiring external benchmark apps or live databases.

## Key Insights
- Keeping E2E smoke tests self-contained with ephemeral OpenSSH keys and stub HTTP servers makes `make test` deterministic in CI and local dev.

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `tests/test_e2e_smoke.py` | Create | End-to-end offline smoke suite chaining schemas, `normalizer.py`, `roe_guard.py`, and skill/playbook presence checks |

## Interface & Data Contract
```text
pytest marker: default (runs in `make test` without `-m integration`)
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| `ssh-keygen` unavailable on minimal CI container | Skip only the signature subprocess test with explicit reason (never silently pass) |

## Implementation Steps
1. Write `tests/test_e2e_smoke.py` exercising `normalizer.py` CLI, `roe_guard.py` verify + loopback proxy, schema validation, and required skill/playbook files.
2. Run full offline suite via `make test`.

## Test Scope
- Size: M
- `AC-1` -> `test_e2e_normalizer_dedup_and_schema`
- `AC-2` -> `test_e2e_roe_guard_loopback_proxy_audit_and_replay`
- `AC-3` -> `test_e2e_skill_playbook_and_meta_contract`
- `AC-4` -> `make test`

## Verification
- `make test` -> exit `0`

## Risk Assessment
- Smoke tests validate contract wiring and enforcement logic; external benchmark recall/FP metrics remain covered by `tests/benchmarks/README.md`.
