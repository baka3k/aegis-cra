# PR Verification Bundle

- **Plan:** `docs/plans/261230-expand-security-surfaces/plan.md`
- **Run Dir:** `docs/plans/261230-expand-security-surfaces/verify/261230-1615-expand-security-surfaces`
- **Base Commit:** `21a410d`
- **Head Commit:** `36035967a4101a5ef5800e37d889f53597381d40`
- **Verdict:** `PASS`
- **Risk Touched:** `true`
- **Rollback:** `git revert --no-edit 3603596`

## Changed Files

| Path | Status | + | - |
|---|---|---:|---:|
| `schemas/cra_security_sarif.schema.json` | M | 9 | 1 |
| `security_suite/normalizer.py` | M | 13 | 1 |
| `security_suite/roe_guard.py` | M | 13 | 1 |
| `skills/code-security-agent/SKILL.md` | M | 4 | 1 |
| `skills/cra-compliance-agent/SKILL.md` | M | 1 | 1 |
| `skills/cra-compliance-agent/evidence-checklist.md` | A | 38 | 0 |
| `skills/pentest-agent/SKILL.md` | M | 3 | 0 |
| `skills/shared/surfaces/binary-dynamic.md` | A | 34 | 0 |
| `skills/shared/surfaces/cicd-supply-chain.md` | A | 43 | 0 |
| `skills/shared/surfaces/cloud-iac.md` | A | 39 | 0 |
| `skills/shared/surfaces/network-ot.md` | A | 34 | 0 |
| `tests/test_e2e_smoke.py` | M | 12 | 0 |
| `tests/test_normalizer.py` | M | 33 | 0 |
| `tests/test_roe_guard.py` | M | 24 | 0 |

## Risk Paths

- `security_suite/normalizer.py`
- `security_suite/roe_guard.py`

## Threat Note

- **Assets:** ** `roe_guard.py` production enforcement boundary, SARIF 2.1.0 enrichment pipeline (`normalizer.py`), CRA compliance matrix (`evidence-checklist.md`), and agent tool allowlists (`SKILL.md`).
- **Threats:** ** Bypass of production HTTP-only restrictions via new `network-ot`/`binary-dynamic` surfaces; false `Pass` on procedural/physical CRA clauses; arbitrary shell execution via expanded scanner allowlists.
- **Mitigations:** ** `roe_guard.py` `check_cmd` and `ROEPolicy` remain unchanged and enforce production blocks regardless of `--surface`; `network-ot.md` and `binary-dynamic.md` mandate `local`/`staging`/isolated lab only; `evidence-checklist.md` defaults all 13 clauses to `Manual Review`; `SKILL.md` hard rules preserve strict tool allowlists and fail-closed gates.
- **Residual risk:** ** Low — static/local scanner execution still relies on operator/agent adherence to playbook timeouts and container/VM isolation for untrusted binaries (`binary-dynamic.md`).
- **Findings:** ** critical=0 high=0 medium=0

## Evidence Files

- [evidence/cli-help.txt](evidence/cli-help.txt)
- [evidence/e2e-cli.log](evidence/e2e-cli.log)
- [evidence/pytest.log](evidence/pytest.log)

