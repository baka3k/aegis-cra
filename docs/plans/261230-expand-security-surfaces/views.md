# Views & Requirements (`261230-expand-security-surfaces`)

| ID | View | Requirement | Delivered By |
| :--- | :--- | :--- | :--- |
| `REQ-01` | `V4-WIRING` | Extend `surface` enum (`cloud-iac`, `cicd-supply-chain`, `network-ot`, `binary-dynamic`) across `schemas/cra_security_sarif.schema.json`, `security_suite/normalizer.py`, and `security_suite/roe_guard.py`. | `P01`, `P04` |
| `REQ-02` | `V1-JOURNEY` | Author `cloud-iac.md` and `cicd-supply-chain.md` playbooks with SARIF 2.1.0 scanner profiles and `cra_security_graphrag` queries. | `P02`, `P03` |
| `REQ-03` | `V5-EDGE` | Author `network-ot.md` and `binary-dynamic.md` playbooks strictly restricted to `local`/`staging`/lab while preserving `roe_guard.py` production HTTP-only blocks. | `P01`, `P02`, `P03`, `P04` |
| `REQ-04` | `V2-ACTOR` | Update `code-security-agent`, `cra-compliance-agent`, and `pentest-agent` `SKILL.md` allowlists and add `skills/cra-compliance-agent/evidence-checklist.md` (preserving fail-closed `Manual Review`). | `P02`, `P03`, `P04` |
| `REQ-05` | `V3-DATA` | Ensure `security_suite/normalizer.py` enriches and validates findings for all 7 `--surface` values against `schemas/cra_security_sarif.schema.json`. | `P01`, `P04` |
| `REQ-06` | `V6-OPS` | Verify all 7 surfaces, production safety blocks, and playbook contracts via automated unit and smoke tests. | `P04` |

## Deferred / Excluded
- Custom non-HTTP proxy protocols in `roe_guard.py` (stays HTTP-only in production).
- Automatic installation of heavy binaries (`ghidra`, `AFL++`, `frida`).
- Auto-passing procedural, legal, or physical CRA obligations without signed/structured human evidence.
