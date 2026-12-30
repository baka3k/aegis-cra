## Threat Note
- **Assets:** `roe_guard.py` production enforcement boundary, SARIF 2.1.0 enrichment pipeline (`normalizer.py`), CRA compliance matrix (`evidence-checklist.md`), and agent tool allowlists (`SKILL.md`).
- **Threats:** Bypass of production HTTP-only restrictions via new `network-ot`/`binary-dynamic` surfaces; false `Pass` on procedural/physical CRA clauses; arbitrary shell execution via expanded scanner allowlists.
- **Mitigations:** `roe_guard.py` `check_cmd` and `ROEPolicy` remain unchanged and enforce production blocks regardless of `--surface`; `network-ot.md` and `binary-dynamic.md` mandate `local`/`staging`/isolated lab only; `evidence-checklist.md` defaults all 13 clauses to `Manual Review`; `SKILL.md` hard rules preserve strict tool allowlists and fail-closed gates.
- **Residual risk:** Low — static/local scanner execution still relies on operator/agent adherence to playbook timeouts and container/VM isolation for untrusted binaries (`binary-dynamic.md`).
- **Findings:** critical=0 high=0 medium=0
