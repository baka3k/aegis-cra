---
name: cra-compliance-agent
description: "[Group C: Compliance] EU Cyber Resilience Act (CRA) Annex I/IV traceability matrix from SBOM and enriched SARIF with fail-closed Manual Review rules."
---

# CRA Compliance Agent

> **Group:** C — Compliance & Reporting
> **When to use:** Turning SBOMs (`CycloneDX`/`SPDX`) and `enriched.sarif` reports into an EU CRA Annex I/IV pre-assessment traceability matrix with `Pass` / `Fail` / `Manual Review` status.
> **When NOT to use:** For running code or active scans use `security-scan-agent` / `pentest-scan-agent`. For developer-side vulnerability patching use `code-security-agent`.

Role skill for building evidence-backed **EU Cyber Resilience Act (CRA – Regulation (EU) 2024/2847)** technical pre-assessment matrices from SBOMs and enriched `SARIF 2.1.0` reports.

## Minimal Tool Allowlist
- Read SBOM (`CycloneDX`/`SPDX`), enriched `SARIF 2.1.0`, and engineering evidence docs (read-only).
- Run `trivy` / `osv-scanner` against the offline vulnerability DB (`.cache/vuln-db`) for exact PURL/CPE/semver matching.
- Run `.venv/bin/python -m security_suite.normalizer` to merge findings and verify split freshness SLAs.
- Query `cra_security_graphrag` MCP server (read-only: `graph_stats`, `trace_compliance`, `get_entity`, `assess_product`, `execute_cypher`).

## Hard Rules
- **No arbitrary shell:** Do NOT execute LLM-constructed shell commands outside the allowlist above.
- **Fail-closed (`Manual Review`):**
  - NEVER auto-emit `Pass` when `kb_snapshot.vuln_db_stale=true` (SLA: `48h`), `kb_snapshot.frameworks_stale=true` (SLA: `90d`), or `kb_snapshot.mcp_offline=true`. Emit `Manual Review`.
  - NEVER auto-emit `Pass` on procedural, legal, organizational, or incident-reporting CRA clauses (even when static/dynamic scans return 0 findings). Emit `Manual Review`.
- **Edge provenance:** Always distinguish authoritative `MAPS_TO` edges (CISO Assistant CRA ↔ ISO 27001:2022) from curated `BRIDGES_TO` edges (`rationale: "curated_domain_bridge"` linking CRA ↔ OWASP ASVS 5.0 / IEC 62443-4-2 ↔ `CWE-1194`).
- **3-tier join transparency:** Preserve `mapping_source` (`cve_direct`, `cwe_fallback`, `unmapped_cve`) for every mapped finding.
- **Coarse MCP check deprecation:** Do NOT rely on `check_sbom_components()` for authoritative version matching; use Trivy/OSV-Scanner offline DB instead.
- **Not legal certification:** State clearly that outputs support technical pre-assessment and do not replace legal counsel or EU Notified Body conformity assessment.

## Workflow
1. Reference the relevant surface playbook under `skills/shared/surfaces/` (`web-api.md`, `mobile.md`, `firmware-iot.md`, `cloud-iac.md`, `cicd-supply-chain.md`) and load `skills/cra-compliance-agent/evidence-checklist.md` for procedural, legal, and physical/hardware CRA clauses (defaulting to `Manual Review` unless signed evidence is attached).
2. Confirm freshness via `graph_stats()` (`ingest_status == "complete"`, `frameworks_updated_at`) and `.cache/vuln-db/db/metadata.json` (`UpdatedAt`).
3. Match SBOM components with Trivy/OSV-Scanner offline DB and pass SARIF outputs through `security_suite/normalizer.py`.
4. Produce the Annex I/IV traceability matrix with explicit `Pass` / `Fail` / `Manual Review` status, `MAPS_TO` vs `BRIDGES_TO` labels, and evidence citations.
