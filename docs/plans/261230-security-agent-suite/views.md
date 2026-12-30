# Views & Requirements — Security Agent Suite

| ID | View | Requirement | Delivered By |
| :--- | :--- | :--- | :--- |
| `REQ-01` | `V1-JOURNEY` | Fix `assess_product()` `CWE-1194` traversal, `trace_compliance()` `CHILD_OF`/`HAS_CHAPTER`, `search_cves()` fallback without CVE embeddings, and `execute_cypher()` read-only enforcement via `ro_query`. | `P01` |
| `REQ-02` | `V3-DATA` | Ingest `CheatSheetSeries/cheatsheets/`, `owasp-fstm`, `owasp-istg`, and `cwec_latest.xml` (preserving `in_hw_view`), parse `containers.adp`, remove silent truncates, auto-detect CVE zip, and store `:DatasetMeta` timestamps with default `--skip-cve-embed`. | `P02`, `P03` |
| `REQ-03` | `V4-WIRING` | Standardize `SARIF 2.1.0` extension schema (`finding_key` without `source_tool`, `tool_instance_id`, nullable/conditional fields, flat `status` enum, split freshness timestamps) and `roe_manifest` schema (OpenSSH `allowed_signers`, `blocked_payload_classes`). | `P04` |
| `REQ-04` | `V3-DATA` | Provide SARIF-first enricher/deduplicator joining Trivy/OSV offline DB to `cra_security_graphrag` via 3-tier fallback (`cve_direct` -> `cwe_fallback` -> `unmapped_cve`) with split freshness checks and secret redaction. | `P05` |
| `REQ-05` | `V5-EDGE` | Enforce production pentest ROE rules outside the LLM via OpenSSH signature check, loopback HTTP/HTTPS egress policy proxy (DNS pinning, metadata IP/redirect/method/RPS/payload block), kill-switch, JSONL SHA-256 audit log, and `staging_replay.sarif`. | `P06` |
| `REQ-06` | `V2-ACTOR` | Deliver 3 isolated role skills (`code-security-agent`, `pentest-agent`, `cra-compliance-agent`) with strict tool allowlists, no arbitrary shell, and fail-closed CRA rules (no auto-`Pass` on procedural clauses). | `P07` |
| `REQ-07` | `V1-JOURNEY` | Provide 3 progressive-disclosure surface playbooks (`web-api`, `mobile`, `firmware-iot`) with `web-api` vertical slice first, external `MASVS/MASTG` links, and pinned open-source benchmark instructions. | `P08` |
| `REQ-08` | `V6-OPS` | Align `Makefile` (`deps`, `.PHONY`, `sync-vuln-db`, `test`, `doctor`, `py_compile`), `scripts/sync_datasets.sh` (`cwec_latest.xml`), and `README.md` with actual paths and `--skip-cve-embed` default. | `P03` |
| `REQ-09` | `V6-OPS` | Verify end-to-end integration across MCP fixes, SARIF normalizer, ROE guard proxy, and role skills via a single automated smoke test suite. | `P09` |

## Deferred / Excluded from v1 (per EGM Stage 8 & Red-Team Round 1)
- Container/eBPF/mount RO-RW runtime sandboxing and `binwalk`/`MobSF dynamic` full isolation (v1 uses separate `SKILL.md`, allowlisted runner scripts, and `timeout 120s` + size/depth caps for `binwalk`).
- Formal `status` transition engine / state machine (v1 uses a flat enum).
- Transactional / 2PC atomic rollback across FalkorDB, Qdrant, and Trivy/OSV offline DB (v1 uses single-store atomic temp-file writes and `:DatasetMeta.ingest_status`).
- Dedicated `OWASP MASVS/MASTG` dataset loader (external references only in v1).
- Bespoke native JSON/text adapters for non-SARIF tools (`MobSF`, `binwalk`, `Cppcheck`) — `normalizer.py` is SARIF-first in v1.
- Cron/CI auto-sync daemon (documented manual refresh before CRA release reports).
- Note on freshness SLA calibration: replaces the design doc's single `24h` threshold with split integer SLAs (`vuln_db_updated_at`: `48h`, `frameworks_updated_at`: `90d`).
