---
title: Security Agent Suite Implementation Plan
description: Phased implementation of EGM-reviewed fixes and 3-role security agent suite on cra_security_graphrag
status: completed
priority: P1
effort: large
branch: main
tags: [security, graphrag, mcp, sarif, roe-guard, cra]
blockedBy: []
blocks: []
created: 2026-12-30
commit: 6db5a31
---

# Plan

Implementation plan distilled from `docs/designs/security-agent-suite.md` and EGM Goldfish Reviews (Stages 5–9), keeping Stage 8 minimalism cuts.

## Overview

Harden `cra_security_graphrag` first (Phases 0–1), establish shared SARIF/ROE contracts and deterministic safety/enrichment modules (Phase 2), then ship 3 isolated role skills, 3 surface playbooks, and open-source benchmarks (Phase 3).

## Design Decisions & Exclusions

* **Rationale:**
  * Separate read-only knowledge layer (`cra_security_graphrag`) from deterministic execution runners and policy proxy (`roe_guard`) to minimize prompt-injection blast radius.
  * Exact PURL/CPE/semver matching uses Trivy/OSV-Scanner offline DB alongside FalkorDB (`OQ2` Option B), with `--skip-cve-embed` default and 3-tier join fallback (`cve_direct` -> `cwe_fallback` -> `unmapped_cve`).
  * `roe_guard` enforces HTTP/HTTPS rules via a loopback policy proxy (`ssh-keygen -Y verify` + `allowed_signers` per `OQ1` Option A); `nmap` is restricted to `staging`/allowlisted lab targets.
  * Split freshness SLAs (`vuln_db_updated_at`: `48h` from `.cache/vuln-db/db/metadata.json`; `frameworks_updated_at`: `90d` from `:DatasetMeta.last_ingested_at`) replace the design doc's single `24h` gate to prevent false `Manual Review` blocks.
* **Excluded (`Out of Scope`):**
  * Container/eBPF sandbox orchestration, formal `status` state machine, 2PC atomic rollback across 3 local caches, `MASVS/MASTG` loader, bespoke non-SARIF tool adapters (`MobSF`/`binwalk`/`Cppcheck`), and cron auto-sync daemon (deferred per EGM Stage 8 & Red-Team Round 1).

## Phases

| Phase | Name | Type | Depends | Status |
| :--- | :--- | :--- | :--- | :--- |
| [P01](./phase-01-mcp-fixes.md) | Fix MCP query defects | feature | P02, P03 | Completed |
| [P02](./phase-02-graph-ingest.md) | Upgrade graph builder ingest | feature | P03 | Completed |
| [P03](./phase-03-sync-makefile.md) | Update dataset sync Makefile | feature | - | Completed |
| [P04](./phase-04-contracts.md) | Define SARIF ROE schemas | contract | - | Completed |
| [P05](./phase-05-normalizer.md) | Build SARIF-first normalizer | feature | P01, P04 | Completed |
| [P06](./phase-06-roe-guard.md) | Build ROE loopback proxy | feature | P03, P04 | Completed |
| [P07](./phase-07-role-skills.md) | Author three role skills | feature | P05, P06 | Completed |
| [P08](./phase-08-playbooks-bench.md) | Author surface playbooks benchmarks | feature | P07 | Completed |
| [P09](./phase-09-e2e-verify.md) | Run end-to-end smoke verification | test | P01, P03, P05, P06, P08 | Completed |

## Red Team Review

* **Round 1 (5 lenses):** Baseline `B1=6, B2=5, B3=5, B4=6, B5=6` (`28/50` Layer B + `48/50` Layer A = `76/100`). Applied all Critical/High fixes inline (`surface_mode`, `remediation_ref`, HTTPS `CONNECT` fail-closed, DNS pinning/IP encodings, `ThreadingHTTPServer`/semaphore/timeouts/`Lock`/atomic `os.replace()`, `:DatasetMeta.ingest_status`, split `48h`/`90d` SLA parity, pinned CLI `allowed_signers`/namespace, recursive secret redaction, `fastmcp.Client` + circuit breaker, Cypher hardening + `full_hw_only` + `RELATED_WEAKNESS*0..1`, `P03` `deps`/`doctor` `[WARN]`, stronger verification).
* **Round 2 (5 lenses — final, max 2 rounds):** `B1=8, B2=8, B3=8, B4=8, B5=7` (**`39/50` Layer B**, **`0 Critical`** + `48/50` Layer A = **`87/100`**). Residual items fixed inline after Round 2: fixed `P06` `Risk Assessment` HTTPS `CONNECT` sentence (strict `403` in `production` without MITM CA), added `--allow-private-upstream` (forbidden in `production`), per-request `expiry_timestamp` + regular-file non-symlink checks on `signature_path`/`allowed_signers_path`, complete `staging_replay.sarif` defaults + `Draft202012Validator` test, `P04.depends_on: [P03]` + `remediation_ref` type, `frameworks_stale` in `P05`/`P07`, `P01` trailing comment/`;` strip before `LIMIT`, and `P02`/`P03`/`P05` cumulative byte caps + atomic XML extract. *(Note: `max 2` rounds reached; remaining architectural note is `P06`/`P02` size density deferred to keep phase IDs stable.)*

## Evidence Summary

* `base_commit`: `8bbab94`
* `worktree`: `dirty (docs/designs/security-agent-suite.md)`
* `excavator`: `skipped` (all target files read directly)
* **Verified anchors:**
  * `cra_graphrag_mcp.py:232` (`trace_compliance` `rel_filter` missing `CHILD_OF`/`HAS_CHAPTER`)
  * `cra_graphrag_mcp.py:289` (`assess_product` `CWEView`/`BRIDGES_TO` hop mismatch)
  * `cra_graphrag_mcp.py:338-359` (`search_cves` Qdrant CVE pre-filter returns empty with `--skip-cve-embed`)
  * `cra_graphrag_mcp.py:497-507` (`execute_cypher` regex + post-fetch `[:limit]`)
  * `ingest_graph_rag.py:29-31, 285` (missing `STATS_PATH`, existing `--skip-cve-embed`)
  * `scripts/sync_datasets.sh:38, 44-49` (`CheatSheetSeries/cheatsheets/`, `owasp-fstm`, `owasp-istg`)
  * `Makefile:2, 26, 33, 48-55` (`.PHONY`, `deps` missing `pyyaml`/`pytest`/`jsonschema`, `py_compile`, `doctor`)

## Completion Notes

- **Status:** `completed` · **Commit:** `6db5a31` · **Verification:** `none`
