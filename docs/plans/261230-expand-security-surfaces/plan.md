---
title: Expand Security Suite Surfaces & CRA Evidence Checklist
description: Add cloud-iac, cicd-supply-chain, network-ot, binary-dynamic playbooks and CRA procedural/physical evidence checklist
status: completed
priority: P2
effort: medium
branch: main
tags: [security, surfaces, sarif, roe-guard, cra, playbooks]
blockedBy: []
blocks: []
created: 2026-12-30
commit: 3603596
verify: ./verify/261230-1615-expand-security-surfaces/report.json
---

# Plan

Extend the v1 security agent suite (`web-api`, `mobile`, `firmware-iot`) to cover the 5 remaining security scenarios without weakening `roe_guard.py` production blocks or `cra-compliance-agent` fail-closed rules.

## Overview

Update the `surface` enum contract in `schemas/cra_security_sarif.schema.json`, `security_suite/normalizer.py`, and `security_suite/roe_guard.py` (P01), author the 4 new surface playbooks plus the CRA organizational/physical evidence checklist (P02), wire them into the 3 role skills (P03), and verify with unit + e2e smoke tests (P04).

## Design Decisions & Exclusions

* **Rationale:**
  * Reuse the existing SARIF 2.1.0 -> `security_suite/normalizer.py` pipeline for `cloud-iac` (`trivy config`, `checkov`, `kubescape`) and `cicd-supply-chain` (`zizmor`, `actionlint`, `gitleaks`, `cosign verify`) instead of building custom parsers.
  * Keep `network-ot` (`nmap`, non-HTTP `nuclei`, MQTT/BLE/Modbus) and `binary-dynamic` (`frida`, `objection`, `ghidra`, `AFL++`/`libFuzzer`) strictly restricted to `local`/`staging`/isolated lab environments; `roe_guard.py` production HTTP-only invariants remain unchanged.
  * Represent procedural, legal, and physical hardware CRA obligations via a structured `evidence-checklist.md` referencing `cra-datasets/` templates while preserving fail-closed `Manual Review` whenever automated/signed evidence is missing.
* **Excluded (`Out of Scope`):**
  * Implementing custom non-HTTP proxy protocols in `roe_guard.py`, installing heavy external binaries (`ghidra`, `AFL++`, `frida`) automatically, or auto-passing legal/physical CRA clauses without human sign-off.

## Phases

| Phase | Name | Type | Depends | Status |
| :--- | :--- | :--- | :--- | :--- |
| [P01](./phase-01-surface-contracts.md) | Extend surface enum contracts | contract | - | Completed |
| [P02](./phase-02-surface-playbooks.md) | Author new playbooks checklist | feature | P01 | Completed |
| [P03](./phase-03-update-role-skills.md) | Update role skill allowlists | feature | P01, P02 | Completed |
| [P04](./phase-04-surface-tests.md) | Add surface verification tests | test | P01, P02, P03 | Completed |

## Evidence Summary

* `base_commit`: `21a410d`
* `worktree`: `dirty (docs/plans/261230-expand-security-surfaces/)`
* `excavator`: `skipped` (all target files inspected directly)
* **Verified anchors:**
  * `schemas/cra_security_sarif.schema.json:47-49` (`surface` enum: `web-api`, `mobile`, `firmware-iot`)
  * `security_suite/normalizer.py:474` (`--surface` argparse `choices`)
  * `security_suite/roe_guard.py:771` (`--surface` argparse `choices` for `proxy`)
  * `tests/test_e2e_smoke.py:210-220` (`test_e2e_skill_playbook_and_meta_contract`)

## Completion Notes

- **Status:** `completed` · **Commit:** `3603596` · **Verification:** [verify/261230-1615-expand-security-surfaces/report.json](./verify/261230-1615-expand-security-surfaces/report.json) (`PASS`)
