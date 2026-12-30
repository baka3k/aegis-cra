---
id: P04
title: "Define SARIF ROE schemas"
type: contract
writes: [schemas/cra_security_sarif.schema.json, schemas/roe_manifest.schema.json, security_suite/__init__.py]
reads: []
depends_on: []
locks: []
contracts_out: ["schema:cra_security_sarif", "schema:roe_manifest"]
contracts_in: []
covers: [REQ-03]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "Given a SARIF extension object from SAST (no roe_ref/purl/cve_ids), when validated against cra_security_sarif.schema.json, then it passes."
  - "Given a Pentest production finding missing roe_ref, when validated against cra_security_sarif.schema.json, then validation fails."
  - "Given a ROE manifest for production with allowed_http_methods containing POST or missing signature_path, when validated against roe_manifest.schema.json, then validation fails."
open_questions: []
assumptions: ["OpenSSH ssh-keygen -Y verify with allowed_signers is the sole signature standard (OQ1 Option A)"]
---

## Context Links
- Design: `docs/designs/security-agent-suite.md` (`Technical Plan §3–§4`)

## Overview
Define the two shared JSON Schema contracts (`cra_security_sarif.schema.json` and `roe_manifest.schema.json`) and initialize the `security_suite` Python package.

## Key Insights
- `finding_key` MUST omit `source_tool` so cross-tool findings deduplicate cleanly; `tool_instance_id` preserves provenance.
- `status` is a flat enum (no formal state machine in v1).
- `kb_snapshot` splits `vuln_db_updated_at` (24–48h SLA) from `frameworks_updated_at` (30–90d / pinned).

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `schemas/cra_security_sarif.schema.json` | Create | JSON Schema Draft 2020-12 for `result.properties.cra_security` |
| `schemas/roe_manifest.schema.json` | Create | JSON Schema Draft 2020-12 for ROE manifest (`staging`/`production`) |
| `security_suite/__init__.py` | Create | Package marker exposing version constant |

## Interface & Data Contract
```json
{
  "cra_security_required_always": [
    "finding_key", "tool_instance_id", "detected_by",
    "environment", "surface", "surface_mode", "status",
    "cwe_ids", "cve_ids", "remediation_ref",
    "evidence", "cra_mappings", "kb_snapshot"
  ],
  "surface_mode_enum": ["code_security", "pentest", "compliance"],
  "remediation_ref_type": "array<string> (may be empty [])",
  "cra_security_nullable": ["affected_component_purl", "affected_component_cpe", "roe_ref"],
  "conditional_rule": "If environment == 'production' and surface_mode == 'pentest', roe_ref must be non-null",
  "kb_snapshot_fields": ["vuln_db_updated_at", "frameworks_updated_at", "vuln_db_stale", "frameworks_stale", "mcp_offline"],
  "status_enum": ["open", "manual_review", "blocked_pending_replay", "fixed", "false_positive", "accepted_risk"],
  "mapping_source_enum": ["cve_direct", "cwe_fallback", "unmapped_cve"],
  "blocked_payload_classes_enum": ["time_based_sleep", "state_changing_write", "brute_force", "file_upload", "oob_ssrf", "dos_fuzz"]
}
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| `source_tool` included in `finding_key` inputs | Prevented by contract docs & `normalizer.py` tests |
| `roe_manifest` with `env: production` and `POST`/`DELETE` in `allowed_http_methods` | Schema validation fails (`enum: ["GET", "HEAD", "OPTIONS"]`) |
| `roe_manifest` tries to override signer file/namespace | Schema omits `allowed_signers_path`/`signature_namespace` (pinned as trusted CLI args in `P06`) |
| `target_allowlist` entry containing wildcard `*` | Schema pattern rejects bare/wildcard hostnames |

## Implementation Steps
1. Author `schemas/cra_security_sarif.schema.json` with `surface_mode`, `remediation_ref`, conditional `if/then` for `roe_ref`, split `kb_snapshot` timestamps, and `detected_by` array.
2. Author `schemas/roe_manifest.schema.json` with `signature_path` (OpenSSH detached sig; `allowed_signers_path` & `signature_namespace` are NOT read from untrusted manifest) and strict `production` method enum.
3. Create `security_suite/__init__.py`.

## Test Scope
- Size: S
- `AC-1`, `AC-2` -> verified inline in `## Verification` + full test in `P05` (`test_schema_rejects_prod_pentest_without_roe_ref`)
- `AC-3` -> verified inline in `## Verification` + full test in `P06` (`test_roe_schema_rejects_prod_post_missing_sig_and_wildcard`)

## Verification
- `.venv/bin/python -c "import json, pathlib; [json.loads(pathlib.Path(p).read_text()) for p in ('schemas/cra_security_sarif.schema.json','schemas/roe_manifest.schema.json')]" && echo OK` -> exit `0` *(full `Draft202012Validator` meta + negative tests run in `P05` & `P06` after `P03` installs `jsonschema`)*

## Risk Assessment
- Strict schema prevents drift between producers (`normalizer`, `roe_guard`) and consumers (3 role skills).
