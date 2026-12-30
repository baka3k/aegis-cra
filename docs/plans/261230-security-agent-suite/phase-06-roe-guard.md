---
id: P06
title: "Build ROE loopback proxy"
type: feature
writes: [security_suite/roe_guard.py, tests/test_roe_guard.py]
reads: [schemas/roe_manifest.schema.json, schemas/cra_security_sarif.schema.json, security_suite/__init__.py]
depends_on: [P03, P04]
locks: []
contracts_out: ["cli:security_suite.roe_guard"]
contracts_in: ["schema:roe_manifest", "schema:cra_security_sarif"]
covers: [REQ-05]
inputs: [docs/designs/security-agent-suite.md]
acceptance_criteria:
  - "Given an expired ROE manifest or invalid OpenSSH signature against allowed_signers, when roe_guard.py verifies the manifest, then it refuses to start and exits non-zero."
  - "Given a production ROE manifest, when an HTTP request targets an out-of-scope host, redirect outside allowlist, excluded_path, metadata IP 169.254.169.254, disallowed method, or blocked_payload_classes pattern, then the proxy returns 403, writes a SHA-256 JSONL audit entry, and appends blocked_pending_replay to staging_replay.sarif."
  - "When ROE_KILL_SWITCH=1 or the kill-switch file exists, then the proxy shall reject requests with 503."
  - "When non-HTTP tool nmap is checked in production mode, then roe_guard.py shall refuse execution."
open_questions: []
assumptions: ["OpenSSH ssh-keygen supporting -Y verify is installed on host macOS/Linux"]
---

## Context Links
- Design: `docs/designs/security-agent-suite.md` (`Technical Plan §4`)
- Contracts: `schemas/roe_manifest.schema.json`, `schemas/cra_security_sarif.schema.json`

## Overview
Build `security_suite/roe_guard.py` as a deterministic enforcement boundary outside the LLM: it verifies OpenSSH detached signatures (`ssh-keygen -Y verify`), runs a **loopback HTTP/HTTPS enforcing proxy** (used by `nuclei`, `OWASP ZAP`, `ffuf` via proxy flags), enforces `target_allowlist`/`excluded_paths`/`max_rps`/`allowed_http_methods`/`blocked_payload_classes`, pins DNS resolution to block `169.254.169.254`, handles kill-switch, writes redacted append-only JSONL audit logs, and emits `staging_replay.sarif`.

## Key Insights
- A CLI wrapper alone cannot inspect sockets, redirects, or payloads inside child binaries; a loopback HTTP proxy gives real runtime enforcement without container/eBPF complexity.
- `nmap` does not speak HTTP proxy -> restricted to `staging`/allowlisted lab targets in v1.

## File Changes

| File | Action | Purpose |
| :--- | :--- | :--- |
| `security_suite/roe_guard.py` | Create | Signature verifier, loopback HTTP policy proxy, rate limiter, kill-switch, JSONL audit logger, `staging_replay.sarif` writer |
| `tests/test_roe_guard.py` | Create | Security & negative tests covering signature, expiry, allowlist, redirects, metadata IP, methods, blocked payloads, kill-switch, audit redaction, and `nmap` guard |

## Interface & Data Contract
```text
CLI:
  .venv/bin/python -m security_suite.roe_guard verify --manifest roe.yaml --allowed-signers /path/to/allowed_signers --namespace cra-roe
  .venv/bin/python -m security_suite.roe_guard proxy --manifest roe.yaml --allowed-signers /path/to/allowed_signers --namespace cra-roe \
    --listen 127.0.0.1:8899 --audit-log .run/roe_audit.jsonl --replay-out .run/staging_replay.sarif \
    --kill-file /abs/path/roe.kill [--allow-private-upstream] [--mitm-ca cert.pem --mitm-key key.pem]
  .venv/bin/python -m security_suite.roe_guard check-cmd --manifest roe.yaml --allowed-signers /path/to/allowed_signers --namespace cra-roe --tool nmap|nuclei|zap|ffuf -- <args>
Kill-switch:
  env ROE_KILL_SWITCH=1 OR absolute --kill-file path checked on EVERY request
Blocked payload class checks (production):
  time_based_sleep, state_changing_write, brute_force, file_upload, oob_ssrf, dos_fuzz
```

## Edge Cases & Error Matrix

| Case | Expected Behavior / Error Code |
| :--- | :--- |
| Invalid signature / wrong namespace / expired / symlink manifest, `signature_path`, or `allowed_signers_path` | Refuse start, exit `4` (regular-file non-symlink check; read manifest bytes once, verify via `stdin`; also re-check `expiry_timestamp` on **every** proxied request, returning `403` when expired) |
| HTTPS `CONNECT` in `production` without `--mitm-ca`/`--mitm-key` | Return `403` + audit log entry (never blind-tunnel L7 controls on `production`; MITM CA optional outside `production`) |
| DNS resolves to private/loopback/link-local/metadata IP (incl. IPv4-mapped IPv6, decimal/hex/octal literals, `100.64.0.0/10`, `fe80::/10`, `fc00::/7`, `::1`, `0.0.0.0/8`) | Canonicalize & validate **every** `getaddrinfo()` IP via `ipaddress` (`not ip.is_global` blocked on `production`; `--allow-private-upstream` allowed only outside `production` and still blocks `169.254.0.0/16` & `fe80::/10`); connect socket directly to validated IP preserving `Host` & TLS `server_hostname` |
| Upstream `301`/`302`/`303`/`307`/`308` redirect leaving `target_allowlist` | Block `403`, append `staging_replay.sarif` (`surface_mode='pentest'`) |
| `POST`/`PUT`/`PATCH`/`DELETE` or `X-HTTP-Method-Override` on `production` | Block `403`, append `staging_replay.sarif` |
| Path traversal / encoded `%2e%2e` matching `excluded_paths` | Normalize path before check; block `403` |
| Rate exceeds `max_rps` | Throttle or return `429` |
| `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, URL query/userinfo, body | Hash/redact in BOTH `roe_audit.jsonl` and `staging_replay.sarif` |
| Hung upstream / slowloris / audit write failure / unexpected exception | `ThreadingHTTPServer` + bounded semaphore + 5s connect/15s idle timeout + body cap + catch-all fail-closed `503` |

## Implementation Steps
1. Implement `verify_roe_manifest()`: read manifest bytes once (reject symlinks), validate JSON Schema + `expiry_timestamp`, and run `ssh-keygen -Y verify -f <cli_allowed_signers> -I <approver> -n <cli_namespace> -s <sig>` over `stdin`.
2. Implement `ThreadingHTTPServer` loopback policy proxy with bounded connection semaphore, connect/idle timeouts, byte caps, single `getaddrinfo()` DNS pinning + `ipaddress` global check (connecting TCP socket to validated IP), HTTPS MITM fail-closed rule on `production`, path normalization, `301/302/303/307/308` redirect inspection, token-bucket `max_rps`, method/`X-HTTP-Method-Override`/payload checks, absolute kill-switch check, and catch-all fail-closed `503`.
3. Implement `threading.Lock`-protected append-only JSONL audit logger (SHA-256 + redacted headers/query/body; fail-closed `503` on write error).
4. Implement atomic `staging_replay.sarif` writer (same-dir temp file + `os.replace()` with entry cap `10000`; defaults: `detected_by: ["roe_guard"]`, `surface` from CLI/`"web-api"`, `surface_mode: "pentest"`, `status: "blocked_pending_replay"`, `cwe_ids: []`, `cve_ids: []`, `cra_mappings: []`, `remediation_ref: []`, `kb_snapshot` with `mcp_offline: true` & `null` timestamps). Validate output against `schemas/cra_security_sarif.schema.json` in `test_roe_guard.py`.
5. Implement `check-cmd` rejecting `nmap` on `production`, forbidding non-HTTP `nuclei` protocol tags (`tcp`, `network`, `dns`, `ssl`, `javascript`, `code`, `file`), stripping/rejecting `NO_PROXY`, and enforcing flag allowlist (blocking proxy-override, `-config`, OOB, or arbitrary file-write flags).
6. Write unit/negative tests in `tests/test_roe_guard.py` (covering `P04` AC-3, HTTPS `CONNECT` fail-closed, alternate IP encodings, `max_rps`/`429`, redirects, `check-cmd` flags, and audit redaction).

## Test Scope
- Size: L
- `AC-1` -> `test_verify_manifest_rejects_expired_symlink_and_bad_sig`, `test_roe_schema_rejects_prod_post_missing_sig_and_wildcard`
- `AC-2` -> `test_proxy_blocks_scope_redirect_metadata_ips_methods_payloads_and_redacts_audit`, `test_proxy_blocks_prod_https_connect_without_mitm_ca`, `test_proxy_rate_limit_429`
- `AC-3` -> `test_proxy_honors_kill_switch_env_and_file`
- `AC-4` -> `test_check_cmd_blocks_nmap_and_bypass_flags_in_production`

## Verification
- `.venv/bin/python -m py_compile security_suite/roe_guard.py && .venv/bin/python -m pytest tests/test_roe_guard.py -q` -> exit `0`

## Risk Assessment
- HTTPS MITM interception requires local trust CA configuration for scanners; in `production`, HTTPS `CONNECT` without `--mitm-ca`/`--mitm-key` deterministically returns `403` (host/IP-only `CONNECT` pinning is allowed only outside `production`).
