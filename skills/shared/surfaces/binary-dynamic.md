# Surface Playbook: Binary & Dynamic Instrumentation (`binary-dynamic`)

Playbook for local/lab-only dynamic binary instrumentation (`frida`, `objection`), reverse engineering (`ghidra`), and native fuzzing (`AFL++`, `libFuzzer`).

> **STRICT ENVIRONMENT GUARDRAIL:** Dynamic instrumentation (`frida`, `objection`), decompilation (`ghidra`), and fuzzing (`AFL++`, `libFuzzer`) are **STRICTLY RESTRICTED** to `local`, `staging`, or isolated lab environments/test devices. Never attach instrumentation or fuzzers to `production` hosts or live user devices.

## 1. Static / SCA Runner Profiles (SARIF 2.1.0)
- **Native / Binary Static Analysis:**
  - `cppcheck` / `semgrep scan --config p/c --sarif -o reports/binary-semgrep.sarif <src>`
  - Headless `ghidra` (`analyzeHeadless`) script exports for stripped binaries, symbol/crypto-API audits, and hardcoded key detection.
- **Mobile / Native Binary Hygiene:**
  - Check PIE, stack canaries, NX/DEP, RELRO, and debug symbols (`checksec` / `rabin2`).

Normalize & enrich:
```bash
.venv/bin/python -m security_suite.normalizer \
  --input reports/*.sarif --output reports/enriched-binary-dynamic.sarif \
  --env local --surface binary-dynamic --surface-mode code_security
```

## 2. Dynamic / Active Profiles (`local` / `staging` / isolated lab ONLY)
- **Mobile Dynamic Instrumentation:** `frida` / `objection` on lab emulators or rooted/jailbroken test devices only (SSL pinning bypass, keystore/keychain inspection, IPC/WebView hooks).
- **Fuzzing (`AFL++` / `libFuzzer`):** Run in isolated local/CI containers with ASan/UBSan enabled against non-production harnesses and bounded corpus/time limits.
- Any live backend API calls triggered during dynamic mobile/binary testing must route through `roe_guard.py proxy --surface binary-dynamic` in `staging`/`local`.

## 3. Knowledge Base Queries (`cra_security_graphrag`)
- Map findings via `trace_compliance()` and `assess_product()` to:
  - **MITRE CWE-1194** / memory-safety CWEs (`CWE-119`, `CWE-120`, `CWE-416`, `CWE-787`)
  - **OWASP MASVS / MASTG** (`masvs:*`) for mobile binary & runtime protections
  - **OWASP FSTM** (`fstm:*`) & **IEC 62443-4-2** for embedded binaries.

## 4. Safety Limits & Timeouts
- `AFL++` / `libFuzzer`: explicit `-max_total_time=300` (5m) and memory cap (`-rss_limit_mb=2048`) per harness run.
- `analyzeHeadless` (Ghidra): `timeout 600s` per binary; never execute untrusted sample binaries directly on the host OS without container/VM isolation.
