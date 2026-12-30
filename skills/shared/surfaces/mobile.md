# Surface Playbook: Mobile (`mobile`)

Thin v1 playbook covering Android (APK/AAB) and iOS (IPA) static analysis and SCA.

## 1. Static / SCA Runner Profiles (SARIF 2.1.0)
- **MobSF Static Analysis:** Run static scan locally; export findings and convert to SARIF if feeding `normalizer.py`.
- **jadx (Android decompile):** Decompile locally for read-only Semgrep inspection.
- **Semgrep (Mobile rules):** `semgrep scan --config p/java --config p/swift --sarif -o reports/mobile-semgrep.sarif`
- **OSV-Scanner (SCA):** `osv-scanner scan --format sarif --output reports/mobile-osv.sarif .`

## 2. Dynamic / Active Profiles
- **MobSF dynamic analysis:** Optional and **manual** on a local emulator/lab device only (out of scope for automated production runs in v1).
- Backend API traffic follows `skills/shared/surfaces/web-api.md` via `roe_guard.py`.

## 3. Knowledge Base Queries (`cra_security_graphrag`)
- External **OWASP MASVS / MASTG** references (no dedicated local loader in v1):
  - MASVS: https://mas.owasp.org/MASVS/
  - MASTG: https://mas.owasp.org/MASTG/
- Trace backend/API/crypto findings to OWASP ASVS 5.0 (`V6`, `V7`, `V8`, `V11`, `V12`) and CRA Annex I via `trace_compliance()`.

## 4. Safety Limits & Timeouts
- Static decompile output capped to workspace temp dir; never commit extracted binaries/APKs.
- Do not attach dynamic instrumentation to production user devices or out-of-scope backend hosts.
