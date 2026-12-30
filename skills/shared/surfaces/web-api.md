# Surface Playbook: Web & API (`web-api`)

Primary v1 vertical slice covering web applications, REST/GraphQL/gRPC APIs, and backing services.

## 1. Static / SCA Runner Profiles (SARIF 2.1.0)
- **Semgrep (SAST):** `semgrep scan --config p/owasp-top-ten --sarif -o reports/semgrep.sarif`
- **Gitleaks (Secrets):** `gitleaks detect --no-git --report-format sarif --report-path reports/gitleaks.sarif`
- **Trivy (Offline SCA/SBOM):** `trivy fs --cache-dir .cache/vuln-db --offline-scan --format sarif -o reports/trivy.sarif .`
- **OSV-Scanner (SCA):** `osv-scanner scan --format sarif --output reports/osv.sarif .`

Normalize & enrich:
```bash
.venv/bin/python -m security_suite.normalizer \
  --input reports/*.sarif --output reports/enriched.sarif \
  --env local --surface web-api --surface-mode code_security
```

## 2. Dynamic / Active Profiles (`roe_guard` enforced)
- **Staging:** `roe_guard.py proxy` allows approved HTTP methods per signed ROE; route `nuclei`, `OWASP ZAP`, and `ffuf` through `http://127.0.0.1:8899`.
- **Production (safe read-only flags only):**
  - Only `GET`, `HEAD`, `OPTIONS` allowed; `blocked_payload_classes` active (`time_based_sleep`, `state_changing_write`, `brute_force`, `file_upload`, `oob_ssrf`, `dos_fuzz`).
  - `nuclei`: HTTP templates only (`-tags http`), no `-config`/`-proxy`/`-interactsh-server`/`-o`.
  - Any blocked probe returns `403` and logs to `staging_replay.sarif` (`blocked_pending_replay`).

## 3. Knowledge Base Queries (`cra_security_graphrag`)
- Map findings to **OWASP ASVS 5.0** chapters (`V1–V16`), **CheatSheetSeries** guidance (`cheatsheet:*`), and **CRA Annex I** obligations via `trace_compliance()`.
- Separate authoritative `MAPS_TO` edges from curated `BRIDGES_TO` edges.

## 4. Safety Limits & Timeouts
- Connect timeout: `5s`, idle timeout: `15s`, body cap: `10 MiB`, rate limit enforced by ROE `max_rps` (production max `10` RPS).
- Kill-switch: `ROE_KILL_SWITCH=1` or absolute `--kill-file` path.
