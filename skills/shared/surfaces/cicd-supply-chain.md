# Surface Playbook: CI/CD & Supply Chain (`cicd-supply-chain`)

Playbook for GitHub Actions / GitLab CI workflows, build provenance, artifact signing, secret leakage, and authenticated staging SPA DAST integration.

## 1. Static / SCA Runner Profiles (SARIF 2.1.0)
- **Zizmor (GitHub Actions security):**
  ```bash
  zizmor --format sarif .github/workflows/ > reports/zizmor.sarif
  ```
- **Actionlint (Workflow syntax & expression injection):**
  ```bash
  actionlint -format '{{json .}}' .github/workflows/*.yml
  ```
- **Gitleaks (Secrets in workflows/repo):**
  ```bash
  gitleaks detect --no-git --report-format sarif --report-path reports/gitleaks.sarif
  ```
- **Trivy / OSV-Scanner (Dependencies & SBOM):**
  ```bash
  trivy fs --cache-dir .cache/vuln-db --offline-scan --format sarif -o reports/trivy-ci.sarif .
  ```

Normalize & enrich:
```bash
.venv/bin/python -m security_suite.normalizer \
  --input reports/*.sarif --output reports/enriched-cicd.sarif \
  --env ci --surface cicd-supply-chain --surface-mode code_security
```

## 2. Dynamic / Active Profiles
- **Artifact Provenance (`cosign`):** Verify container/release signatures and SLSA/attestation bundles in read-only mode (`cosign verify` / `cosign verify-attestation`).
- **Authenticated Staging SPA DAST:** For CI-deployed staging SPAs requiring login/CSRF tokens, capture session cookies/headers in `staging` only and route `OWASP ZAP` / `nuclei` through `roe_guard.py proxy --surface cicd-supply-chain`.
- Production CI/CD runners and signing keys must never be modified or triggered with untrusted payloads.

## 3. Knowledge Base Queries (`cra_security_graphrag`)
- Map findings via `trace_compliance()` and `get_entity()` to:
  - **CRA Annex I Part I (1)(c)/(d)** & **Part II** (SBOM, vulnerability handling, secure update/delivery chain)
  - **CWE-94 / CWE-78 / CWE-798** (script injection, command injection, hardcoded credentials)
  - **ISO 27001:2022** supplier & SDLC controls (`MAPS_TO`).

## 4. Safety Limits & Timeouts
- Workflow/SBOM scanners: `timeout 180s` per run; `cosign` verification uses read-only public keys/OIDC issuers.
- Never print or persist CI secrets, OIDC tokens, or session cookies into SARIF outputs or logs.
