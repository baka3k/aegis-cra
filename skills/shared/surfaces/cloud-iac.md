# Surface Playbook: Cloud & IaC (`cloud-iac`)

Playbook for Terraform, CloudFormation, Kubernetes manifests, Helm charts, Dockerfiles, and cloud posture misconfigurations.

## 1. Static / SCA Runner Profiles (SARIF 2.1.0)
- **Trivy Config (IaC / K8s / Dockerfile):**
  ```bash
  trivy config --format sarif --output reports/trivy-iac.sarif .
  ```
- **Checkov (Terraform / CloudFormation / K8s):**
  ```bash
  checkov -d . --output sarif --output-file-path reports/
  ```
- **Kubescape (Kubernetes manifests & clusters):**
  ```bash
  kubescape scan --format sarif --output reports/kubescape.sarif .
  ```

Normalize & enrich:
```bash
.venv/bin/python -m security_suite.normalizer \
  --input reports/*.sarif --output reports/enriched-cloud-iac.sarif \
  --env local --surface cloud-iac --surface-mode code_security
```

## 2. Dynamic / Active Profiles
- Cloud control-plane audits (`aws`, `gcloud`, `az` read-only CLI) are permitted only in `staging` or read-only audit accounts with explicit ROE scope.
- Never apply IaC changes, mutate IAM policies, or modify cluster state during an assessment.
- Any exposed ingress/API endpoints discovered in manifests should be handed off to `skills/shared/surfaces/web-api.md` under `roe_guard.py`.

## 3. Knowledge Base Queries (`cra_security_graphrag`)
- Map IaC and container findings via `trace_compliance()` and `assess_product()` to:
  - **ISO 27001:2022** (`MAPS_TO` CRA Annex I obligations)
  - **OWASP ASVS 5.0** configuration & architecture chapters (`V1`, `V14`)
  - **CRA Annex I** secure-by-default configuration and least-privilege requirements.

## 4. Safety Limits & Timeouts
- Static IaC scans: `timeout 300s` per scanner; offline-first where supported.
- Never commit or exfiltrate `.tfstate`, `kubeconfig`, or cloud credentials discovered during scanning; route secrets findings through `gitleaks` + redaction.
