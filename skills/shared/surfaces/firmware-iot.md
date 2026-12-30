# Surface Playbook: Firmware & IoT (`firmware-iot`)

Playbook for embedded Linux, RTOS, microcontroller firmware, and hardware security pre-assessment.

## 1. Static / SCA Runner Profiles (SARIF 2.1.0)
- **binwalk (extraction):** Always run with hard limits to prevent extraction bombs:
  ```bash
  timeout 120s binwalk --depth=3 --size=536870912 -e <firmware.bin>
  ```
  Reject symlinks and ZipSlip traversal paths inside extracted archives.
- **Cppcheck (C/C++):** Run static analysis with `--template` / SARIF conversion for embedded C/C++ targets.
- **Semgrep (C/C++):** `semgrep scan --config p/c --sarif -o reports/fw-semgrep.sarif <extracted-or-src>`
- **Trivy / OSV-Scanner:** Scan generated firmware SBOM (`CycloneDX`/`SPDX`) against `.cache/vuln-db`.

## 2. Dynamic / Active Profiles
- Device HTTP/management interfaces follow `skills/shared/surfaces/web-api.md` through `roe_guard.py`.
- `nmap` discovery is allowed **only** on `staging` / isolated lab subnets (`roe_guard.py` blocks `nmap` in `production`).

## 3. Knowledge Base Queries (`cra_security_graphrag`)
- Use `assess_product()` and `trace_compliance()` to link findings to:
  - **MITRE CWE-1194 (Hardware Design View)** (`in_hw_view: true`)
  - **IEC 62443-4-2** embedded device requirements (`edr-2.13`, `edr-3.10`, `edr-3.11`, `edr-3.12`, `edr-3.14`)
  - **OWASP FSTM** (`fstm:*` nodes from `cra-datasets/hardware/owasp-fstm/`)
  - **OWASP ISTG** (`istg:*` nodes from `cra-datasets/hardware/owasp-istg/`)
  - **CRA Annex I & IV** hardware-relevant obligations.

## 4. Safety Limits & Timeouts
- `binwalk`: `timeout 120s`, max recursion depth `3`, max extracted size `512MB` (`536870912` bytes), reject symlinks/ZipSlip paths.
- Hardware/physical clauses without automated evidence must be marked `Manual Review` (never auto-`Pass`).
