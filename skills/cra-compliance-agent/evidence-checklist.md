# CRA Procedural, Legal & Physical Evidence Checklist

Fail-closed evidence checklist for **EU Cyber Resilience Act (CRA – Regulation (EU) 2024/2847)** obligations that cannot be proven by automated SAST/SCA/DAST scans alone.

> **Fail-Closed Rule:** Every item below MUST default to `Manual Review` unless signed, dated, and verifiable engineering/organizational evidence is explicitly attached and reviewed. Automated scanners returning `0` findings NEVER convert these items to `Pass`.

## Reference Templates in Workspace
- `cra-datasets/zealience-Cyber-Resilience-Act/CRA-Compliance-Checklist/`
- `cra-datasets/zealience-Cyber-Resilience-Act/Vulnerability-Handling-Templates/`
- `cra-datasets/zealience-Cyber-Resilience-Act/Standards-Mapping/`
- `cra-datasets/OpenChain-CRA-Compliance/CRA_Checklist_Requirement_latest.md`

---

## 1. Procedural & Organizational Clauses (Annex I Part II & Articles 13–14)
| ID | CRA Reference | Requirement | Required Artifact / Evidence | Default Status |
| :--- | :--- | :--- | :--- | :--- |
| `PROC-01` | Annex I Part II (1), (5) | Coordinated Vulnerability Disclosure (CVD) policy & security contact | Published `SECURITY.md` / CVD policy + active intake channel | `Manual Review` |
| `PROC-02` | Art. 14 | ENISA / CSIRT 24h early warning & 72h vulnerability notification workflow | Incident response runbook + escalation SLA & dry-run record | `Manual Review` |
| `PROC-03` | Art. 13(8) | Support period definition & end-of-support user notification | Published product support-period policy + release lifecycle doc | `Manual Review` |
| `PROC-04` | Annex I Part II (2), (7) | Timely free security updates & advisory distribution | Signed update distribution SOP + CVE/advisory template | `Manual Review` |
| `PROC-05` | Annex I Part II (1) | Machine-readable SBOM maintenance & customer/authority access | Signed CycloneDX/SPDX SBOM + retention/access procedure | `Manual Review` |

## 2. Legal & Conformity Clauses (Articles 13, 24–32, Annex V–VIII)
| ID | CRA Reference | Requirement | Required Artifact / Evidence | Default Status |
| :--- | :--- | :--- | :--- | :--- |
| `LEG-01` | Art. 13(12), Annex VII | EU Technical Documentation (architecture, risk assessment, test reports) | Signed Technical Documentation package + versioned index | `Manual Review` |
| `LEG-02` | Art. 28, Annex V | EU Declaration of Conformity (DoC) & CE marking readiness | Draft/signed EU DoC + Notified Body reference (if Class I/II) | `Manual Review` |
| `LEG-03` | Art. 13(2)–(4) | Product cybersecurity risk assessment covering intended & foreseeable use | Signed threat model / risk assessment tied to release tag | `Manual Review` |
| `LEG-04` | Art. 13(15), Annex II | User security instructions (secure installation, config, update, decommissioning) | Published user/integrator security manual | `Manual Review` |

## 3. Physical & Hardware Clauses (Annex I Part I & Hardware/IoT)
| ID | CRA Reference | Requirement | Required Artifact / Evidence | Default Status |
| :--- | :--- | :--- | :--- | :--- |
| `PHYS-01` | Annex I Part I (2)(j), (k) | Physical tamper resistance & debug interface protection (JTAG/SWD/UART) | Hardware schematic/fuse-bit verification + lab bench sign-off | `Manual Review` |
| `PHYS-02` | Annex I Part I (2)(c), (h) | Secure boot, hardware root-of-trust, and signed firmware enforcement | Bootloader fuse/signing config + hardware lab verification log | `Manual Review` |
| `PHYS-03` | Annex I Part I (2)(e), (f) | Secure key storage (TPM/SE/HSM) & physical/side-channel resilience | Hardware security datasheet + lab test/provisioning record | `Manual Review` |
| `PHYS-04` | Annex I Part I (2)(l) | Secure factory reset & end-of-life data/key sanitization | Lab verification report of zeroization/wipe procedure | `Manual Review` |
