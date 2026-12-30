# Surface Playbook: Network & OT (`network-ot`)

Playbook for internal network discovery, Active Directory posture, and non-HTTP OT/IoT protocols (MQTT, BLE, Modbus, CoAP).

> **STRICT ENVIRONMENT GUARDRAIL:** Active network scanning (`nmap`), non-HTTP `nuclei` templates, and OT/IoT protocol probes are **STRICTLY RESTRICTED** to `local`, `staging`, or isolated lab environments. Never run non-HTTP probes or `nmap` against `production`.

## 1. Static / SCA Runner Profiles (SARIF 2.1.0)
- **Configuration & Protocol Manifests:** Scan broker configs (Mosquitto/EMQX), firewall rules, and PLC/OT project files with `semgrep` and `trivy config --format sarif`.
- Normalize any static findings:
  ```bash
  .venv/bin/python -m security_suite.normalizer \
    --input reports/*.sarif --output reports/enriched-network-ot.sarif \
    --env staging --surface network-ot --surface-mode pentest
  ```

## 2. Dynamic / Active Profiles (`staging` / isolated lab ONLY)
- **ROE Guard Enforcement:**
  - `roe_guard.py check-cmd --env production --tool nmap` **BLOCKS** `nmap` in `production` (exit non-zero).
  - `roe_guard.py check-cmd` **BLOCKS** non-HTTP `nuclei` tags in `production` (only `-tags http` allowed in production).
  - `roe_guard.py proxy` remains HTTP-only; non-HTTP probes requested against `production` must be logged for `staging` replay (`blocked_pending_replay`) and never executed directly.
- **Staging / Isolated Lab Probes:**
  - `nmap -sV -Pn --top-ports 1000 <lab-cidr>` (only after `roe_guard.py check-cmd` passes for `staging`/`local`).
  - `nuclei` non-HTTP network/MQTT/Modbus templates (`-tags network,mqtt,modbus`) in `staging`/lab only.
  - BLE / CoAP / Modbus fuzzing or replay only on dedicated hardware testbeds disconnected from live safety/OT networks.

## 3. Knowledge Base Queries (`cra_security_graphrag`)
- Map findings via `trace_compliance()` and `assess_product()` to:
  - **IEC 62443-4-2** embedded & network component requirements (`BRIDGES_TO`)
  - **OWASP ISTG** (`istg:*`) IoT/OT communication & cryptography controls
  - **CRA Annex I** network exposure, authentication, and data-in-transit protection.

## 4. Safety Limits & Timeouts
- `nmap` / non-HTTP `nuclei`: `timeout 300s`, max rate capped by signed ROE `max_rps`, strictly `staging`/`local`/lab CIDR allowlist.
- Immediate abort (`ROE_KILL_SWITCH=1`) on any unexpected latency, device reset, or out-of-scope IP.
