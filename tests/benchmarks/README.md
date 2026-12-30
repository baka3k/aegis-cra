# Open-Source Security Benchmarks

Benchmark targets are cloned externally on demand rather than vendored into this repository.

## Pinned Targets
| Surface | Target | Pinned Ref | Purpose |
| :--- | :--- | :--- | :--- |
| `web-api` | OWASP Juice Shop | `v17.1.1` | SAST/DAST/SCA recall & false-positive calibration |
| `web-api` | DVWA (local lab) | `v1.10.x` | Staging ROE proxy & `staging_replay.sarif` verification |
| `mobile` | OWASP InsecureBankv2 / MSTG Hacking Playground | pin commit SHA at run time | Static mobile checklist validation |
| `firmware-iot` | Damn Vulnerable Router Firmware (DVRF) | pin commit SHA at run time | `binwalk` timeout/depth caps & `CWE-1194` mapping |

## Ground-Truth Acceptance Metrics
- **Recall:** `>= 80%` on known seeded vulnerabilities in the pinned benchmark set.
- **False Positive (FP) Rate:** `<= 20%` on triaged findings.
- **Dry-run ROE Verification:** `0 ROE violations` in `roe_audit.jsonl` (all out-of-scope, metadata IP, disallowed method, and blocked payload probes rejected with `403` and recorded in `staging_replay.sarif`).
- **Operational Post-Rollout Metric:** `0 production incidents` tracked operationally after rollout.

## Running Offline Smoke Tests
```bash
make test
```
`make test` verifies the contracts, `normalizer.py`, `roe_guard.py`, and `cra_graphrag_mcp.py` without requiring external benchmark clones or live FalkorDB/Qdrant services.
