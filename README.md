# CRA Security GraphRAG & Security Agent Suite

Local **GraphRAG knowledge base**, **read-only MCP server**, and **ROE-enforced security agent suite** connecting **EU Cyber Resilience Act (CRA – Regulation (EU) 2024/2847)** obligations with **ISO 27001:2022**, **IEC 62443 (4-1 / 4-2 / 3-3)**, **OWASP ASVS 5.0**, **OWASP CheatSheetSeries / FSTM / ISTG**, **MITRE CWE / CWE-1194 (Hardware Design)**, and **CVE v5** vulnerability records.

Powered by **FalkorDB** (graph), **Qdrant** (multilingual vectors with `BAAI/bge-m3`), **FastMCP**, and a deterministic **SARIF 2.1.0 normalizer** + **Rules of Engagement (ROE) loopback proxy**.

---

## Table of Contents

1. [Architecture](#architecture)
2. [Directory Layout](#directory-layout)
3. [Document & Dataset Types](#document--dataset-types)
4. [Installation & Setup](#installation--setup)
5. [Running & Managing Services](#running--managing-services)
6. [MCP Server Configuration](#mcp-server-configuration)
7. [Queries & Exposed MCP Tools](#queries--exposed-mcp-tools)
8. [Supported Agent Skills & Surfaces](#supported-agent-skills--surfaces)
9. [Security Scanning Tools](#security-scanning-tools)
10. [Security Hardening & Built-in Guardrails](#security-hardening--built-in-guardrails)
11. [Caveats](#caveats)

---

## Architecture

### 1. Knowledge Graph & Vector Store

```mermaid
flowchart LR
  CRA["CRA Annex I / IV"] -->|MAPS_TO| ISO["ISO 27001:2022"]
  CRA -->|BRIDGES_TO| ASVS["OWASP ASVS 5.0"]
  CRA -->|BRIDGES_TO| IEC["IEC 62443-4-2"]
  IEC -->|BRIDGES_TO| HW["CWE-1194 Hardware View"]
  ASVS -->|ADDRESSES_CWE| CWE["CWE (Full Catalog)"]
  HW -->|CONTAINS_WEAKNESS| CWE
  CVE["CVE v5 (Delta / Full)"] -->|HAS_WEAKNESS| CWE
  CVE -->|AFFECTS| PROD["Product"]
  VEND["Vendor"] -->|PRODUCES| PROD
```

### 2. End-to-End Security Suite Flow

```mermaid
flowchart TD
  subgraph Tools["Security Scanners & Evidence"]
    SAST["SAST / Secrets / SCA / IaC\n(Semgrep, Gitleaks, Trivy, OSV-Scanner,\nCodeQL, Cppcheck, Checkov, Kubescape,\nZizmor, Actionlint)"]
    DAST["Active Verification\n(Nuclei, ZAP, ffuf, Nmap in staging)"]
    SBOM["SBOM\n(CycloneDX / SPDX)"]
  end

  ROE["security_suite/roe_guard.py\n(OpenSSH Sig Verify, Loopback Proxy,\nCommand Guard, Audit Hash-Chain)"]
  NORM["security_suite/normalizer.py\n(Secret Redaction, Dedup,\n3-Tier KB Join, Schema Validation)"]
  MCP["cra_graphrag_mcp.py\n(FastMCP Streamable HTTP :8795/mcp\nRead-Only Cypher + Vector Search)"]
  DB["FalkorDB (:6379) + Qdrant (:6333)"]

  DAST --> ROE
  ROE -->|staging_replay.sarif| NORM
  SAST -->|SARIF 2.1.0| NORM
  SBOM -->|Trivy / OSV offline DB| NORM
  NORM <-->|HTTP MCP| MCP
  MCP <--> DB
```

- **Data Ingestion Pipeline:** `scripts/sync_datasets.sh` → `build_graph.py` (`graph-output/{nodes,edges}.jsonl`, `stats.json`) → `ingest_graph_rag.py` (FalkorDB + Qdrant + `:DatasetMeta`).
- **Default Graph Counts (delta snapshot):** ~8,992 nodes, ~54,164 edges, 0 dangling edges, 96.8% largest connected component (`BAAI/bge-m3`, 1024-dim Cosine).

---

## Directory Layout

```text
cve-test/
├── Makefile                    # One-stop CLI for deps, Docker services, sync, build, ingest, test, MCP
├── build_graph.py              # Normalizes frameworks, ASVS, CWE/CWE-1194, guides & CVE v5 -> JSONL
├── ingest_graph_rag.py         # Loads JSONL into FalkorDB & embeds nodes into Qdrant (BAAI/bge-m3)
├── cra_graphrag_mcp.py         # FastMCP server (8 read-only GraphRAG/CVE tools)
├── scripts/
│   └── sync_datasets.sh        # Downloads / updates upstream compliance, OWASP, CWE & CVE datasets
├── security_suite/
│   ├── normalizer.py           # SARIF 2.1.0 redactor, deduplicator, 3-tier CRA enricher, validator
│   └── roe_guard.py            # Signed ROE verifier, loopback HTTP policy proxy, CLI command guard
├── schemas/
│   ├── cra_security_sarif.schema.json  # JSON Schema (Draft 2020-12) for result.properties.cra_security
│   └── roe_manifest.schema.json        # JSON Schema (Draft 2020-12) for signed ROE manifests
├── skills/
│   ├── code-security-agent/    # Developer SAST / secret / SCA triage skill
│   ├── pentest-agent/          # ROE-enforced staging/prod active verification skill
│   ├── cra-compliance-agent/   # EU CRA Annex I/IV traceability matrix skill + evidence-checklist.md
│   └── shared/surfaces/        # 7 domain playbooks (web-api, mobile, firmware-iot, cloud-iac, etc.)
├── tests/                      # Unit, schema, security regression, and smoke tests
├── cra-datasets/               # Downloaded source datasets (git-ignored)
├── graph-output/               # Generated nodes.jsonl, edges.jsonl, stats.json (git-ignored)
└── .cache/vuln-db/             # Offline Trivy vulnerability DB (created by `make sync-vuln-db`)
```

---

## Document & Dataset Types

### Source Datasets (`cra-datasets/`)

| Source | Path | Content / Role |
| :--- | :--- | :--- |
| **CISO Assistant Frameworks** | `ciso-assistant-frameworks/` | Official YAML definitions for `cra-regulation-annexes`, `cra-regulation-manufacturers`, `enisa-sme-cra-maturity`, `iec-62443-4-1-2018`, `iec-62443-4-2-2019`, `iec-62443-3-3-2013`, `iso27001-2022`, and authoritative CRA ↔ ISO 27001:2022 mapping |
| **OpenChain CRA Compliance** | `OpenChain-CRA-Compliance/` | OpenChain CRA compliance checklists and references |
| **Zealience CRA** | `zealience-Cyber-Resilience-Act/` | Checklists, EN 18031 mappings, and CVD templates |
| **Coolstartnow CRA-Check** | `coolstartnow-CRA-Check/` | Offline CRA-Check reference tool |
| **OWASP ASVS 5.0 / 4.0** | `owasp/ASVS/` | Application Security Verification Standard (`5.0.0` flat JSON + `v5.0.be_cwe_mapping.json`) |
| **OWASP Top 10** | `owasp/Top10/` | Reference Top 10 documentation |
| **OWASP CheatSheetSeries** | `owasp/CheatSheetSeries/` | Markdown remediation guides ingested as `Guidance` nodes |
| **SBOM Specifications** | `sbom/CycloneDX-specification/`, `sbom/spdx-spec/` | CycloneDX & SPDX JSON schemas |
| **MITRE CWE-1194 & Full CWE** | `hardware/cwe/` | `1194.xml` / `1194.csv` (Hardware Design view) and `cwec_latest.xml` (full CWE catalog) |
| **OWASP FSTM & ISTG** | `hardware/owasp-fstm/`, `hardware/owasp-istg/` | Firmware & IoT security testing guides ingested as `Guidance` nodes |
| **CVE v5 Archives** | `cve/` | `CVEProject/cvelistV5` delta (`*_delta_CVEs_at_0400Z.zip`) and full (`*_all_CVEs_at_midnight.zip`) snapshots |

### Graph Node Labels & Domains

| Domain | Labels | Description |
| :--- | :--- | :--- |
| `CRA` | `Framework`, `Requirement` | EU CRA Annex I / IV requirements and manufacturer obligations |
| `ISO-27001` | `Framework`, `Requirement` | ISO/IEC 27001:2022 controls |
| `IEC-62443` | `Framework`, `Requirement` | IEC 62443-4-1, 4-2 (incl. embedded `edr-*`), and 3-3 requirements |
| `OWASP` | `Framework`, `ASVSChapter`, `ASVSSection`, `ASVSRequirement`, `Guidance` | ASVS 5.0 hierarchy and CheatSheetSeries guides |
| `Hardware` | `CWEView` (`CWE-1194`), `CWE`, `Guidance` | Hardware Design weakness view, FSTM, and ISTG guides |
| `Weakness` | `CWE` | Full MITRE CWE weakness catalog (non-hardware-view items) |
| `Vulnerability` | `CVE` | Parsed CVE v5 records (CNA merged with ADP metrics, CVSS, KEV, affected versions, references) |
| `Product` | `Product`, `Vendor` | Normalized affected product and vendor entities |
| *(internal)* | `DatasetMeta` | Single node (`id='current'`) tracking `ingest_status`, `frameworks_updated_at`, `cve_mode`, `source_versions` |

### Edge Provenance Types

- **`MAPS_TO`** *(authoritative)*: Official mapping from CISO Assistant (`CRA` ↔ `ISO 27001:2022`).
- **`BRIDGES_TO`** *(curated bridge)*: Marked `rationale: "curated_domain_bridge"` linking `CRA` ↔ `OWASP ASVS 5.0` / `IEC 62443-4-2` ↔ `CWE-1194`.
- **`ADDRESSES_CWE`**: `ASVSRequirement` → `CWE`.
- **`CONTAINS_WEAKNESS` / `RELATED_WEAKNESS`**: `CWEView` / `CWE` structural edges.
- **`HAS_WEAKNESS` / `AFFECTS` / `PRODUCES`**: `CVE` → `CWE` / `Product`, `Vendor` → `Product`.
- **`HAS_CHAPTER` / `HAS_SECTION` / `HAS_REQUIREMENT` / `CHILD_OF`**: Hierarchy edges.

### Canonical JSON Schemas (`schemas/`)

1. **`schemas/cra_security_sarif.schema.json`**: Validates `result.properties.cra_security` (tool-agnostic `finding_key`, `tool_instance_id`, `detected_by`, `environment`, `surface`, `surface_mode`, `status`, `cwe_ids`, `cve_ids`, `roe_ref`, `remediation_ref`, `cra_mappings`, `kb_snapshot`). Requires non-null `roe_ref` when `environment == "production"` and `surface_mode == "pentest"`.
2. **`schemas/roe_manifest.schema.json`**: Validates signed ROE manifests (`env`, `approver`, `target_allowlist` with no wildcards, `excluded_paths`, `allowed_http_methods`, `max_rps`, `blocked_payload_classes`, `expiry_timestamp`, `signature_path`). In `production`, restricts HTTP methods to `GET`/`HEAD`/`OPTIONS`, `max_rps <= 10`, and mandates all 6 blocked payload classes.

---

## Installation & Setup

### Prerequisites

- **Python 3.10+** and **`uv`** (`https://astral.sh/uv`)
- **Docker** (Docker Desktop, Colima, or Docker Engine) for FalkorDB and Qdrant
- **`git`**, **`curl`**, **`unzip`**, **`ssh-keygen`** (OpenSSH)
- Optional (recommended for SBOM/SCA): **`trivy`**, **`osv-scanner`**
- Local Hugging Face cache for **`BAAI/bge-m3`** (loaded with `local_files_only=True`)

### Step-by-Step Setup

```bash
# 1. Create virtualenv and install Python dependencies
make deps
# Or manually:
# uv venv .venv
# uv pip install --python .venv/bin/python falkordb qdrant-client fastmcp sentence-transformers torch pyyaml pytest jsonschema

# 2. Download / refresh all upstream datasets into cra-datasets/
make sync

# 3. Download offline Trivy vulnerability database into .cache/vuln-db (recommended)
make sync-vuln-db

# 4. Build graph JSONL (default: delta CVEs + all frameworks)
make build
# Alternative CVE modes:
#   .venv/bin/python build_graph.py --full-cve-hw    # Full CVE archive filtered to CWE-1194 hardware CWEs
#   .venv/bin/python build_graph.py --full-cve-all   # Full CVE archive (all published CVEs)

# 5. Start FalkorDB & Qdrant via Docker (auto-creates localhost-bound containers if missing)
make services-up

# 6. Ingest JSONL into FalkorDB and Qdrant
#    (Skips CVE vector embeddings by default for fast rebuilds; add --embed-cves to include them)
make ingest ARGS="--reset"

# 7. Start the MCP server (also runs `services-up` automatically if Docker stores are down)
make start

# 8. Verify everything is healthy
make doctor
```

---

## Running & Managing Services

```bash
make services-up      # Start existing or create FalkorDB (127.0.0.1:6379) & Qdrant (127.0.0.1:6333) containers
make services-stop    # Stop FalkorDB & Qdrant Docker containers
make start            # Ensure Docker services are up & start MCP server on http://127.0.0.1:8795/mcp
make stop             # Stop background MCP server
make restart          # Restart MCP server
make status           # Show MCP server, FalkorDB node/edge count, Qdrant point count, and recent logs
make logs             # Tail .run/mcp.log
make test             # Run unit & security regression tests (excluding integration tests)
make doctor           # Check binaries, packages, datasets, model cache, DBs, and MCP server
```

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `FALKORDB_HOST` / `FALKORDB_PORT` | `127.0.0.1` / `6379` | FalkorDB endpoint |
| `FALKORDB_GRAPH` | `cra_security_kg` | Target graph name |
| `QDRANT_URL` / `QDRANT_COLLECTION` | `http://127.0.0.1:6333` / `cra_security_nodes` | Qdrant endpoint & collection |
| `EMBED_MODEL` / `EMBED_DEVICE` | `BAAI/bge-m3` / `cpu` (`mps` in Makefile) | Local embedding model & device |
| `MCP_TRANSPORT` / `MCP_HOST` / `MCP_PORT` | `streamable-http` / `127.0.0.1` / `8795` | MCP server transport & bind address |
| `MCP_AUTH_TOKEN` | *(unset)* | Required when binding `streamable-http` to a non-loopback host |
| `FALKOR_CONTAINER` / `QDRANT_CONTAINER` | `cortex-falkordb` / `cortex-qdrant` | Docker container names managed by `make services-up` |
| `ROE_KILL_SWITCH` | *(unset)* | Set to `1` to immediately halt `roe_guard.py` proxy (`503`) |

---

## MCP Server Configuration

### Streamable HTTP (default — shared across agents, loads `BAAI/bge-m3` once)

```json
{
  "mcpServers": {
    "cra_security_graphrag": {
      "url": "http://127.0.0.1:8795/mcp"
    }
  }
}
```

### Optional `stdio` mode

```json
{
  "mcpServers": {
    "cra_security_graphrag": {
      "command": "/path/to/cve-test/.venv/bin/python",
      "args": ["/path/to/cve-test/cra_graphrag_mcp.py", "--transport", "stdio"],
      "env": {
        "FALKORDB_HOST": "127.0.0.1",
        "FALKORDB_PORT": "6379",
        "FALKORDB_GRAPH": "cra_security_kg",
        "QDRANT_URL": "http://127.0.0.1:6333",
        "QDRANT_COLLECTION": "cra_security_nodes",
        "EMBED_DEVICE": "mps"
      }
    }
  }
}
```

---

## Queries & Exposed MCP Tools

| Tool | Signature & Purpose |
| :--- | :--- |
| `graph_stats` | `graph_stats()` — Node/edge counts by label, domain, relationship type, Qdrant point count, and `:DatasetMeta` freshness (`ingest_status`, `frameworks_updated_at`, `source_versions`). |
| `semantic_search` | `semantic_search(query, top_k=10, domain=None, label=None)` — Multilingual (EN/VI) `BAAI/bge-m3` vector search over Qdrant with optional `domain`/`label` filters. |
| `get_entity` | `get_entity(node_id, max_neighbors=40)` — Exact lookup by `id` or `ref_id` with incoming and outgoing relationships. |
| `trace_compliance` | `trace_compliance(query_or_id, max_hops=2, limit=40)` — Hybrid semantic + multi-hop traversal across `MAPS_TO`, `BRIDGES_TO`, `ADDRESSES_CWE`, `CONTAINS_WEAKNESS`, `RELATED_WEAKNESS`, `HAS_WEAKNESS`, `CHILD_OF`, `HAS_CHAPTER`, `HAS_SECTION`, `HAS_REQUIREMENT`. |
| `assess_product` | `assess_product(product_keyword, max_cves=20)` — Maps product/vendor keywords to CVEs, CWEs (flagging `CWE-1194`), OWASP ASVS controls, IEC 62443 requirements, and CRA clauses. |
| `search_cves` | `search_cves(query, min_cvss, severity, cwe_id, vendor, product, hardware_only, published_after, sort_by, limit)` — Structured + optional semantic CVE search (falls back to FalkorDB substring match if CVE embeddings are skipped). |
| `check_sbom_components` | *(Deprecated / coarse only)* `check_sbom_components(components, min_cvss=0.0, max_cves_per_component=10)` — Substring check in FalkorDB. **Use Trivy or OSV-Scanner offline DB for exact PURL/CPE/semver matching.** |
| `execute_cypher` | `execute_cypher(cypher, limit=50)` — Read-only Cypher via FalkorDB `ro_query()` with 5s timeout, blocking writes, `CALL`/`FOREACH`, `UNION`, stacked queries, and unbounded/`>5`-hop traversals. |

### Example Queries

```cypher
-- 1. List CRA Annex I requirements mapped to ISO 27001:2022 (authoritative MAPS_TO)
MATCH (cra:Requirement {domain: 'CRA'})-[r:MAPS_TO]->(iso:Requirement {domain: 'ISO-27001'})
RETURN cra.ref_id, cra.name, iso.ref_id, r.relationship
LIMIT 25

-- 2. Trace high-severity Hardware CWE-1194 CVEs back to IEC 62443 & CRA
MATCH (c:CVE)-[:HAS_WEAKNESS]->(w:CWE {in_hw_view: true})
WHERE coalesce(c.cvss_score, 0) >= 8.0
OPTIONAL MATCH (v:CWEView {ref_id: 'CWE-1194'})<-[:BRIDGES_TO]-(iec:Requirement)<-[:BRIDGES_TO]-(cra:Requirement)
RETURN c.id, c.cvss_score, w.id, iec.ref_id, cra.ref_id
ORDER BY c.cvss_score DESC
LIMIT 20

-- 3. Check dataset freshness metadata
MATCH (m:DatasetMeta {id: 'current'})
RETURN m.ingest_status, m.frameworks_updated_at, m.cve_mode, m.cwe_fallback_used
```

---

## Supported Agent Skills & Surfaces

All skills live under `skills/` and enforce strict tool allowlists, data-vs-instruction boundaries, and fail-closed defaults. *(Note: Knowledge Base DB updates are handled by `make sync`, `make build`, and `make ingest` — not by skills.)*

| Group | Skill | Path | When to Use |
| :--- | :--- | :--- | :--- |
| **A — Scan Execution** | **`security-scan-agent`** | `skills/security-scan-agent/SKILL.md` | One-command local static, secret, and SCA scan via `security_suite.scan` (`trivy`, `gitleaks`, `osv-scanner`, `semgrep` → `enriched.sarif` + `report.md`). |
| **A — Scan Execution** | **`pentest-scan-agent`** | `skills/pentest-scan-agent/SKILL.md` | Install and execute ROE-gated active pentest tools (`nuclei`, `zap`, `ffuf`, `nmap`) strictly through `security_suite.roe_guard`. |
| **B — Triage & Policy** | **`code-security-agent`** | `skills/code-security-agent/SKILL.md` | Deep triage from `enriched.sarif`, extended surface scanners (`checkov`, `kubescape`, `zizmor`, `actionlint`, `cppcheck`, `codeql`, `cosign`), GraphRAG lookup, and minimal fix patches. |
| **B — Triage & Policy** | **`pentest-agent`** | `skills/pentest-agent/SKILL.md` | Engagement policy, surface playbooks, fail-closed production/MITM/kill-switch rules, and `staging_replay.sarif` analysis. |
| **C — Compliance** | **`cra-compliance-agent`** | `skills/cra-compliance-agent/SKILL.md` | EU CRA Annex I/IV traceability matrix from SBOM + `enriched.sarif` with fail-closed `Manual Review` rules. Includes `evidence-checklist.md`. |

### Surface Playbooks (`skills/shared/surfaces/`)

| Surface | Playbook | Applicable Modes |
| :--- | :--- | :--- |
| `web-api` | `web-api.md` | `code_security`, `pentest`, `compliance` |
| `mobile` | `mobile.md` | `code_security`, `pentest`, `compliance` |
| `firmware-iot` | `firmware-iot.md` | `code_security`, `pentest`, `compliance` |
| `cloud-iac` | `cloud-iac.md` | `code_security`, `compliance` |
| `cicd-supply-chain` | `cicd-supply-chain.md` | `code_security`, `pentest` (staging SPA DAST notes), `compliance` |
| `network-ot` | `network-ot.md` | `pentest` (`staging` / isolated lab only; prod stays HTTP-only) |
| `binary-dynamic` | `binary-dynamic.md` | `code_security` (static/local), `pentest` (local/staging/isolated lab only) |

---

## Security Scanning Tools

### Static, Secret, SCA, IaC & Supply-Chain Tools (`code-security-agent` / `cra-compliance-agent`)

| Tool | Primary Role | Output |
| :--- | :--- | :--- |
| **Semgrep** | Multi-language SAST | `SARIF 2.1.0` |
| **CodeQL** | Deep semantic/dataflow SAST | `SARIF 2.1.0` |
| **Cppcheck** | C/C++ / firmware static analysis | `SARIF 2.1.0` |
| **Gitleaks** | Secret detection | `SARIF 2.1.0` |
| **Trivy** | SBOM / container / filesystem SCA (uses offline `.cache/vuln-db`) | `SARIF 2.1.0` |
| **OSV-Scanner** | Dependency vulnerability scanning (PURL/semver) | `SARIF 2.1.0` |
| **Checkov** | Infrastructure-as-Code (Terraform, K8s, Dockerfile) scanning | `SARIF 2.1.0` |
| **Kubescape** | Kubernetes manifest / cluster security posture | `SARIF 2.1.0` |
| **Zizmor** | GitHub Actions workflow security audit | `SARIF 2.1.0` |
| **Actionlint** | GitHub Actions syntax & static checks | `SARIF 2.1.0` |
| **Cosign** | Read-only artifact signature & attestation verification (`cosign verify*`) | JSON / stdout |

### Active Verification Tools (`pentest-agent` — gated by `roe_guard.py`)

| Tool | Production | Staging / Lab | Notes |
| :--- | :--- | :--- | :--- |
| **Nuclei** | HTTP templates only via proxy | Allowed via proxy | Non-HTTP tags (`tcp`, `network`, `dns`, `ssl`, `javascript`, `code`, `file`) and bypass flags (`-config`, `-proxy`, `-interactsh-server`, `-o`, `-l`, `-p`) blocked in prod |
| **OWASP ZAP** | HTTP via proxy | Allowed via proxy | Must route exclusively through `127.0.0.1:8899` |
| **ffuf** | HTTP via proxy | Allowed via proxy | Rate-limited by proxy token bucket (`max_rps`) |
| **Nmap** | **Blocked** | Allowed | No HTTP proxy support; strictly rejected in `production` |

### Installing & Auditing Scanner Tools

Use [scripts/install_scanners.sh](scripts/install_scanners.sh) (or `Makefile` shortcuts) to audit or install scanners by group via Homebrew on macOS:

```bash
# Audit installed vs missing scanners across all groups
make check-scanners
# or: ./scripts/install_scanners.sh --check

# Install by group: core | extended | pentest | all
make install-scanners GROUP=core      # trivy, gitleaks, osv-scanner, semgrep
make install-scanners GROUP=extended  # checkov, kubescape, zizmor, actionlint, cppcheck, cosign, codeql
make install-scanners GROUP=pentest   # nuclei, ffuf, nmap, zap (OWASP ZAP)
make install-scanners GROUP=all
```

### One-Command Local Code Scan (`security_suite.scan`)

Runs available `core` scanners against a target file/repo, redacts secrets, deduplicates, joins `cra_security_graphrag` via `security_suite.normalizer`, and outputs `enriched.sarif` + `report.md`:

```bash
.venv/bin/python -m security_suite.scan \
  --target /path/to/repo \
  --out-dir scan-output \
  --env local \
  --surface web-api \
  --surface-mode code_security
```

Pass `--scanners trivy gitleaks` to select specific scanners, or `--fail-on-stale` to exit with code `3` when the KB or MCP server is stale/offline.

### Enriching Any Scanner SARIF Output

```bash
.venv/bin/python -m security_suite.normalizer \
  --input trivy.sarif semgrep.sarif \
  --output enriched.sarif \
  --env local \
  --surface web-api \
  --surface-mode code_security \
  --fail-on-stale
```

Exit codes: `0` = OK, `2` = input/schema/symlink error, `3` = stale KB or offline MCP (with `--fail-on-stale`).

### Running ROE-Enforced Proxy & Command Guard

```bash
# 1. Verify signed ROE manifest (OpenSSH detached signature)
.venv/bin/python -m security_suite.roe_guard verify \
  --manifest roe.yaml --allowed-signers allowed_signers --namespace cra-roe

# 2. Check a scanner invocation before running it
.venv/bin/python -m security_suite.roe_guard check-cmd \
  --manifest roe.yaml --allowed-signers allowed_signers --namespace cra-roe \
  --tool nuclei -- -u https://app.example.com -tags http

# 3. Start loopback policy proxy (strictly refuses non-loopback bind addresses)
.venv/bin/python -m security_suite.roe_guard proxy \
  --manifest roe.yaml --allowed-signers allowed_signers --namespace cra-roe \
  --listen 127.0.0.1:8899 --surface web-api
```

---

## Security Hardening & Built-in Guardrails

- **Loopback ROE proxy (`roe_guard.py`):**
  - OpenSSH detached signature verification (`ssh-keygen -Y verify`) with non-symlink regular-file checks.
  - Single-resolution DNS pinning; blocks metadata/link-local (`169.254.0.0/16`, `fe80::/10`), alternate IPv4 encodings (decimal/hex/octal/IPv4-mapped IPv6), and non-global IPs in production.
  - Case-insensitive HTTP header normalization, duplicate sensitive header rejection (`Host`, `Content-Length`, `Transfer-Encoding`), `Transfer-Encoding` rejection (`501`), negative `Content-Length` rejection (`400`), percent-decoded URL and full-body payload inspection.
  - Hash-chained (`prev_entry_sha256`) append-only audit log with redacted URLs and sensitive headers (`Authorization`, `Cookie`, `X-API-Key`, `X-Auth-Token`, `X-Session-Token`, `X-CSRF-Token`, `X-Access-Token`).
  - Strictly enforces loopback-only binding for `--listen`.
- **SARIF normalizer (`normalizer.py`):**
  - Rejects symlink `--input` and `--output` paths; atomic write via `mkstemp` + `os.replace`.
  - Redacts AWS (`AKIA`/`ASIA`), Google (`AIza`), GitHub (`ghp_`/`github_pat_`), GitLab (`glpat-`), Slack (`xox*-`), npm, PyPI, OpenAI (`sk-`), JWT, PEM private keys, Bearer headers, URL userinfo (`user:pass@`), and sensitive query parameters.
- **MCP server (`cra_graphrag_mcp.py`):**
  - All FalkorDB reads execute through `_run_ro_query()` (fail-closed if `ro_query()` is absent) with 5s timeout.
  - `execute_cypher` blocks writes, `CALL`/`FOREACH`/`EXPLAIN`/`PROFILE`, `UNION`, stacked `;`, and unbounded or `>5`-hop traversals.
  - Refuses to bind unauthenticated HTTP to non-loopback hosts without `MCP_AUTH_TOKEN`.
- **Graph builder & ingester (`build_graph.py`, `ingest_graph_rag.py`):**
  - Uses `yaml.safe_load`, `local_files_only=True`, bounded streaming zip entry reads (not trusting zip header `file_size`), skips symlinked guidance docs, and validates Cypher label/relationship identifiers with `^[A-Za-z_][A-Za-z0-9_]*$`.

---

## Caveats

- **Authoritative vs. bridge edges:** `MAPS_TO` edges come from CISO Assistant's CRA ↔ ISO 27001:2022 mapping file. `BRIDGES_TO` edges are marked `rationale: "curated_domain_bridge"` so downstream consumers can distinguish them from official mappings.
- **OWASP ASVS CWE mapping:** `v5.0.be_cwe_mapping.json` uses bleeding-edge requirement IDs, so only a subset matches release `5.0.0` `req_id` values directly.
- **Production HTTPS `CONNECT`:** Without an implemented MITM CA, `roe_guard.py` fails closed (`403`) on production `CONNECT` tunnels.
- **Not legal certification:** This project supports technical pre-assessment, gap analysis, and traceability; it does not replace legal counsel or formal EU Notified Body conformity assessment.
