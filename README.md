# CRA Security GraphRAG

Local **GraphRAG** knowledge base and **MCP server** connecting EU **Cyber Resilience Act (CRA – Regulation (EU) 2024/2847)** obligations with **ISO 27001:2022**, **IEC 62443**, **OWASP ASVS 5.0**, **MITRE CWE-1194 (Hardware Design)**, and **CVE v5** vulnerability records, backed by **FalkorDB** and **Qdrant**.

## Architecture

```mermaid
flowchart LR
  CRA["CRA Annex I / IV (276)"] -->|MAPS_TO| ISO["ISO 27001:2022 (141)"]
  CRA -->|BRIDGES_TO| ASVS["OWASP ASVS 5.0 (443)"]
  CRA -->|BRIDGES_TO| IEC["IEC 62443-4-2 (224)"]
  IEC -->|BRIDGES_TO| HW["CWE-1194 Hardware View (111)"]
  ASVS -->|ADDRESSES_CWE| CWE["CWE (365)"]
  HW -->|CONTAINS_WEAKNESS| CWE
  CVE["CVE v5 (6,591 delta)"] -->|HAS_WEAKNESS| CWE
  CVE -->|AFFECTS| PROD["Product (678)"]
  VEND["Vendor (273)"] -->|PRODUCES| PROD
```

## Directory Layout

```text
cve-test/
├── build_graph.py           # Parses datasets -> graph-output/{nodes,edges}.jsonl + stats.json
├── ingest_graph_rag.py      # Loads JSONL into FalkorDB & embeds nodes into Qdrant (BAAI/bge-m3)
├── cra_graphrag_mcp.py      # FastMCP server (default: Streamable HTTP, 8 GraphRAG/CVE tools)
├── graph-output/            # Generated JSONL graph & stats.json
├── cra-datasets/            # Downloaded source datasets
│   ├── ciso-assistant-frameworks/   # CRA, IEC 62443, ISO 27001:2022 YAMLs & mappings (sparse clone)
│   ├── OpenChain-CRA-Compliance/    # OpenChain CRA compliance checklist & references
│   ├── zealience-Cyber-Resilience-Act/ # Checklists, EN 18031 mappings, CVD templates
│   ├── coolstartnow-CRA-Check/      # Offline CRA-Check tool
│   ├── owasp/                       # ASVS (4.0/5.0), Top10, CheatSheetSeries
│   ├── sbom/                        # CycloneDX & SPDX JSON schemas
│   ├── hardware/                    # CWE-1194 (CSV/XML), OWASP FSTM, OWASP ISTG
│   └── cve/                         # CVEProject/cvelistV5 full & delta zip archives (2026-12-30)
└── .venv/                   # Isolated Python environment managed by uv
```

## Current Verified Counts

- **FalkorDB** (`127.0.0.1:6379`, graph `cra_security_kg`): **8,992 nodes**, **54,164 edges**, **0 dangling edges**, **0 missing domains**
- **Qdrant** (`http://127.0.0.1:6333`, collection `cra_security_nodes`): **8,791 vectors** (`BAAI/bge-m3`, 1024-dim, Cosine, multilingual EN/VI)
- **Connectivity**: Largest connected component covers **8,706 / 8,992 nodes (96.8%)**

| Domain | Nodes | Labels |
| :--- | ---: | :--- |
| `Vulnerability` | 6,591 | `CVE` |
| `Product` | 951 | `Product` (678), `Vendor` (273) |
| `OWASP` | 443 | `Framework`, `ASVSChapter`, `ASVSSection`, `ASVSRequirement` |
| `CRA` | 276 | `Framework`, `Requirement` |
| `Weakness` | 255 | `CWE` |
| `IEC-62443` | 224 | `Framework`, `Requirement` |
| `ISO-27001` | 141 | `Framework`, `Requirement` |
| `Hardware` | 111 | `CWEView` (`CWE-1194`), `CWE` |

## Setup & Usage

### Quick Start (`Makefile`)

```bash
make doctor                  # Check deps, datasets, model cache, FalkorDB, Qdrant, MCP
make sync                    # Download / refresh all datasets into cra-datasets/
make sync-vuln-db            # Download offline Trivy DB into .cache/vuln-db
make build                   # Sync deps + download data + compile-check + build graph-output/
make ingest ARGS="--reset"   # Push graph-output/ into FalkorDB & Qdrant (skips CVE embeds by default)
make test                    # Run unit test suite (excluding integration tests)
make start                   # Start MCP server (streamable-http on http://127.0.0.1:8795/mcp)
make status                  # Show MCP, FalkorDB, and Qdrant status + recent logs
make stop                    # Stop MCP server
```

### 1. Environment

```bash
uv venv .venv
uv pip install --python .venv/bin/python falkordb qdrant-client fastmcp sentence-transformers torch pyyaml pytest jsonschema
```

Offline PURL/CPE/semver matching uses **Trivy** (`.cache/vuln-db`) and optionally **OSV-Scanner** alongside FalkorDB. Run `make sync-vuln-db` to refresh the offline Trivy DB.

### 2. Build Graph JSONL

```bash
# Default: delta CVEs (~6,591 records) + all frameworks
python3 build_graph.py

# Stream full CVE zip, keeping only CVEs linked to CWE-1194 hardware weaknesses
python3 build_graph.py --full-cve-hw

# Stream full CVE zip, keeping ALL published CVEs
python3 build_graph.py --full-cve-all
```

### 3. Ingest into FalkorDB & Qdrant

Make sure FalkorDB (`127.0.0.1:6379`) and Qdrant (`127.0.0.1:6333`) are running, with `BAAI/bge-m3` cached locally.

```bash
# Default: skip CVE embeddings in Qdrant for faster rebuilds (use --embed-cves to embed CVEs)
.venv/bin/python ingest_graph_rag.py --reset

# Include CVE embeddings in Qdrant
.venv/bin/python ingest_graph_rag.py --reset --embed-cves

# Target only one store
.venv/bin/python ingest_graph_rag.py --skip-qdrant
.venv/bin/python ingest_graph_rag.py --skip-falkordb
```

Environment overrides: `FALKORDB_HOST`, `FALKORDB_PORT`, `FALKORDB_GRAPH`, `QDRANT_URL`, `QDRANT_COLLECTION`, `EMBED_MODEL`, `EMBED_DEVICE`.

## MCP Server Configuration

### Streamable HTTP (default — shared across multiple agents, loads `BAAI/bge-m3` once)

Start the server:

```bash
EMBED_DEVICE=mps .venv/bin/python cra_graphrag_mcp.py
# Listens on http://127.0.0.1:8795/mcp
# Overrides: --host 127.0.0.1 --port 8795 (or MCP_HOST, MCP_PORT, MCP_TRANSPORT)
```

Connect your MCP client:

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
      "command": "/Users/hieplq1.aip/test/cve-test/.venv/bin/python",
      "args": ["/Users/hieplq1.aip/test/cve-test/cra_graphrag_mcp.py", "--transport", "stdio"],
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

### Exposed Tools

| Tool | Purpose |
| :--- | :--- |
| `graph_stats()` | Node/edge counts by label, domain, and relationship type across FalkorDB & Qdrant |
| `semantic_search(query, top_k=10, domain=None, label=None)` | Multilingual (`BAAI/bge-m3`) vector search over Qdrant with optional payload filters |
| `get_entity(node_id, max_neighbors=40)` | Exact lookup by `id` or `ref_id` with incoming and outgoing neighbors |
| `trace_compliance(query_or_id, max_hops=2, limit=40)` | Hybrid semantic + multi-hop traversal across `MAPS_TO`, `BRIDGES_TO`, `ADDRESSES_CWE`, `HAS_WEAKNESS` |
| `assess_product(product_keyword, max_cves=20)` | Maps a product/vendor keyword to matching CVEs, CWEs (flagging `CWE-1194`), and related controls |
| `search_cves(query, min_cvss, severity, cwe_id, vendor, product, hardware_only, published_after, sort_by, limit)` | Structured + optional semantic CVE search with `severity`, `cvss_vector`, `affected_versions`, `references`, and `cwes` |
| `check_sbom_components(components, min_cvss=0.0, max_cves_per_component=10)` | Batch-check a list of `{vendor, product, version}` SBOM components against CVEs |
| `execute_cypher(cypher, limit=50)` | Read-only Cypher query against `cra_security_kg` (write keywords blocked) |

## Caveats

- **Authoritative vs. bridge edges**: `MAPS_TO` edges come from CISO Assistant's CRA ↔ ISO 27001:2022 mapping file. `BRIDGES_TO` edges (49 edges linking CRA Annex I/IV ↔ OWASP ASVS 5.0 / IEC 62443-4-2 ↔ `CWE-1194`) are marked with `rationale: "curated_domain_bridge"` so downstream consumers can distinguish them from official mappings.
- **OWASP ASVS CWE mapping**: `v5.0.be_cwe_mapping.json` uses bleeding-edge requirement IDs, so 77 of 212 entries match release `5.0.0` `req_id` values directly.
- **Not legal certification**: This GraphRAG supports technical pre-assessment, gap analysis, and traceability; it does not replace legal counsel or formal EU Notified Body conformity assessment.
