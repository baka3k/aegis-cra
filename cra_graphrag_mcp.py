#!/usr/bin/env python3
"""
CRA Security GraphRAG MCP Server (default: Streamable HTTP, optional stdio).

Connects to:
  - FalkorDB graph:   cra_security_kg (127.0.0.1:6379)
  - Qdrant collection: cra_security_nodes (http://127.0.0.1:6333)
  - Local embedder:   BAAI/bge-m3 (lazy-loaded on first semantic_search call)

Usage:
  .venv/bin/python cra_graphrag_mcp.py                                  # Streamable HTTP on http://127.0.0.1:8795/mcp
  .venv/bin/python cra_graphrag_mcp.py --host 0.0.0.0 --port 8795
  .venv/bin/python cra_graphrag_mcp.py --transport stdio                # stdio mode

Tools exposed:
  1. graph_stats
  2. semantic_search
  3. get_entity
  4. trace_compliance
  5. assess_product
  6. execute_cypher (read-only)
"""

import argparse
import os
import re
from typing import Any, Dict, List, Optional

from falkordb import FalkorDB
from fastmcp import FastMCP
from qdrant_client import QdrantClient
from qdrant_client.models import FieldCondition, Filter, MatchValue

FALKOR_HOST = os.getenv("FALKORDB_HOST", "127.0.0.1")
FALKOR_PORT = int(os.getenv("FALKORDB_PORT", "6379"))
FALKOR_GRAPH = os.getenv("FALKORDB_GRAPH", "cra_security_kg")
QDRANT_URL = os.getenv("QDRANT_URL", "http://127.0.0.1:6333")
QDRANT_COLLECTION = os.getenv("QDRANT_COLLECTION", "cra_security_nodes")
EMBED_MODEL = os.getenv("EMBED_MODEL", "BAAI/bge-m3")

mcp = FastMCP("cra-security-graphrag")

_graph = None
_qdrant = None
_embedder = None

_WRITE_RE = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|LOAD\s+CSV|ALTER)\b",
    re.IGNORECASE,
)


def _get_graph():
    global _graph
    if _graph is None:
        db = FalkorDB(host=FALKOR_HOST, port=FALKOR_PORT)
        _graph = db.select_graph(FALKOR_GRAPH)
    return _graph


def _get_qdrant() -> QdrantClient:
    global _qdrant
    if _qdrant is None:
        _qdrant = QdrantClient(url=QDRANT_URL, timeout=30)
    return _qdrant


def _get_embedder():
    global _embedder
    if _embedder is None:
        from sentence_transformers import SentenceTransformer

        device = os.getenv("EMBED_DEVICE", "").strip().lower() or "cpu"
        _embedder = SentenceTransformer(EMBED_MODEL, device=device, local_files_only=True)
    return _embedder


def _node_to_dict(node) -> Dict[str, Any]:
    props = dict(node.properties) if hasattr(node, "properties") else {}
    props["_labels"] = list(node.labels) if hasattr(node, "labels") else []
    return props


def _val_to_json(val: Any) -> Any:
    if hasattr(val, "properties") and hasattr(val, "labels"):
        return _node_to_dict(val)
    if hasattr(val, "properties") and hasattr(val, "relation"):
        return {"_rel": val.relation, **dict(val.properties)}
    if isinstance(val, list):
        return [_val_to_json(x) for x in val]
    if isinstance(val, dict):
        return {k: _val_to_json(v) for k, v in val.items()}
    return val


@mcp.tool()
def graph_stats() -> Dict[str, Any]:
    """Return node/edge counts by label, domain, and relationship type from FalkorDB and Qdrant."""
    g = _get_graph()
    labels = g.query("MATCH (n) RETURN labels(n)[0] AS label, count(n) AS cnt ORDER BY cnt DESC").result_set
    domains = g.query("MATCH (n) RETURN n.domain AS domain, count(n) AS cnt ORDER BY cnt DESC").result_set
    rels = g.query("MATCH ()-[r]->() RETURN type(r) AS rel, count(r) AS cnt ORDER BY cnt DESC").result_set

    qdrant_points = None
    try:
        info = _get_qdrant().get_collection(QDRANT_COLLECTION)
        qdrant_points = info.points_count
    except Exception as exc:
        qdrant_points = f"error: {exc}"

    return {
        "falkordb_graph": FALKOR_GRAPH,
        "nodes_by_label": {r[0]: r[1] for r in labels},
        "nodes_by_domain": {r[0]: r[1] for r in domains},
        "edges_by_type": {r[0]: r[1] for r in rels},
        "qdrant_collection": QDRANT_COLLECTION,
        "qdrant_points": qdrant_points,
    }


@mcp.tool()
def semantic_search(
    query: str,
    top_k: int = 10,
    domain: Optional[str] = None,
    label: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Semantic vector search across CRA, IEC 62443, ISO 27001, OWASP ASVS,
    CWE (incl. Hardware CWE-1194), CVE, Vendor, and Product nodes.
    """
    top_k = max(1, min(int(top_k), 50))
    vec = _get_embedder().encode([query], normalize_embeddings=True, show_progress_bar=False)[0].tolist()

    must = []
    if domain:
        must.append(FieldCondition(key="domain", match=MatchValue(value=domain)))
    if label:
        must.append(FieldCondition(key="label", match=MatchValue(value=label)))
    qfilter = Filter(must=must) if must else None

    res = _get_qdrant().query_points(
        collection_name=QDRANT_COLLECTION,
        query=vec,
        query_filter=qfilter,
        limit=top_k,
        with_payload=True,
    )
    return [{"score": round(p.score, 4), **(p.payload or {})} for p in res.points]


@mcp.tool()
def get_entity(node_id: str, max_neighbors: int = 40) -> Dict[str, Any]:
    """Fetch a single entity node by exact `id` or `ref_id` along with its incoming and outgoing neighbors."""
    g = _get_graph()
    max_neighbors = max(1, min(int(max_neighbors), 100))

    found = g.query(
        "MATCH (n) WHERE n.id = $q OR n.ref_id = $q RETURN n LIMIT 1",
        {"q": node_id},
    ).result_set
    if not found:
        return {"error": f"Entity not found: {node_id}"}

    node = _node_to_dict(found[0][0])
    eid = node["id"]

    out_rows = g.query(
        "MATCH (n {id: $id})-[r]->(m) "
        "RETURN type(r), r.rationale, r.note, m.id, labels(m)[0], m.domain, m.ref_id, m.name, m.description "
        "LIMIT $lim",
        {"id": eid, "lim": max_neighbors},
    ).result_set
    in_rows = g.query(
        "MATCH (m)-[r]->(n {id: $id}) "
        "RETURN type(r), r.rationale, r.note, m.id, labels(m)[0], m.domain, m.ref_id, m.name, m.description "
        "LIMIT $lim",
        {"id": eid, "lim": max_neighbors},
    ).result_set

    def _fmt(rows):
        return [
            {
                "rel": r[0],
                "rationale": r[1],
                "note": r[2],
                "id": r[3],
                "label": r[4],
                "domain": r[5],
                "ref_id": r[6],
                "name": r[7],
                "description": (r[8] or "")[:240],
            }
            for r in rows
        ]

    return {"node": node, "outgoing": _fmt(out_rows), "incoming": _fmt(in_rows)}


@mcp.tool()
def trace_compliance(
    query_or_id: str,
    max_hops: int = 2,
    limit: int = 40,
) -> Dict[str, Any]:
    """
    Hybrid GraphRAG trace: resolve a query (via exact ID or Qdrant semantic search)
    and traverse compliance/security relationships (MAPS_TO, BRIDGES_TO, ADDRESSES_CWE,
    CONTAINS_WEAKNESS, RELATED_WEAKNESS, HAS_WEAKNESS, CHILD_OF).
    """
    g = _get_graph()
    max_hops = max(1, min(int(max_hops), 3))
    limit = max(1, min(int(limit), 100))

    seed = g.query(
        "MATCH (n) WHERE n.id = $q OR n.ref_id = $q RETURN n.id, labels(n)[0], n.domain, n.name LIMIT 1",
        {"q": query_or_id},
    ).result_set

    if seed:
        start_id = seed[0][0]
        start_info = {"id": seed[0][0], "label": seed[0][1], "domain": seed[0][2], "name": seed[0][3], "via": "exact"}
    else:
        hits = semantic_search(query_or_id, top_k=3)
        if not hits:
            return {"error": f"No matching entity found for '{query_or_id}'"}
        start_id = hits[0]["node_id"]
        start_info = {**hits[0], "via": "semantic_search"}

    rel_filter = "MAPS_TO|BRIDGES_TO|ADDRESSES_CWE|CONTAINS_WEAKNESS|RELATED_WEAKNESS|HAS_WEAKNESS|HAS_SECTION|HAS_REQUIREMENT"
    rows = g.query(
        f"MATCH p = (s {{id: $id}})-[:{rel_filter}*1..{max_hops}]-(t) "
        "WHERE t.id <> $id "
        "RETURN [n IN nodes(p) | {id: n.id, label: labels(n)[0], domain: n.domain, ref_id: n.ref_id, name: coalesce(n.name, left(n.description, 100))}] AS nodes, "
        "[r IN relationships(p) | {type: type(r), rationale: r.rationale}] AS rels "
        "LIMIT $lim",
        {"id": start_id, "lim": limit},
    ).result_set

    paths = [{"nodes": r[0], "rels": r[1]} for r in rows]
    return {"seed": start_info, "hops": max_hops, "path_count": len(paths), "paths": paths}


@mcp.tool()
def assess_product(product_keyword: str, max_cves: int = 20) -> Dict[str, Any]:
    """
    Evaluate a product or vendor keyword against CVEs, CWEs (incl. Hardware CWE-1194),
    and trace back to related OWASP ASVS, IEC 62443, and CRA requirements.
    """
    g = _get_graph()
    max_cves = max(1, min(int(max_cves), 50))
    kw = product_keyword.strip().lower()

    prods = g.query(
        "MATCH (p:Product) WHERE toLower(p.name) CONTAINS $kw OR toLower(coalesce(p.vendor, '')) CONTAINS $kw "
        "OPTIONAL MATCH (v:Vendor)-[:PRODUCES]->(p) "
        "RETURN p.id, p.name, v.name LIMIT 15",
        {"kw": kw},
    ).result_set

    if not prods:
        return {"query": product_keyword, "matched_products": [], "cves": [], "weaknesses": [], "related_controls": []}

    prod_ids = [r[0] for r in prods]
    cve_rows = g.query(
        "MATCH (c:CVE)-[:AFFECTS]->(p:Product) WHERE p.id IN $pids "
        "RETURN DISTINCT c.id, c.cvss_score, c.has_hardware_cwe, left(c.description, 220) "
        "ORDER BY coalesce(c.cvss_score, 0) DESC LIMIT $lim",
        {"pids": prod_ids, "lim": max_cves},
    ).result_set

    cve_ids = [r[0] for r in cve_rows]
    cwe_rows = []
    controls = []
    if cve_ids:
        cwe_rows = g.query(
            "MATCH (c:CVE)-[:HAS_WEAKNESS]->(w:CWE) WHERE c.id IN $cids "
            "RETURN DISTINCT w.id, w.name, w.in_hw_view, count(DISTINCT c) AS cve_count "
            "ORDER BY cve_count DESC LIMIT 20",
            {"cids": cve_ids},
        ).result_set
        cwe_ids = [r[0] for r in cwe_rows]
        if cwe_ids:
            ctrl_rows = g.query(
                "MATCH (w:CWE) WHERE w.id IN $wids "
                "OPTIONAL MATCH (a:ASVSRequirement)-[:ADDRESSES_CWE]->(w) "
                "OPTIONAL MATCH (v:CWEView)-[:CONTAINS_WEAKNESS]->(w)<-[:BRIDGES_TO]-(iec:Requirement)<-[:BRIDGES_TO]-(cra:Requirement) "
                "RETURN DISTINCT w.id, a.ref_id, left(a.description, 120), iec.ref_id, iec.name, cra.ref_id, left(cra.description, 120) "
                "LIMIT 40",
                {"wids": cwe_ids},
            ).result_set
            for r in ctrl_rows:
                if r[1] or r[3] or r[5]:
                    controls.append({
                        "cwe": r[0],
                        "asvs_req": r[1],
                        "asvs_desc": r[2],
                        "iec_62443": r[3],
                        "iec_name": r[4],
                        "cra_ref": r[5],
                        "cra_desc": r[6],
                    })

    return {
        "query": product_keyword,
        "matched_products": [{"id": r[0], "name": r[1], "vendor": r[2]} for r in prods],
        "cves": [{"id": r[0], "cvss": r[1], "hardware_cwe": r[2], "description": r[3]} for r in cve_rows],
        "weaknesses": [{"id": r[0], "name": r[1], "in_hw_view": r[2], "cve_count": r[3]} for r in cwe_rows],
        "related_controls": controls,
    }


@mcp.tool()
def execute_cypher(cypher: str, limit: int = 50) -> Dict[str, Any]:
    """Execute a read-only Cypher query against the `cra_security_kg` FalkorDB graph."""
    if _WRITE_RE.search(cypher):
        return {"error": "Write operations are blocked; only read-only Cypher queries are allowed."}
    limit = max(1, min(int(limit), 200))
    g = _get_graph()
    res = g.query(cypher)
    headers = [h[1] if isinstance(h, (list, tuple)) and len(h) > 1 else str(h) for h in (res.header or [])]
    rows = [[_val_to_json(cell) for cell in row] for row in (res.result_set or [])[:limit]]
    return {"headers": headers, "row_count": len(rows), "truncated": len(res.result_set or []) > limit, "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CRA Security GraphRAG MCP Server")
    parser.add_argument(
        "--transport",
        choices=["streamable-http", "stdio"],
        default=os.getenv("MCP_TRANSPORT", "streamable-http"),
        help="MCP transport mode (default: streamable-http)",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("MCP_HOST", "127.0.0.1"),
        help="Bind host for streamable-http (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("MCP_PORT", "8795")),
        help="Bind port for streamable-http (default: 8795)",
    )
    args = parser.parse_args()

    if args.transport == "streamable-http":
        mcp.run(transport="streamable-http", host=args.host, port=args.port)
    else:
        mcp.run(transport="stdio")
