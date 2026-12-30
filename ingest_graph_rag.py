#!/usr/bin/env python3
"""
Ingest graph-output/nodes.jsonl & edges.jsonl into FalkorDB and Qdrant.

Defaults:
  FalkorDB: 127.0.0.1:6379, graph='cra_security_kg'
  Qdrant:   http://127.0.0.1:6333, collection='cra_security_nodes'
  Embedder: BAAI/bge-m3 (1024-dim, locally cached, auto MPS/CPU)

Usage:
  .venv/bin/python ingest_graph_rag.py
  .venv/bin/python ingest_graph_rag.py --reset
  .venv/bin/python ingest_graph_rag.py --skip-cve-embed   # fast embed of frameworks/ASVS/CWE/Product
  .venv/bin/python ingest_graph_rag.py --skip-qdrant
  .venv/bin/python ingest_graph_rag.py --skip-falkordb
"""

import argparse
import collections
import datetime as dt
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

GRAPH_DIR = Path(__file__).resolve().parent / "graph-output"
NODES_PATH = GRAPH_DIR / "nodes.jsonl"
EDGES_PATH = GRAPH_DIR / "edges.jsonl"
STATS_PATH = GRAPH_DIR / "stats.json"

DEFAULT_FALKOR_HOST = os.getenv("FALKORDB_HOST", "127.0.0.1")
DEFAULT_FALKOR_PORT = int(os.getenv("FALKORDB_PORT", "6379"))
DEFAULT_FALKOR_GRAPH = os.getenv("FALKORDB_GRAPH", "cra_security_kg")

DEFAULT_QDRANT_URL = os.getenv("QDRANT_URL", "http://127.0.0.1:6333")
DEFAULT_QDRANT_COLLECTION = os.getenv("QDRANT_COLLECTION", "cra_security_nodes")

DEFAULT_EMBED_MODEL = os.getenv("EMBED_MODEL", "BAAI/bge-m3")
UUID_NS = uuid.UUID("7f3f9f52-4150-4f3b-9b7a-8b9f1d0e5a11")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _validate_ident(value: str, kind: str) -> str:
    if not _IDENT_RE.match(value):
        raise ValueError(f"Invalid Cypher {kind} identifier: {value!r}")
    return value


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def sanitize_props(d: Dict[str, Any], exclude: set) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in d.items():
        if k in exclude or v is None:
            continue
        if isinstance(v, (str, int, float, bool)):
            out[k] = v
        elif isinstance(v, list) and all(isinstance(x, (str, int, float, bool)) for x in v):
            out[k] = v
        else:
            out[k] = json.dumps(v, ensure_ascii=False)
    return out


def ingest_falkordb(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    host: str,
    port: int,
    graph_name: str,
    reset: bool,
    batch_size: int = 500,
) -> None:
    from falkordb import FalkorDB

    t0 = time.time()
    db = FalkorDB(host=host, port=port)
    g = db.select_graph(graph_name)

    if reset:
        try:
            g.delete()
            print(f"[FalkorDB] Deleted existing graph '{graph_name}'")
        except Exception:
            pass
        g = db.select_graph(graph_name)

    # Group nodes by label
    nodes_by_label: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    id_to_label: Dict[str, str] = {}
    for n in nodes:
        lbl = _validate_ident(n["label"], "label")
        id_to_label[n["id"]] = lbl
        props = sanitize_props(n, exclude={"label"})
        nodes_by_label[lbl].append(props)

    # Create indexes before bulk loading edges
    for lbl in nodes_by_label:
        for field in ("id", "ref_id", "domain"):
            try:
                g.query(f"CREATE INDEX FOR (n:{lbl}) ON (n.{field})")
            except Exception:
                pass

    # Load nodes in batches
    total_nodes = 0
    for lbl, rows in nodes_by_label.items():
        for i in range(0, len(rows), batch_size):
            chunk = rows[i : i + batch_size]
            g.query(
                f"UNWIND $rows AS row MERGE (n:{lbl} {{id: row.id}}) SET n += row",
                {"rows": chunk},
            )
            total_nodes += len(chunk)
    print(f"[FalkorDB] Loaded {total_nodes} nodes across {len(nodes_by_label)} labels into '{graph_name}' ({time.time() - t0:.1f}s)")

    # Group edges by (src_label, rel_type, tgt_label)
    t1 = time.time()
    edges_grouped: Dict[tuple, List[Dict[str, Any]]] = collections.defaultdict(list)
    for e in edges:
        src, tgt, rel = e["source"], e["target"], _validate_ident(e["type"], "relationship")
        sl = id_to_label.get(src)
        tl = id_to_label.get(tgt)
        if not sl or not tl:
            continue
        props = sanitize_props(e, exclude={"source", "target", "type"})
        edges_grouped[(sl, rel, tl)].append({"source": src, "target": tgt, "props": props})

    total_edges = 0
    for (sl, rel, tl), rows in edges_grouped.items():
        for i in range(0, len(rows), batch_size):
            chunk = rows[i : i + batch_size]
            g.query(
                f"UNWIND $rows AS row "
                f"MATCH (a:{sl} {{id: row.source}}) "
                f"MATCH (b:{tl} {{id: row.target}}) "
                f"MERGE (a)-[r:{rel}]->(b) "
                f"SET r += row.props",
                {"rows": chunk},
            )
            total_edges += len(chunk)
    print(f"[FalkorDB] Loaded {total_edges} edges in {time.time() - t1:.1f}s")

    # Verify counts
    nc = g.query("MATCH (n) RETURN count(n)").result_set[0][0]
    ec = g.query("MATCH ()-[r]->() RETURN count(r)").result_set[0][0]
    print(f"[FalkorDB] Verified graph '{graph_name}': {nc} nodes, {ec} edges")


def build_embed_text(n: Dict[str, Any]) -> str:
    parts = [
        f"[{n.get('domain', '')}]",
        str(n.get("label", "")),
        str(n.get("ref_id", "") or n.get("id", "")),
    ]
    if n.get("name"):
        parts.append(str(n["name"]))
    if n.get("vendor"):
        parts.append(f"vendor: {n['vendor']}")
    if n.get("description"):
        parts.append(str(n["description"])[:800])
    if n.get("framework"):
        parts.append(f"framework: {n['framework']}")
    return " | ".join(p for p in parts if p)


def pick_device() -> str:
    env_dev = os.getenv("EMBED_DEVICE", "").strip().lower()
    if env_dev in ("cpu", "mps", "cuda"):
        return env_dev
    try:
        import torch
        if torch.backends.mps.is_available():
            return "mps"
        if torch.cuda.is_available():
            return "cuda"
    except Exception:
        pass
    return "cpu"


def ingest_qdrant(
    nodes: List[Dict[str, Any]],
    qdrant_url: str,
    collection: str,
    model_name: str,
    reset: bool,
    skip_cve_embed: bool,
    batch_size: int = 64,
) -> None:
    from qdrant_client import QdrantClient
    from qdrant_client.models import Distance, PayloadSchemaType, PointStruct, VectorParams
    from sentence_transformers import SentenceTransformer

    target_nodes = [
        n for n in nodes
        if not (skip_cve_embed and n.get("label") == "CVE")
        and not n.get("stub")
    ]
    print(f"[Qdrant] Preparing to embed {len(target_nodes)} nodes (skip_cve_embed={skip_cve_embed})...")

    device = pick_device()
    print(f"[Qdrant] Loading embedding model '{model_name}' on device='{device}' (local_files_only=True)...")
    t0 = time.time()
    model = SentenceTransformer(model_name, device=device, local_files_only=True)
    dim = model.get_sentence_embedding_dimension()
    print(f"[Qdrant] Model loaded in {time.time() - t0:.1f}s (dim={dim})")

    client = QdrantClient(url=qdrant_url, timeout=60, check_compatibility=False)
    exists = client.collection_exists(collection)
    if exists and reset:
        client.delete_collection(collection)
        exists = False
    if not exists:
        client.create_collection(
            collection_name=collection,
            vectors_config=VectorParams(size=dim, distance=Distance.COSINE),
        )
        print(f"[Qdrant] Created collection '{collection}' (dim={dim}, Cosine)")
    for field, schema in [
        ("domain", PayloadSchemaType.KEYWORD),
        ("label", PayloadSchemaType.KEYWORD),
        ("ref_id", PayloadSchemaType.KEYWORD),
        ("framework", PayloadSchemaType.KEYWORD),
        ("severity", PayloadSchemaType.KEYWORD),
        ("cvss_score", PayloadSchemaType.FLOAT),
        ("has_hardware_cwe", PayloadSchemaType.BOOL),
        ("in_hw_view", PayloadSchemaType.BOOL),
    ]:
        try:
            client.create_payload_index(collection, field_name=field, field_schema=schema)
        except Exception:
            pass

    t1 = time.time()
    total = 0
    for i in range(0, len(target_nodes), batch_size):
        chunk = target_nodes[i : i + batch_size]
        texts = [build_embed_text(n) for n in chunk]
        vectors = model.encode(texts, batch_size=batch_size, normalize_embeddings=True, show_progress_bar=False)
        points = []
        for n, vec, txt in zip(chunk, vectors, texts):
            pid = str(uuid.uuid5(UUID_NS, n["id"]))
            payload = {
                "node_id": n["id"],
                "label": n.get("label"),
                "domain": n.get("domain"),
                "ref_id": n.get("ref_id"),
                "name": n.get("name"),
                "framework": n.get("framework"),
                "cvss_score": n.get("cvss_score"),
                "severity": n.get("severity"),
                "cvss_vector": n.get("cvss_vector"),
                "date_published": n.get("date_published"),
                "affected_versions": n.get("affected_versions"),
                "references": n.get("references"),
                "in_hw_view": n.get("in_hw_view"),
                "has_hardware_cwe": n.get("has_hardware_cwe"),
                "description": (n.get("description") or "")[:600],
                "text": txt[:900],
            }
            points.append(PointStruct(id=pid, vector=vec.tolist(), payload=payload))
        client.upsert(collection_name=collection, points=points)
        total += len(points)
        if total % (batch_size * 10) == 0 or total == len(target_nodes):
            print(f"[Qdrant] Embedded & upserted {total}/{len(target_nodes)} ({time.time() - t1:.1f}s)")

    info = client.get_collection(collection)
    print(f"[Qdrant] Verified collection '{collection}': {info.points_count} points")


def load_stats(path: Path) -> Dict[str, Any]:
    """Load stats.json if present, tolerating legacy files missing new metadata fields."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def build_dataset_meta(stats: Dict[str, Any], ingest_status: str, now_iso: Optional[str] = None) -> Dict[str, Any]:
    ts = now_iso or dt.datetime.now(dt.timezone.utc).isoformat()
    src_vers = stats.get("source_versions")
    return {
        "id": "current",
        "dataset_timestamp": stats.get("dataset_timestamp"),
        "last_ingested_at": ts if ingest_status == "complete" else None,
        "frameworks_updated_at": ts if ingest_status == "complete" else None,
        "ingest_status": ingest_status,
        "cve_mode": stats.get("cve_mode"),
        "cwe_fallback_used": bool(stats.get("cwe_fallback_used", False)),
        "source_versions": json.dumps(src_vers, ensure_ascii=False) if isinstance(src_vers, dict) else None,
    }


def upsert_dataset_meta(host: str, port: int, graph_name: str, meta: Dict[str, Any]) -> None:
    from falkordb import FalkorDB

    db = FalkorDB(host=host, port=port)
    g = db.select_graph(graph_name)
    props = {k: v for k, v in meta.items() if v is not None}
    g.query("MERGE (m:DatasetMeta {id: $id}) SET m += $props", {"id": props["id"], "props": props})


def resolve_skip_cve_embed(embed_cves: bool, skip_cve_embed_alias: bool) -> bool:
    """Default is skip CVE embeddings (True) unless --embed-cves is explicitly passed."""
    if embed_cves:
        return False
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest CRA GraphRAG into FalkorDB & Qdrant")
    parser.add_argument("--falkor-host", default=DEFAULT_FALKOR_HOST)
    parser.add_argument("--falkor-port", type=int, default=DEFAULT_FALKOR_PORT)
    parser.add_argument("--graph", default=DEFAULT_FALKOR_GRAPH)
    parser.add_argument("--qdrant-url", default=DEFAULT_QDRANT_URL)
    parser.add_argument("--collection", default=DEFAULT_QDRANT_COLLECTION)
    parser.add_argument("--model", default=DEFAULT_EMBED_MODEL)
    parser.add_argument("--reset", action="store_true", help="Drop & recreate target graph/collection")
    parser.add_argument("--skip-falkordb", action="store_true")
    parser.add_argument("--skip-qdrant", action="store_true")
    parser.add_argument("--embed-cves", action="store_true", help="Opt in to embedding CVE nodes in Qdrant (default: skipped)")
    parser.add_argument("--skip-cve-embed", action="store_true", help="Deprecated no-op alias (skipping CVE embeddings is now the default)")
    args = parser.parse_args()

    skip_cve_embed = resolve_skip_cve_embed(args.embed_cves, args.skip_cve_embed)
    stats = load_stats(STATS_PATH)
    nodes = load_jsonl(NODES_PATH)
    edges = load_jsonl(EDGES_PATH)
    print(f"Loaded {len(nodes)} nodes and {len(edges)} edges from {GRAPH_DIR} (skip_cve_embed={skip_cve_embed})")

    if not args.skip_falkordb:
        ingest_falkordb(nodes, edges, args.falkor_host, args.falkor_port, args.graph, reset=args.reset)
        upsert_dataset_meta(
            args.falkor_host,
            args.falkor_port,
            args.graph,
            build_dataset_meta(stats, ingest_status="in_progress"),
        )
    if not args.skip_qdrant:
        ingest_qdrant(nodes, args.qdrant_url, args.collection, args.model, reset=args.reset, skip_cve_embed=skip_cve_embed)
    if not args.skip_falkordb:
        upsert_dataset_meta(
            args.falkor_host,
            args.falkor_port,
            args.graph,
            build_dataset_meta(stats, ingest_status="complete"),
        )


if __name__ == "__main__":
    main()
