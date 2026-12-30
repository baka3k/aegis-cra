"""Unit tests for cra_graphrag_mcp.py query fixes (P01)."""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cra_graphrag_mcp as srv


class FakeResult:
    def __init__(self, rows, header=None):
        self.result_set = rows
        self.header = header or []


class FakeNode:
    def __init__(self, props, labels=None):
        self.properties = props
        self.labels = labels or ["DatasetMeta"]


class FakeGraph:
    def __init__(self, handler):
        self._handler = handler
        self.calls = []

    def query(self, cypher, params=None):
        self.calls.append(("query", cypher, params))
        return self._handler(cypher, params)

    def ro_query(self, cypher, params=None, timeout=None):
        self.calls.append(("ro_query", cypher, params, timeout))
        return self._handler(cypher, params)


def _patch_graph(monkeypatch, handler):
    g = FakeGraph(handler)
    monkeypatch.setattr(srv, "_get_graph", lambda: g)
    return g


def test_assess_product_hw_view_controls(monkeypatch) -> None:
    def handler(cypher, params):
        if "MATCH (p:Product)" in cypher:
            return FakeResult([["product:acme:chip", "ChipX", "Acme"]])
        if "MATCH (c:CVE)-[:AFFECTS]" in cypher:
            return FakeResult([["CVE-2026-0001", 8.5, True, "hw bug"]])
        if "MATCH (c:CVE)-[:HAS_WEAKNESS]" in cypher:
            return FakeResult([["CWE-1200", "Weak", True, 1]])
        if "CWE-1194" in cypher:
            assert "RELATED_WEAKNESS*0..1" in cypher
            return FakeResult([["CWE-1200", "V1.2.3", "desc", "EDR-3.11", "Tamper", "1.1.2.k", "cra desc"]])
        return FakeResult([])

    g = _patch_graph(monkeypatch, handler)
    out = srv.assess_product("ChipX")
    assert out["related_controls"][0]["iec_62443"] == "EDR-3.11"
    assert out["related_controls"][0]["cra_ref"] == "1.1.2.k"
    assert any("CWE-1194" in c[1] for c in g.calls)


def test_trace_compliance_includes_child_and_chapter(monkeypatch) -> None:
    captured = []

    def handler(cypher, params):
        captured.append(cypher)
        if "LIMIT 1" in cypher:
            return FakeResult([["urn:cra:1.1.2.a", "Requirement", "CRA", "Req"]])
        return FakeResult([])

    _patch_graph(monkeypatch, handler)
    srv.trace_compliance("urn:cra:1.1.2.a", max_hops=2)
    traversal = captured[-1]
    assert "CHILD_OF" in traversal
    assert "HAS_CHAPTER" in traversal


def test_search_cves_fallback_without_qdrant_cves(monkeypatch) -> None:
    class FakeEmbedder:
        def encode(self, *args, **kwargs):
            class _Arr:
                def tolist(self):
                    return [0.1, 0.2]
            return [_Arr()]

    class FakeQdrant:
        def query_points(self, **kwargs):
            return SimpleNamespace(points=[])

    monkeypatch.setattr(srv, "_get_embedder", lambda: FakeEmbedder())
    monkeypatch.setattr(srv, "_get_qdrant", lambda: FakeQdrant())

    def handler(cypher, params):
        assert "CONTAINS $qkw" in cypher
        return FakeResult([["CVE-2026-4242", 9.1, "CRITICAL", "CVSS:3.1/...", "2026-12-01", False, [], [], "openssl bug", ["CWE-119"]]])

    _patch_graph(monkeypatch, handler)
    out = srv.search_cves(query="openssl")
    assert out["count"] == 1
    assert out["search_mode"] == "falkordb_fallback"
    assert out["results"][0]["id"] == "CVE-2026-4242"


def test_execute_cypher_ro_query_and_limit(monkeypatch) -> None:
    g = _patch_graph(monkeypatch, lambda c, p: FakeResult([["ok"]], header=[[0, "col"]]))

    # Literal containing 'set' and 'delete' is allowed via ro_query
    res = srv.execute_cypher("MATCH (n) WHERE n.name = 'delete set' RETURN n.name // trailing comment;", limit=10)
    assert res["row_count"] == 1
    assert g.calls[-1][0] == "ro_query"
    assert g.calls[-1][1].endswith("LIMIT 10")
    assert g.calls[-1][3] == 5000

    # Existing larger LIMIT is capped
    srv.execute_cypher("MATCH (n) RETURN n LIMIT 999", limit=25)
    assert g.calls[-1][1].endswith("LIMIT 25")

    # Reject UNION, stacked ';', unbounded [*], and genuine writes
    assert "error" in srv.execute_cypher("MATCH (n) RETURN n UNION MATCH (m) RETURN m")
    assert "error" in srv.execute_cypher("MATCH (n) RETURN n; MATCH (m) RETURN m")
    assert "error" in srv.execute_cypher("MATCH (n)-[*]-(m) RETURN m")
    assert "error" in srv.execute_cypher("MATCH (n)-[r*]-(m) RETURN m")
    assert "error" in srv.execute_cypher("MATCH (n)-[*1..]-(m) RETURN m")
    assert "error" in srv.execute_cypher("MATCH (n)-[*1..50]-(m) RETURN m")
    assert "error" in srv.execute_cypher("MATCH (n) DETACH DELETE n")
    assert "error" in srv.execute_cypher("CALL db.labels()")

    # Fail-closed when ro_query is missing
    class RWOnlyGraph:
        def query(self, cypher, params=None):
            raise AssertionError("Must not fall back to read-write query()")

    with pytest.raises(RuntimeError):
        srv._run_ro_query(RWOnlyGraph(), "MATCH (n) RETURN n")


def test_graph_stats_returns_dataset_meta(monkeypatch) -> None:
    def handler(cypher, params):
        if "DatasetMeta" in cypher:
            return FakeResult(
                [
                    [
                        FakeNode(
                            {
                                "id": "current",
                                "dataset_timestamp": "2026-12-30T04:00:00Z",
                                "last_ingested_at": "2026-12-30T05:00:00Z",
                                "ingest_status": "complete",
                                "cve_mode": "delta",
                                "cwe_fallback_used": False,
                                "source_versions": '{"cve_zip": "2026-12-30_delta_CVEs_at_0400Z.zip"}',
                            }
                        )
                    ]
                ]
            )
        return FakeResult([["CVE", 10]])

    _patch_graph(monkeypatch, handler)
    monkeypatch.setattr(srv, "_get_qdrant", lambda: SimpleNamespace(get_collection=lambda c: SimpleNamespace(points_count=100)))
    stats = srv.graph_stats()
    assert stats["ingest_status"] == "complete"
    assert stats["frameworks_updated_at"] == "2026-12-30T05:00:00Z"
    assert stats["source_versions"]["cve_zip"] == "2026-12-30_delta_CVEs_at_0400Z.zip"
