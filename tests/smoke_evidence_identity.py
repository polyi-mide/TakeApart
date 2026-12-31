"""Path-independent evidence identity contract checks."""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart.evidence_graph import build
from takeapart.pipeline import _bounded_text_list, _source_identity


def graph(path, identity):
    return build({
        "source_identities": {str(path): identity},
        "chains": [{"hops": [{"layer": "firmware", "path": str(path),
                                  "label": "函数 0x1000", "confidence": 0.9}]}],
    })


def main():
    with tempfile.TemporaryDirectory(prefix="takeapart_identity_") as td:
        a = Path(td) / "old" / "fw.bin"
        b = Path(td) / "new" / "fw.bin"
        a.parent.mkdir(); b.parent.mkdir()
        a.write_bytes(b"stable fixture\0" * 32)
        b.write_bytes(a.read_bytes())
        ia = _source_identity(a)
        ib = _source_identity(b)
        assert ia["digest"] == ib["digest"] and ia["complete"] is True
        left = graph(a, ia)
        right = graph(b, ib)
        assert left["nodes"][0]["evidence_id"] == right["nodes"][0]["evidence_id"]
        assert left["nodes"][0].get("source_identity", "").startswith("sha256:")
        assert left["nodes"][0].get("legacy_evidence_id")
        assert left["id_scheme"].startswith("sha256(layer|source_identity")
        json.dumps(left, ensure_ascii=False, allow_nan=False)
        # Legacy direct callers keep the old path-based identity contract.
        legacy_a = build({"chains": [{"hops": [{"layer": "firmware", "path": str(a), "label": "x"}]}]})
        legacy_b = build({"chains": [{"hops": [{"layer": "firmware", "path": str(b), "label": "x"}]}]})
        assert legacy_a["nodes"][0]["evidence_id"] != legacy_b["nodes"][0]["evidence_id"]
        # Directory identities are path-independent and include bounded
        # content samples, so a same-sized content change cannot silently
        # reuse the previous evidence IDs.
        tree_a = Path(td) / "tree-a"
        tree_b = Path(td) / "tree-b"
        for tree in (tree_a, tree_b):
            (tree / "nested").mkdir(parents=True)
            (tree / "nested" / "a.bin").write_bytes(b"alpha" * 200)
            (tree / "z.txt").write_text("stable", encoding="utf-8")
        da = _source_identity(tree_a)
        db = _source_identity(tree_b)
        assert da["digest"] == db["digest"] and da["kind"] == "directory_manifest"
        (tree_b / "z.txt").write_text("changed", encoding="utf-8")
        assert _source_identity(tree_b)["digest"] != da["digest"]
        # The graph must report input truncation when the bounded chain cap
        # drops rows. Silent loss would make the UI look complete.
        capped = build({"chains": [
            {"hops": [{"layer": "firmware", "path": str(a), "label": f"chain-{i}"}]}
            for i in range(81)
        ]})
        assert capped["truncated"] and capped["input_truncated"]["chains"] is True
        finding_capped = build({"findings": [
            {"locations": [{"layer": "firmware", "path": str(a), "label": f"finding-{i}"}]}
            for i in range(801)
        ]})
        assert finding_capped["truncated"] and finding_capped["input_truncated"]["findings"] is True
        exact = build({"chains": [
            {"hops": [{"layer": "firmware", "path": str(a),
                       "label": f"exact-{chain}-{hop}"}
                      for hop in range(8)]}
            for chain in range(75)
        ]})
        assert len(exact["nodes"]) == 600 and exact["truncated"] is False, exact
        consumed = []
        def hostile_rows():
            for i in range(100_000):
                consumed.append(i)
                yield f"v{i}"
        assert _bounded_text_list(hostile_rows(), 4) == ["v0", "v1", "v2", "v3"]
        assert len(consumed) == 4
        # An iterator can fail while being consumed.  The graph boundary must
        # stop cleanly and mark the result incomplete instead of propagating a
        # RuntimeError into the HTTP worker.
        class FailingRows:
            def __iter__(self):
                return self
            def __next__(self):
                raise RuntimeError("synthetic iterator failure")
        failed = build({"chains": FailingRows()})
        assert failed["truncated"] and failed["input_truncated"]["chains"] is True
        class HostileText:
            def __str__(self):
                raise RuntimeError("synthetic __str__ failure")
        hostile_text = build({"chains": [{"hops": [{
            "layer": HostileText(), "path": HostileText(), "label": HostileText()
        }]}]})
        assert isinstance(hostile_text, dict) and hostile_text["nodes"] == []
        class BrokenIter:
            def __iter__(self):
                raise RuntimeError("synthetic iterator construction failure")
        failed_ctor = build({"chains": BrokenIter()})
        assert failed_ctor["truncated"] and failed_ctor["input_truncated"]["chains"] is True
        # Pinctrl and the Ghidra function index are first-class cross-layer
        # anchors, rather than opaque arrays that disappear from the graph.
        enriched = build({
            "stages": {
                "hardware": {"present": True, "path": str(a), "name": "board"},
                "hwmap": {"present": True, "path": str(a), "peripherals": [{
                    "name": "uart2", "node": "/soc/serial@1", "base": "0x1000",
                    "pinctrl": ["uart2m0_xfer"], "pins": ["GPIO1_A2", "GPIO1_A3"],
                }]},
                "firmware": {"present": True, "static_path": str(a),
                             "function_index": [{"name": "uart_poll", "ea": 0x1000, "size": 24}],
                             "function_index_truncated": True},
            }
        })
        labels = {str(row.get("label") or "") for row in enriched["nodes"]}
        assert any(label.startswith("pinctrl uart2m0_xfer") for label in labels)
        assert any(label.startswith("引脚 GPIO1_A2") for label in labels)
        assert any(label.startswith("函数索引 uart_poll") for label in labels)
        assert any(row.get("relation") == "configures" for row in enriched["edges"])
        assert any(row.get("relation") == "routes_pin" for row in enriched["edges"])
        assert enriched["truncated"] and enriched["input_truncated"]["functions"] is True
        # CFG anchors and their nested blocks/edges/data-flow are also
        # bounded evidence.  Overflow must be visible to callers instead of
        # silently presenting a partial reverse-engineering graph as complete.
        anchor = {
            "function_name": "bounded",
            "function_ea": 0x1000,
            "blocks": [{"start": 0x1000 + i * 4, "end": 0x1004 + i * 4,
                         "evidence_id": f"b{i}", "instructions": []}
                        for i in range(129)],
            "edges": [{"source": "b0", "target": "b1", "kind": "flow"}
                      for _ in range(257)],
            "dataflow": {
                "links": [{"source": "i0", "target": "i1", "register": "r0"}
                          for _ in range(257)],
                "unknown": [{"use": "i1", "register": "r0"} for _ in range(33)],
            },
        }
        cfg_capped = build({"stages": {"firmware": {
            "present": True, "static_path": str(a), "cfg_anchors": [anchor] * 13,
        }}})
        assert cfg_capped["truncated"]
        flags = cfg_capped["input_truncated"]
        assert flags["cfg_anchors"] and flags["cfg_blocks"]
        assert flags["cfg_edges"] and flags["cfg_dataflow"]
    print("EVIDENCE IDENTITY SMOKE: PASS")


if __name__ == "__main__":
    main()
