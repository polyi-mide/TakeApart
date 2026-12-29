"""Boundary checks for reverse-core provider adapters and evidence serialization."""

from pathlib import Path
import json
import threading
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import evidence_graph
from takeapart.agent import AgentManager


class FakeStatic:
    meta = {"path": "sample.bin", "proc": "metapc", "bits": 64}

    def __init__(self, responses):
        self.responses = responses

    def call(self, command, args=None):
        value = self.responses.get(command)
        return value() if callable(value) else value


def manager(static):
    obj = object.__new__(AgentManager)
    obj.static = static
    obj.lock = threading.RLock()
    obj._cache = {}
    return obj


def main():
    # Malformed worker payloads become one controlled RuntimeError and are not
    # cached as an empty success, so a later healthy worker response can recover.
    for bad in (None, [], "bad"):
        obj = manager(FakeStatic({"functions": bad}))
        try:
            obj._functions()
        except RuntimeError as exc:
            assert "functions" in str(exc)
        else:
            raise AssertionError("malformed functions response was accepted")

    obj = manager(FakeStatic({"functions": {"functions": [{"ea": 1}, "bad"]}}))
    assert obj._functions() == [{"ea": 1}]
    obj = manager(FakeStatic({"functions": {"functions": [{"name": "missing_ea"}]},
                              "imports": {"imports": []}, "strings": {"strings": []},
                              "segments": {"segments": [{"name": "bad"},
                                                          {"name": ".text", "start": 0x10,
                                                           "end": 0x20}]}}))
    assert obj.tool_list_functions({})["functions"] == []
    assert len(obj.tool_segments_info({})["segments"]) == 1

    obj = manager(FakeStatic({"disasm": {"start": 0x1000, "lines": ["bad", {"ea": 0x1000}]},
                              "xrefs": {"items": [None, {"ea": 2}]},
                              "func_rel": {"callers": [None, {"ea": 2}],
                                           "callees": ["bad", {"ea": 3}]},
                              "hex": {"hex": "90", "lines": [None, {"text": "90"}]},
                              "search": {"results": ["bad", -1, 2]},
                              "gadget_scan": {"hits": [None, {"ea": "bad"}, {"ea": 3}]}}))
    obj._target_ea = lambda args, **kwargs: 0x1000
    assert obj.tool_disasm({"target": "0x1000"})["count"] == 1
    assert obj.tool_xrefs({"target": "0x1000"})["count"] == 1
    assert len(obj.tool_relations({"target": "0x1000"})["callers"]) == 1
    assert len(obj.tool_read_hex({"ea": "0x1000"})["lines"]) == 1
    assert obj.tool_search_bytes({"pattern": "90"})["results"] == ["0x2"]
    assert obj.tool_find_gadgets({})["hits"] == [{"ea": "0x3", "text": None, "seg": None}]

    obj.static.responses["pseudo"] = {"ea": 0x1000, "text": "x" * 100_000,
                                      "method": "heuristic-pseudoc", "confidence": 0.58}
    pseudo = obj.tool_pseudo({"target": "0x1000", "max": 2000})
    assert len(pseudo["text"]) == 60_000 and pseudo["method"] == "heuristic-pseudoc"

    # The independent CFG tool rejects malformed disassembly/hex envelopes
    # before attempting to decode arbitrary values.
    obj = manager(FakeStatic({"disasm": [], "hex": {"hex": "90"}}))
    obj._target_ea = lambda args, **kwargs: 0x1000
    try:
        obj.tool_cfg({"target": "0x1000"})
    except RuntimeError as exc:
        assert "反汇编" in str(exc)
    else:
        raise AssertionError("malformed disassembly response was accepted")

    obj = manager(FakeStatic({"disasm": {"start": 0x1000}, "hex": []}))
    obj._target_ea = lambda args, **kwargs: 0x1000
    try:
        obj.tool_cfg({"target": "0x1000"})
    except RuntimeError as exc:
        assert "字节" in str(exc)
    else:
        raise AssertionError("malformed hex response was accepted")

    # Hostile report values stay bounded and JSON-safe.
    report = {"chains": [{"hops": [{"layer": "firmware",
                                      "label": "x" * 5000,
                                      "confidence": float("nan")}]}],
              "findings": [{"locations": [{"layer": "firmware",
                                               "path": "x",
                                               "label": "0x1"}]}]}
    graph = evidence_graph.build(report)
    json.dumps(graph, ensure_ascii=False, allow_nan=False)
    assert all(len(node.get("label", "")) <= 400 for node in graph["nodes"])
    address_node = evidence_graph.build({"chains": [{"hops": [{
        "layer": "firmware", "label": "tiny 0x1 and long 0x12345678901234567"
    }]}]})["nodes"][0]
    assert address_node["address"] == "0x1"
    print("REVERSE BOUNDARIES SMOKE: PASS")


if __name__ == "__main__":
    main()

