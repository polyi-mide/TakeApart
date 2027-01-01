"""Offline regression for the hardware -> MMIO -> function -> CFG evidence chain."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import evidence_graph, pipeline


class FakeStatic:
    meta = {"path": r"C:\firmware\uart.elf", "proc": "ARM", "bits": 64}

    def busy(self):
        return False

    def call(self, command, args=None):
        if command == "hex":
            # mov x0,x1; add x0,x0,x2; ret.  This gives the reaching-
            # definition layer a real resolved use-def fact to export.
            return {"hex": "e00301aa0000028bc0035fd6"}
        raise AssertionError(command)


def main():
    space = pipeline._address_space_snapshot({
        "path": r"C:\firmware\uart.bin", "base": 0x08000000,
        "entry": 0x08000101, "proc": "ARM",
    })
    assert space["load_base"] == "0x8000000", space
    assert space["runtime_base"] == "", space
    assert space["verification_status"] == "unverified", space

    mmio = {"items": [{
        "register": "UART2_LSR",
        "mmio_hex": "0xfeb50014",
        "category": "uart",
        "functions": [{"name": "uart_poll", "ea": 0x200000}],
    }]}
    anchors = pipeline._collect_cfg_anchors(FakeStatic(), FakeStatic.meta, mmio)
    assert len(anchors) == 1, anchors
    assert anchors[0]["decoder_available"] is True, anchors[0]
    assert anchors[0]["blocks"] and (
        anchors[0]["edges"] or anchors[0]["dataflow"]["links"]
    ), anchors[0]
    coverage = pipeline._cfg_coverage(mmio, anchors, static_available=True)
    assert coverage["scope"] == "mmio_functions_only", coverage
    assert coverage["function_total"] == 1 and coverage["decoder_available"] == 1, coverage

    report = {"stages": {
        "hardware": {"present": True, "path": r"C:\board\board.kicad_sch",
                      "name": "board", "pin_map": [{"peripheral": "UART2", "nets": ["DBG_TX"]}]},
        "hwmap": {"present": True, "path": r"C:\board\board.dts", "title": "RK3588",
                  "peripherals": [{"name": "UART2", "node": "/soc/uart@feb50000",
                                   "base": "0xfeb50000", "status": "okay"}]},
        "firmware": {"present": True, "static_path": FakeStatic.meta["path"],
                     "mmio_items": mmio["items"], "cfg_anchors": anchors},
        "models": {"present": False},
    }, "chains": [], "findings": []}
    graph = evidence_graph.attach(report)["evidence_graph"]
    assert any(node["label"].startswith("函数 uart_poll") for node in graph["nodes"]), graph
    assert any(node["label"].startswith("CFG 基本块") for node in graph["nodes"]), graph
    assert any(node.get("source_evidence_id", "").startswith("ir-")
               for node in graph["nodes"] if node["label"].startswith("CFG 基本块")), graph
    assert any(node.get("source_evidence_id", "").startswith("ir-")
               for node in graph["nodes"] if node["label"].startswith("数据流")), graph
    assert any(edge["relation"] == "mmio_xref" for edge in graph["edges"]), graph
    assert any(edge["relation"] == "cfg_contains" for edge in graph["edges"]), graph
    assert any(edge["relation"].startswith("cfg_") for edge in graph["edges"]), graph
    assert any(edge["relation"].startswith("cfg_dataflow_") for edge in graph["edges"]), graph
    assert all(edge["provenance"] == ("unknown" if edge["relation"].endswith("unknown") else "inferred")
               for edge in graph["edges"] if edge["relation"].startswith("cfg_")), graph
    assert any(str(node.get("source_evidence_id") or "").startswith("ir-")
               for node in graph["nodes"]), graph
    json.dumps(report, ensure_ascii=False)
    print("SOFT HARDWARE CFG SMOKE: PASS", len(graph["nodes"]), len(graph["edges"]))


if __name__ == "__main__":
    main()
