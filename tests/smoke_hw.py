"""Smoke test for the offline Altium hardware engine.

Uses local sample fixtures when present; skips those cases otherwise.
"""

import json
import os
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from takeapart.hardware import HardwareEngine

HW = HardwareEngine(str(BASE / "data"))
SAMPLES = Path(os.environ.get("TEMP", tempfile.gettempdir())) / "altium2kicad" / "Tests"

print("[1] unsupported suffix rejected")
try:
    HW.open(str(BASE / "README.md"))
except Exception as e:
    print("    rejected:", str(e)[:60])
else:
    raise AssertionError("README.md should be rejected")
assert HW.state() == {"open": False}

print("[2] PcbDoc parsing + SVG")
pcb = SAMPLES / "via2.PcbDoc"
if not pcb.is_file():
    print("    SKIP: sample not found:", pcb)
else:
    st = HW.open(str(pcb))
    print("    board:", st["summary"].get("board"), "| layers:", len(st["layers"]),
          "| comps:", len(st["components"]), "| nets:", len(st["nets"]))
    assert st["kind"] == "pcb"
    assert st["stats"]["tracks"] == 14 and st["stats"]["vias"] == 16
    assert "signal" in st["net_counts"] and st["net_counts"]["signal"] > 0
    assert st["layer_counts"]
    layer_names = {l["name"] for l in st["layers"]}
    # 标准丝印/阻焊/助焊层与已启用的机械层不能因为“没有解析到图元”而丢失
    assert {"Top Overlay", "Bottom Overlay", "Top Paste", "Bottom Paste",
            "Top Solder", "Bottom Solder", "Keep-Out Layer", "Multi-Layer"} <= layer_names
    assert "Mechanical 13" in layer_names and "Mechanical 1" in layer_names
    svg = HW.svg()
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert 'data-layer="1"' in svg
    assert 'data-net="signal"' in svg
    assert 'data-comp="' in svg
    st2 = HW.open(str(SAMPLES / "padshapes.PcbDoc"))
    print("    padshapes:", st2["stats"])
    assert st2["stats"]["pads"] == 20 and st2["stats"]["components"] == 10
    assert len(HW.svg()) > 5000

print("[3] SchDoc parsing + SVG")
sch = SAMPLES / "vias.SchDoc"
if not sch.is_file():
    print("    SKIP: sample not found:", sch)
else:
    st = HW.open(str(sch))
    des = [c["designator"] for c in st["components"]]
    print("    sheet:", st["summary"].get("sheet"), "| components:", des,
          "| wires:", st["stats"].get("wires"))
    assert st["kind"] == "sch"
    assert des[:5] == ["Q1", "Q2", "Q3", "Q4", "Q5"], des
    assert st["stats"]["wires"] == 6
    assert len(st["components"][0]["pins"]) == 3
    svg = HW.svg()
    ET.fromstring(svg)
    assert 'data-comp="Q1"' in svg
    st2 = HW.open(str(SAMPLES / "via2.SchDoc"))
    print("    via2 labels:", [n["name"] for n in st2["nets"]])
    assert {"gnd", "signal"} <= {n["name"] for n in st2["nets"]}

print("[4] project file + reset")
with tempfile.TemporaryDirectory() as td:
    proj = Path(td) / "demo.PrjPcb"
    proj.write_text("[Document1]\nDocumentPath=demo.PcbDoc\n", encoding="utf-8")
    (Path(td) / "demo.PcbDoc").write_bytes(b"")
    st = HW.open(str(proj))
    print("    docs:", st["documents"])
    assert st["kind"] == "project" and st["documents"] == ["demo.PcbDoc"]
    assert st["has_svg"] and not st["has_preview"]
HW.reset()
assert HW.state() == {"open": False}
try:
    HW.svg()
except RuntimeError as e:
    print("    reset rejects svg:", e)

print("HW SMOKE: PASS")
