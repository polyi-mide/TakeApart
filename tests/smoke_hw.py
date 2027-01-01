"""Smoke test for the offline Altium hardware engine.

Uses local sample fixtures when present; skips those cases otherwise.
"""

import json
import os
import shutil
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from takeapart import hwaudit
from takeapart import cross as cross_engine
from takeapart.hardware import HardwareEngine, analyze_debug, build_sch_netlist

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
    csv_text = HW.bom_csv()
    assert csv_text.startswith("\ufeff") and "位号" in csv_text and "Q1" in csv_text, csv_text[:200]
    dbg = HW.debug()
    assert dbg["path"] and isinstance(dbg["buses"], list) and isinstance(dbg["mcu"], list)
    print("    BOM rows:", len(csv_text.splitlines()) - 1, "| debug notes:", len(dbg["notes"]))

print("[4] project file + reset")
with tempfile.TemporaryDirectory() as td:
    proj = Path(td) / "demo.PrjPcb"
    # The same PCB can be listed with two relative spellings.  The project
    # loader should resolve and parse it once, instead of retaining duplicate
    # board entries and wasting memory.
    proj.write_text("[Document1]\nDocumentPath=demo.PcbDoc\n[Document2]\nDocumentPath=./demo.PcbDoc\n", encoding="utf-8")
    (Path(td) / "demo.PcbDoc").write_bytes(b"")
    st = HW.open(str(proj))
    print("    docs:", st["documents"])
    assert st["kind"] == "project" and st["documents"] == ["demo.PcbDoc", "./demo.PcbDoc"]
    assert st["summary"]["pcbs"] == 1, st["summary"]
    assert st["has_svg"] and not st["has_preview"]
HW.reset()
assert HW.state() == {"open": False}
try:
    HW.svg()
except RuntimeError as e:
    print("    reset rejects svg:", e)

print("[5] debug interface detection (synthetic PCB model)")
model = {
    "kind": "pcb",
    "nets": [{"name": "UART1_TX"}, {"name": "UART1_RX"}, {"name": "SWDIO"},
             {"name": "SWCLK"}, {"name": "JTAG_TCK"}, {"name": "CAN_TX"},
             {"name": "SPI1_CS"}],
    "pads": [{"name": "9", "net_name": "UART1_TX", "component": 0,
              "x": 1.5, "y": 2.5, "layer": 1, "hole": 0.0}],
    "texts": [{"text": "TX", "x": 0.0, "y": 0.0, "layer": 33}],
    "components": [
        {"index": 0, "designator": "U1", "comment": "STM32F103C8T6",
         "pattern": "LQFP48", "x": 0, "y": 0, "layer": "TOP", "rotation": 0},
        {"index": 1, "designator": "U2", "comment": "W25Q64JVSSIQ",
         "pattern": "SOIC-8", "x": 0, "y": 0, "layer": "TOP", "rotation": 0},
    ],
    "layers": [{"id": 1, "name": "Top Layer"}, {"id": 33, "name": "Top Overlay"}],
}
dbg = analyze_debug(model)
buses = {b["bus"]: b for b in dbg["buses"]}
assert set(buses) == {"UART", "SWD", "JTAG", "SPI"}, sorted(buses)
assert buses["UART"]["confidence"] == "high" and len(buses["UART"]["nets"]) == 2
assert "CAN_TX" not in json.dumps(dbg, ensure_ascii=False), "CAN 总线不应算成调试串口"
pad = next(p for n in buses["UART"]["nets"] for p in n["pads"])
assert pad["designator"] == "U1" and pad["pad"] == "9", pad
assert [c["designator"] for c in dbg["mcu"]] == ["U1"]
assert dbg["mcu"][0]["arch"] == "ARM Cortex-M"
assert any("固件载入参考架构" in n for n in dbg["notes"]), dbg["notes"]
assert [c["designator"] for c in dbg["flash"]] == ["U2"]
assert dbg["labels"] and dbg["labels"][0]["signal"] == "TX"
print("    buses:", sorted(buses), "| mcu:", dbg["mcu"][0]["matched"],
      "| flash:", dbg["flash"][0]["matched"])

print("[6] schematic netlist: geometry + labels + power + hierarchy + flat")
def _pin(num, name, x, y):
    return {"number": str(num), "name": name, "x": 0.0, "y": 0.0, "x2": x, "y2": y}

main_sheet = {
    "name": "main.SchDoc",
    "components": [
        {"designator": "R1", "comment": "10k", "pattern": "R0603",
         "pins": [_pin(1, "", 10, 0), _pin(2, "", 10, 10)]},
        {"designator": "U1", "comment": "STM32", "pattern": "LQFP48",
         "pins": [_pin("A", "PA0", 20, 0), _pin("B", "PA1", 20, 10)]},
        {"designator": "J1", "comment": "Header 2", "pattern": "HDR",
         "pins": [_pin(1, "1", 30, 0), _pin(2, "2", 30, 10)]},
        {"designator": "C1", "comment": "100nF", "pattern": "C0603",
         "pins": [_pin(1, "", 40, 0), _pin(2, "", 40, 10)]},
        {"designator": "J2", "comment": "Header 1", "pattern": "HDR",
         "pins": [_pin(1, "1", 70, 0)]},
    ],
    "wires": [
        {"points": [(10, 0), (20, 0)]},
        {"points": [(20, 0), (30, 0)]},
        {"points": [(20, 0), (20, 10)]},   # T 型连接：U1.B 落在横线上
        {"points": [(40, 0), (50, 0)]},
        {"points": [(60, 0), (70, 0)]},
    ],
    "netlabels": [{"name": "CLK", "x": 15, "y": 0}],
    "power": [{"name": "GND", "x": 50, "y": 0}],
    "ports": [], "offsheet": [], "junctions": [], "no_erc": [],
    "sheet_symbols": [{"name": "Sub", "filename": "sub.SchDoc",
                       "entries": [{"name": "CLK", "x": 60, "y": 0}]}],
}
sub_sheet = {
    "name": "sub.SchDoc",
    "components": [{"designator": "U2", "comment": "W25Q64", "pattern": "SOIC8",
                    "pins": [_pin(1, "CLK", 15, 0)]}],
    "wires": [{"points": [(5, 0), (15, 0)]}],
    "netlabels": [], "power": [{"name": "GND", "x": 20, "y": 20}],
    "ports": [{"name": "CLK", "x": 5, "y": 0}],
    "offsheet": [], "junctions": [], "no_erc": [], "sheet_symbols": [],
}
nl = build_sch_netlist([main_sheet, sub_sheet])
by_name = {n["name"]: n for n in nl["nets"]}
clk = by_name.get("CLK")
assert clk, list(by_name)
clk_pins = {(p["designator"], p["pin"]) for p in clk["pins"]}
assert {("R1", "1"), ("U1", "A"), ("U1", "B"), ("J1", "1"), ("J2", "1"), ("U2", "1")} <= clk_pins, clk_pins
assert set(clk["sheets"]) == {"main.SchDoc", "sub.SchDoc"}, clk["sheets"]
gnd = by_name.get("GND")
assert gnd and {("C1", "1")} <= {(p["designator"], p["pin"]) for p in gnd["pins"]}, gnd
print("    multi-sheet CLK pins:", sorted(clk_pins), "| stats:", nl["stats"])

# 平坦模式（无 Sheet Symbol）：网络标号跨页同名相连
flat_a = {"name": "a.SchDoc", "components": [{"designator": "U1", "pins": [_pin(1, "", 0, 0)]}],
          "wires": [{"points": [(0, 0), (10, 0)]}], "netlabels": [{"name": "BUS", "x": 5, "y": 0}],
          "power": [], "ports": [], "offsheet": [], "junctions": [], "no_erc": [], "sheet_symbols": []}
flat_b = {"name": "b.SchDoc", "components": [{"designator": "U2", "pins": [_pin(1, "", 0, 0)]}],
          "wires": [{"points": [(0, 0), (10, 0)]}], "netlabels": [{"name": "BUS", "x": 5, "y": 0}],
          "power": [], "ports": [], "offsheet": [], "junctions": [], "no_erc": [], "sheet_symbols": []}
nlf = build_sch_netlist([flat_a, flat_b])
bus = next(n for n in nlf["nets"] if n["name"] == "BUS")
assert bus["pin_total"] == 2, bus
print("    flat BUS merged pins:", bus["pin_total"])

# 层次模式下不同页的同名局部网络不合并，显示名自动去重
h_a = {"name": "a.SchDoc", "components": [{"designator": "U1", "pins": [_pin(1, "", 0, 0)]}],
       "wires": [{"points": [(0, 0), (10, 0)]}], "netlabels": [{"name": "CLK", "x": 5, "y": 0}],
       "power": [], "ports": [], "offsheet": [], "junctions": [], "no_erc": [],
       "sheet_symbols": [{"name": "Missing", "filename": "nope.SchDoc", "entries": []}]}
h_b = {"name": "b.SchDoc", "components": [{"designator": "U2", "pins": [_pin(1, "", 0, 0)]}],
       "wires": [{"points": [(0, 0), (10, 0)]}], "netlabels": [{"name": "CLK", "x": 5, "y": 0}],
       "power": [], "ports": [], "offsheet": [], "junctions": [], "no_erc": [], "sheet_symbols": []}
nlh = build_sch_netlist([h_a, h_b])
names = sorted(n["name"] for n in nlh["nets"] if n["pins"])
assert names == ["CLK", "CLK#2"], names
assert any("nope.SchDoc" in w for w in nlh["warnings"]), nlh["warnings"]
print("    hierarchical duplicate labels:", names, "| warning ok")

print("[7] real SchDoc fixtures: vias.SchDoc / via2.SchDoc netlist")
if not (SAMPLES / "vias.SchDoc").is_file():
    print("    SKIP: sample not found:", SAMPLES)
else:
    st = HW.open(str(SAMPLES / "vias.SchDoc"))
    nets = HW.model["sch_netlist"]["nets"]
    assert st["stats"]["nets"] == 6 and st["stats"]["pins"] == 15, st["stats"]
    chain = next(n for n in nets if {("Q1", "3"), ("Q2", "2")} <= {(p["designator"], p["pin"]) for p in n["pins"]})
    emitters = next(n for n in nets if n["pin_total"] == 5)
    assert len(chain["pins"]) == 2 and {p["designator"] for p in emitters["pins"]} == {"Q1", "Q2", "Q3", "Q4", "Q5"}
    st2 = HW.open(str(SAMPLES / "via2.SchDoc"))
    by_name = {n["name"]: n for n in HW.model["sch_netlist"]["nets"]}
    assert any(p["designator"] == "Q1" and p["pin"] == "1" for p in by_name["gnd"]["pins"]), by_name
    assert any(p["designator"] == "Q1" and p["pin"] == "2" for p in by_name["signal"]["pins"]), by_name
    print("    vias nets:", st["stats"]["nets"], "| emitters:", emitters["pin_total"],
          "| via2 gnd/signal pins ok")

print("[8] multi-page PrjPcb parsing + audit")
if not (SAMPLES / "vias.SchDoc").is_file():
    print("    SKIP: sample not found:", SAMPLES)
else:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        shutil.copy2(SAMPLES / "vias.SchDoc", td / "vias.SchDoc")
        shutil.copy2(SAMPLES / "via2.SchDoc", td / "via2.SchDoc")
        (td / "demo.PrjPcb").write_text(
            "[Document1]\nDocumentPath=vias.SchDoc\n[Document2]\nDocumentPath=via2.SchDoc\n",
            encoding="utf-8")
        st = HW.open(str(td / "demo.PrjPcb"))
        assert st["kind"] == "project" and st["summary"]["sheets"] == 2, st["summary"]
        assert st["stats"]["components"] == 6 and st["stats"]["nets"] >= 8, st["stats"]
        assert all(c.get("sheet") for c in st["components"])
        res = HW.audit()
        assert res["scope"] == "project" and res["stats"]["sheets"] == 2, res["stats"]
        assert res["sheets"] == ["vias.SchDoc", "via2.SchDoc"], res["sheets"]
        md = HW.audit_markdown()
        assert "# TakeApart 原理图安全审查报告" in md and "多页工程" in md, md[:200]
        print("    project:", st["summary"], "| audit stats:", res["stats"])

print("[9] schematic security audit rules (synthetic model)")
SHEET = "main.SchDoc"


def _net(name, pins, aliases=None, power=False, power_names=None):
    return {"name": name,
            "pins": [{"designator": d, "pin": str(p), "name": n, "sheet": SHEET} for d, p, n in pins],
            "pin_total": len(pins),
            "aliases": aliases if aliases is not None else ([] if name.startswith("N$") else [name]),
            "power": power, "power_names": power_names or ([name] if power else []),
            "sheets": [SHEET], "no_erc": False}


comps = [
    {"designator": "U1", "comment": "STM32F103C8T6", "pattern": "LQFP48", "sheet": SHEET},
    {"designator": "U2", "comment": "W25Q64JVSSIQ", "pattern": "SOIC8", "sheet": SHEET},
    {"designator": "U3", "comment": "BME280", "pattern": "LGA8", "sheet": SHEET},
    {"designator": "J1", "comment": "Header 4", "pattern": "HDR1X4", "sheet": SHEET},
    {"designator": "J2", "comment": "Header 6", "pattern": "HDR1X6", "sheet": SHEET},
    {"designator": "J3", "comment": "USB-C", "pattern": "TYPEC16", "sheet": SHEET},
    {"designator": "J4", "comment": "USB", "pattern": "USB-B", "sheet": SHEET},
    {"designator": "R1", "comment": "10k", "pattern": "R0603", "sheet": SHEET},
    {"designator": "R2", "comment": "10k", "pattern": "R0603", "sheet": SHEET},
    {"designator": "R3", "comment": "5.1k", "pattern": "R0603", "sheet": SHEET},
    {"designator": "C1", "comment": "100nF", "pattern": "C0603", "sheet": SHEET},
    {"designator": "C3", "comment": "1uF", "pattern": "C0603", "sheet": SHEET},
    {"designator": "D1", "comment": "USBLC6-2SC6", "pattern": "SOT23-6", "sheet": SHEET},
    {"designator": "TP1", "comment": "TestPoint", "pattern": "TP", "sheet": SHEET},
]
nets = [
    _net("3V3", [("U1", 1, "VDD"), ("C1", 1, "")], power=True),
    _net("GND", [("C1", 2, ""), ("R1", 2, ""), ("R3", 2, ""), ("TP1", 1, "")], power=True),
    _net("3V3_A", [("U1", 2, "VDDA")], power=True),
    _net("N$boot", [("U1", 3, "BOOT0")]),
    _net("N$rst", [("U1", 4, "NRST")]),
    _net("UART1_TX", [("U1", 5, "TX"), ("J1", 1, "1")]),
    _net("UART1_RX", [("U1", 6, "RX"), ("J1", 2, "2")]),
    _net("SWDIO", [("U1", 7, "SWDIO"), ("J1", 3, "3")]),
    _net("SWCLK", [("U1", 8, "SWCLK"), ("J1", 4, "4")]),
    _net("N$pa0", [("U1", 9, "PA0")]),
    _net("I2C1_SDA", [("U1", 10, "SDA"), ("U3", 1, "SDA")]),
    _net("I2C1_SCL", [("U1", 11, "SCL"), ("U3", 2, "SCL")]),
    _net("SPI1_CS", [("U1", 12, "PA4"), ("U2", 1, "CS#")]),
    _net("N$wp", [("U2", 2, "WP#")]),
    _net("SPI1_HOLD", [("U2", 3, "HOLD#"), ("U1", 13, "PA5")]),
    _net("SPI1_CLK", [("U2", 4, "CLK"), ("U1", 14, "PA6"), ("J2", 1, "1")]),
    _net("CC1", [("J3", 1, "CC1")]),
    _net("CC2", [("J3", 2, "CC2"), ("R3", 1, "")]),
    _net("USB_DP", [("J4", 1, "D+"), ("U1", 15, "PA12")]),
    _net("USB_DM", [("J4", 2, "D-"), ("U1", 16, "PA11"), ("D1", 1, "")]),
    _net("PWR_SHORT", [("U1", 20, "VDD"), ("C3", 1, "")], aliases=["GND", "+5V"],
         power=True, power_names=["GND", "+5V"]),
    _net("VBAT", [("U1", 17, "VBAT"), ("C3", 2, ""), ("TP1", 2, "")], power=True),
]
model = {
    "kind": "sch", "components": comps,
    "nets": [{"name": n["name"], "count": n["pin_total"]} for n in nets],
    "sch_netlist": {"sheets": [SHEET], "nets": nets,
                    "stats": {"sheets": 1, "nets": len(nets),
                              "pins": sum(n["pin_total"] for n in nets)}},
    "sch_texts": [{"sheet": SHEET, "text": "Password: SuperSecret123"},
                  {"sheet": SHEET, "text": "Password=***"}],
}
res = hwaudit.audit_schematic(model)
rules = {f["rule"] for f in res["findings"]}
expect = {"debug-exposed", "debug-no-protect", "boot-floating", "reset-floating", "flash-exposed",
          "flash-pin-open", "flash-no-pullup", "power-short", "power-no-decoupling",
          "usbc-cc-open", "usbc-cc-ok", "ext-no-esd", "i2c-no-pullup", "ic-floating-pins",
          "tp-power", "secret-text"}
assert expect <= rules, sorted(expect - rules)
assert res["summary"]["high"] >= 7 and res["summary"]["total"] == len(res["findings"]), res["summary"]
assert res["findings"][0]["severity"] == "high" and res["findings"][0]["id"] == "HW-001"
secret = next(f for f in res["findings"] if f["rule"] == "secret-text")
assert "SuperSecret123" not in secret["title"] and "Su***23" in secret["title"], secret["title"]
assert "Password=***" not in json.dumps(res, ensure_ascii=False), "占位符不应报凭据"
# 电源/地冲突只由 power-short 报告一次，不重复出 power-pin-gnd
assert not any(f["rule"] == "power-pin-gnd" for f in res["findings"])
md = hwaudit.render_report(res)
assert "## 高危" in md and "HW-001" in md and "建议：" in md, md[:300]
print("    findings:", res["summary"], "| rules:", len(rules))

# 已正确配置的路径：BOOT 上下拉 / 复位 RC / CC 下拉 / Flash 上拉 → info，不报高危
ok_comps = [
    {"designator": "U1", "comment": "STM32F103C8T6", "pattern": "LQFP48", "sheet": SHEET},
    {"designator": "U2", "comment": "W25Q64JVSSIQ", "pattern": "SOIC8", "sheet": SHEET},
    {"designator": "J3", "comment": "USB-C", "pattern": "TYPEC16", "sheet": SHEET},
    {"designator": "R1", "comment": "10k", "pattern": "R0603", "sheet": SHEET},
    {"designator": "R2", "comment": "10k", "pattern": "R0603", "sheet": SHEET},
    {"designator": "R3", "comment": "10k", "pattern": "R0603", "sheet": SHEET},
    {"designator": "R4", "comment": "5.1k", "pattern": "R0603", "sheet": SHEET},
    {"designator": "R5", "comment": "5.1k", "pattern": "R0603", "sheet": SHEET},
    {"designator": "C1", "comment": "100nF", "pattern": "C0603", "sheet": SHEET},
    {"designator": "C2", "comment": "100nF", "pattern": "C0603", "sheet": SHEET},
]
ok_nets = [
    _net("3V3", [("U1", 1, "VDD"), ("R1", 1, ""), ("R2", 1, ""), ("R3", 1, ""), ("C2", 1, "")], power=True),
    _net("GND", [("R1", 2, ""), ("C1", 2, ""), ("R4", 2, ""), ("R5", 2, ""), ("C2", 2, "")], power=True),
    _net("BOOT0", [("U1", 2, "BOOT0"), ("R2", 2, "")]),
    _net("NRST", [("U1", 3, "NRST"), ("R3", 2, ""), ("C1", 1, "")]),
    _net("CC1", [("J3", 1, "CC1"), ("R4", 1, "")]),
    _net("CC2", [("J3", 2, "CC2"), ("R5", 1, "")]),
    _net("SPI1_CS", [("U1", 4, "PA4"), ("U2", 1, "CS#")]),
    _net("SPI1_WP", [("U2", 2, "WP#"), ("R1", 3, "")]),
    _net("SPI1_HOLD", [("U2", 3, "HOLD#"), ("R2", 3, "")]),
    _net("SPI1_CLK", [("U1", 5, "PA5"), ("U2", 4, "CLK")]),
]
# 把 WP/HOLD 上拉接到 3V3（复用 R1/R2 的另一端不现实，这里直接用独立电阻 R6/R7）
ok_comps += [{"designator": "R6", "comment": "10k", "pattern": "R0603", "sheet": SHEET},
             {"designator": "R7", "comment": "10k", "pattern": "R0603", "sheet": SHEET}]
ok_nets[0]["pins"] += [{"designator": "R6", "pin": "1", "name": "", "sheet": SHEET},
                       {"designator": "R7", "pin": "1", "name": "", "sheet": SHEET}]
ok_nets[0]["pin_total"] += 2
ok_nets[7] = _net("SPI1_WP", [("U2", 2, "WP#"), ("R6", 2, "")])
ok_nets[8] = _net("SPI1_HOLD", [("U2", 3, "HOLD#"), ("R7", 2, "")])
ok_model = {"kind": "sch", "components": ok_comps,
            "nets": [{"name": n["name"], "count": n["pin_total"]} for n in ok_nets],
            "sch_netlist": {"sheets": [SHEET], "nets": ok_nets,
                            "stats": {"sheets": 1, "nets": len(ok_nets),
                                      "pins": sum(n["pin_total"] for n in ok_nets)}},
            "sch_texts": []}
ok_res = hwaudit.audit_schematic(ok_model)
ok_rules = {f["rule"] for f in ok_res["findings"]}
assert {"boot-strap", "reset-ok", "usbc-cc-ok", "flash-strap-ok"} <= ok_rules, sorted(ok_rules)
assert ok_res["summary"]["high"] == 0, [f["title"] for f in ok_res["findings"] if f["severity"] == "high"]
print("    configured paths:", ok_res["summary"], "| info rules:", sorted(ok_rules))

print("[10] audit API surface: PCB rejects audit with clear message")
if (SAMPLES / "via2.PcbDoc").is_file():
    HW.open(str(SAMPLES / "via2.PcbDoc"))
    try:
        HW.audit()
    except RuntimeError as e:
        assert "原理图" in str(e), e
    else:
        raise AssertionError("PCB should not support schematic audit")
    print("    rejected:", "需要 .SchDoc / .PrjPcb")
HW.reset()

print("[11] PCB text rendering: special strings, rotation normalization, hidden annotations")
from takeapart.hardware import _pcb_text_svg, _pcb_text_value, _render_pcb

_comp = {"designator": "J11", "comment": "TF-CARD", "pattern": "P2P"}
assert _pcb_text_value(".Designator", _comp) == "J11"
assert _pcb_text_value(".Comment", _comp) == "TF-CARD"
assert _pcb_text_value("  100nF  ", _comp) == "100nF"
assert _pcb_text_value("   ", _comp) == ""


def _X(x):
    return x


def _Y(y):
    return -y


# 导出文件常把同方向文字存成 180/270：统一成水平/垂直可读方向；非 90 倍数的角度保留
assert "rotate(" not in _pcb_text_svg(
    {"layer": 33, "x": 10, "y": 5, "height": 1.52, "rotation": 180.0, "text": "R203"}, "R203", _X, _Y)
s270 = _pcb_text_svg(
    {"layer": 33, "x": 10, "y": 5, "height": 1.52, "rotation": 270.0, "text": "J11"}, "J11", _X, _Y, "J11")
assert 'rotate(-90.00' in s270 and 'text-anchor="middle"' in s270 and 'dominant-baseline="central"' in s270, s270
assert 'data-comp="J11"' in s270
assert "rotate(-45.00" in _pcb_text_svg(
    {"layer": 33, "x": 0, "y": 0, "height": 1.0, "rotation": 45.0, "text": "A"}, "A", _X, _Y)
smulti = _pcb_text_svg(
    {"layer": 34, "x": 0, "y": 0, "height": 1.0, "rotation": 0, "text": "GND\r\nTX  RX"}, "GND\r\nTX  RX", _X, _Y)
assert smulti.count("<tspan") == 2 and "TX  RX" in smulti, smulti
assert "hwtext hwhidden" in _pcb_text_svg(
    {"layer": 33, "x": 0, "y": 0, "height": 1.0, "rotation": 0, "text": "100nF"}, "100nF", _X, _Y, "C1", True)

# 隐藏规则：COMMENTON=FALSE 隐藏注释；NAMEON=FALSE 隐藏位号；.Designator 特殊字符串解析为位号；
# 没有任何标注文字的元件才在中心补画位号兜底
_pcb_model = {
    "extents": {"x1": 0, "y1": 0, "x2": 20, "y2": 20}, "outline": [], "contours": [],
    "layers": [{"id": 33, "name": "Top Overlay", "kind": "overlay", "color": "#e8d96a"},
               {"id": 72, "name": "Mechanical 16", "kind": "mechanical", "color": "#7d8b8f"}],
    "tracks": [], "arcs": [], "polygons": [], "regions": [], "fills": [], "vias": [], "pads": [],
    "components": [
        {"index": 0, "designator": "U1", "comment": "MCU", "pattern": "QFN", "x": 5, "y": 5,
         "layer": "TOP", "rotation": 0, "name_on": "TRUE", "comment_on": "FALSE"},
        {"index": 1, "designator": "R1", "comment": "10k", "pattern": "0402", "x": 15, "y": 15,
         "layer": "TOP", "rotation": 0, "name_on": "FALSE", "comment_on": "FALSE"},
        {"index": 2, "designator": "C1", "comment": "", "pattern": "0402", "x": 18, "y": 5,
         "layer": "TOP", "rotation": 0, "name_on": "TRUE", "comment_on": "TRUE"},
    ],
    "texts": [
        {"layer": 33, "x": 5, "y": 8, "height": 1.5, "rotation": 180, "text": "U1", "component": 0, "is_comment": False},
        {"layer": 33, "x": 5, "y": 2, "height": 1.5, "rotation": 0, "text": "MCU", "component": 0, "is_comment": True},
        {"layer": 33, "x": 15, "y": 17, "height": 1.5, "rotation": 0, "text": "R1", "component": 1, "is_comment": False},
        {"layer": 33, "x": 15, "y": 13, "height": 1.5, "rotation": 0, "text": "10k", "component": 1, "is_comment": True},
        {"layer": 72, "x": 5, "y": 5, "height": 0.5, "rotation": 0, "text": ".Designator", "component": 0, "is_comment": False},
    ],
}
_psvg = _render_pcb(_pcb_model)
assert _psvg.count('class="hwtext hwhidden"') == 3, _psvg.count('class="hwtext hwhidden"')
assert _psvg.count(">U1<") == 2, _psvg.count(">U1<")  # 位号 + .Designator 解析
assert _psvg.count(">C1<") == 1 and 'data-comp="C1"' in _psvg  # 无标注文字元件的兜底位号
assert ">MCU<" in _psvg and ">10k<" in _psvg  # 隐藏标注仍在 SVG 中，可由界面切换显示
assert ".Designator<" not in _psvg
if (SAMPLES / "via2.PcbDoc").is_file():
    HW.open(str(SAMPLES / "via2.PcbDoc"))
    _vsvg = HW.svg()
    assert _vsvg.count(">Q1<") == 1, "real designator text should not be duplicated"
    assert _vsvg.count(">2N3904<") == 1 and 'class="hwtext hwhidden"' in _vsvg, "hidden comment expected"
    print("    via2: Q1 visible once, 2N3904 hidden (COMMENTON=FALSE), no duplicate synthetic designator")
HW.reset()

print("[12] chipdb: MCU profiles + flash capacity decoding")
from takeapart import chipdb

p = chipdb.lookup_mcu("STM32F103C8T6")
assert p and p["proc"] == "ARM:ARMv7-M" and p["base"] == "0x08000000" and "Cortex-M3" in p["core"], p
assert chipdb.lookup_mcu("ESP32-C3")["proc"] == "riscv32" and "RISC-V" in chipdb.lookup_mcu("ESP32-C3")["arch_label"]
assert chipdb.lookup_mcu("ESP32-WROOM-32")["proc"] == "XTENSA"
assert chipdb.lookup_mcu("RP2040")["base"] == "0x10000000"
assert chipdb.lookup_mcu("NRF52832")["base"] == "0x00000000"
assert chipdb.lookup_mcu("NotARealChip123") is None
f = chipdb.decode_flash("W25Q64JVSSIQ")
assert f and f["capacity_bytes"] == 8 * 1024 * 1024 and f["capacity_label"] == "8 MB", f
assert chipdb.decode_flash("GD25Q128E")["capacity_bytes"] == 16 * 1024 * 1024
assert chipdb.decode_flash("MX25L25635F")["capacity_bytes"] == 32 * 1024 * 1024
assert chipdb.decode_flash("W25Q80DV")["capacity_bytes"] == 1 * 1024 * 1024
assert chipdb.decode_flash("W25Q16")["capacity_bytes"] == 2 * 1024 * 1024
assert chipdb.decode_flash("SST25VF016B")["capacity_bytes"] == 2 * 1024 * 1024
assert chipdb.decode_flash("AT25SF081")["capacity_bytes"] == 1 * 1024 * 1024
assert chipdb.decode_flash("MT29F4G08ABADA")["capacity_bytes"] == 512 * 1024 * 1024
assert chipdb.decode_flash("UNKNOWN") is None
dbg2 = analyze_debug(model)
assert dbg2["mcu"][0]["profile"]["proc"] == "ARM:ARMv7-M", dbg2["mcu"][0]
assert dbg2["flash"][0]["capacity_bytes"] == 8 * 1024 * 1024 and dbg2["flash"][0]["capacity_label"] == "8 MB"
assert any("MCU 档案" in n for n in dbg2["notes"]) and any("Flash 容量" in n for n in dbg2["notes"]), dbg2["notes"]
assert dbg2["buses"][0]["exposed"] is True  # UART 网络连到 J1 排针
iface_model = {
    "kind": "sch", "nets": [], "pads": [], "texts": [], "layers": [],
    "components": [
        {"index": 0, "designator": "U1", "comment": "RTL8211E", "pattern": "QFN48"},
        {"index": 1, "designator": "U2", "comment": "CH340C", "pattern": "SOP16"},
        {"index": 2, "designator": "U3", "comment": "ATECC608A", "pattern": "SOIC8"},
        {"index": 3, "designator": "U4", "comment": "TJA1050", "pattern": "SOIC8"},
    ],
}
dbg3 = analyze_debug(iface_model)
assert not dbg3["mcu"], dbg3["mcu"]  # PHY/串口桥/安全芯片/收发器不能误判成 MCU
assert {x["type"] for x in dbg3["interfaces"]} == {"ethernet", "debug_bridge", "secure", "can"}, dbg3["interfaces"]
print("    STM32F103C8T6 ->", p["core"], p["proc"], p["base"], "| W25Q64 ->", f["capacity_label"],
      "| interfaces:", sorted(x["type"] for x in dbg3["interfaces"]))

print("[13] hardware-software cross analysis")
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    fw = td / "fw.bin"
    payload = (b"\x00" * 128 + b"STM32F103C8T6 bootloader\x00" + b"W25Q64JVSSIQ\x00"
               + b"U-Boot 2023.10\x00" + b"\xff" * 512)
    fw.write_bytes(payload)
    root = td / "rootfs"
    (root / "etc" / "init.d").mkdir(parents=True)
    (root / "etc" / "shadow").write_text("root::19000:0:99999:7:::\n", encoding="utf-8")
    (root / "etc" / "inittab").write_text("::respawn:/sbin/getty -L ttyS0 115200 vt100\n", encoding="utf-8")
    (root / "etc" / "init.d" / "rcS").write_text("telnetd -l /bin/sh\n", encoding="utf-8")
    (root / "etc" / "app.conf").write_text("password=SuperSecret123\n", encoding="utf-8")
    HW.path = str(td / "synthetic.PcbDoc")
    HW.kind = "pcb"
    HW.model = model
    HW._debug_cache = None
    HW._audit_cache = None
    HW._cross_cache = {}
    res = HW.cross(str(fw), str(root))
    sug = res["suggested"]
    assert sug["proc"] == "ARM:ARMv7-M" and sug["base"] == "0x08000000" and sug["designator"] == "U1", sug
    assert sug["loadable"] is True and sug["firmware"] == str(fw), sug
    pairs = {(m["kind"], m["model"]) for m in res["matches"]}
    assert ("mcu", "STM32F103C8T6") in pairs and ("flash", "W25Q64JVSSIQ") in pairs, pairs
    m0 = next(m for m in res["matches"] if m["model"] == "STM32F103C8T6")
    assert m0["offset"] == payload.index(b"STM32F103C8T6") and m0["offset_hex"].startswith("0x"), m0
    assert m0["strength"] == "exact" and "STM32F103C8T6" in m0["context"], m0
    assert res["fit"]["fits"] is True and res["fit"]["capacity_bytes"] == 8 * 1024 * 1024, res["fit"]
    multi_fit = cross_engine._fit(3 * 1024 * 1024, [
        {"designator": "U1", "comment": "NOR-2M", "capacity_bytes": 2 * 1024 * 1024},
        {"designator": "U2", "comment": "NOR-8M", "capacity_bytes": 8 * 1024 * 1024},
    ])
    assert multi_fit and multi_fit["ambiguous"] and multi_fit["candidate_count"] == 2, multi_fit
    assert multi_fit["designator"] == "U2" and len(multi_fit["candidates"]) == 2, multi_fit
    assert "U-Boot" in res["firmware"]["markers"], res["firmware"]["markers"]
    assert res["rootfs"]["summary"]["high"] >= 1 and res["rootfs"]["findings"], res["rootfs"]["summary"]
    assert res["rootfs"]["credentials"] >= 1 and res["rootfs"]["credentials_masked"] is True
    assert "SuperSecret123" not in json.dumps(res, ensure_ascii=False), "凭据明文不应进入联动结果"
    joint = [r for r in res["risks"] if r["source"] == "joint"]
    assert joint and joint[0]["severity"] == "high" and "调试" in joint[0]["title"], [r["title"] for r in joint]
    assert any("硬编码凭据" in r["title"] for r in joint), [r["title"] for r in joint]
    assert res["summary"]["high"] >= 1 and res["summary"]["total"] == len(res["risks"]), res["summary"]
    # 新增：硬件攻击面 / 固件证据 / 软硬对应 / 下一步
    surf = res["surface"]
    assert surf["debug"] and any(b["exposed"] for b in surf["debug"]), surf["debug"]
    assert surf["flags"]["has_uart"] and surf["flags"]["has_swd_jtag"], surf["flags"]
    assert surf["storage"] and surf["storage"][0]["capacity_label"] == "8 MB", surf["storage"]
    assert any(c["value"].startswith("ttyS") for c in res["evidence"]["console"]), res["evidence"]["console"]
    assert any(x["value"] == "telnetd" for x in res["evidence"]["services"]), res["evidence"]["services"]
    assert any(m["rule"] == "map-uart-console" for m in res["mapping"]), res["mapping"]
    assert res["next_steps"], res["next_steps"]
    md = HW.cross_markdown(str(fw), str(root))
    assert "# TakeApart 软硬联动分析报告" in md and "STM32F103C8T6" in md and "联合风险" in md, md[:300]
    assert "## 硬件攻击面" in md and "## 固件证据" in md and "## 软硬对应" in md and "## 建议下一步" in md, md[:500]
    # 同一参数命中缓存（返回同一对象副本）；改参数后重新分析
    res_again = HW.cross(str(fw), str(root))
    assert res_again["summary"] == res["summary"]
    # 固件超过板上 Flash 容量
    model_big = dict(model)
    model_big["components"] = [dict(c) for c in model["components"]]
    model_big["components"][1]["comment"] = "W25Q16JVSSIQ"  # 2 MB
    big = td / "big.bin"
    big.write_bytes(b"\x00" * (3 * 1024 * 1024))
    HW.model = model_big
    HW._debug_cache = None
    HW._cross_cache = {}
    res2 = HW.cross(str(big), "")
    assert res2["fit"]["fits"] is False and res2["fit"]["capacity_bytes"] == 2 * 1024 * 1024, res2["fit"]
    assert any(r["severity"] == "high" and "容量" in r["title"] for r in res2["risks"]), [r["title"] for r in res2["risks"]]
    assert res2["rootfs"] is None and any("未提供解包目录" in n for n in res2["notes"]), res2["notes"]
    # 板上无型号：固件线索 + ELF 自动载入
    model_none = {"kind": "pcb", "nets": [], "pads": [], "texts": [], "components": [], "layers": []}
    hint_fw = td / "hint.bin"
    hint_fw.write_bytes(b"\x00" * 64 + b"ESP-IDF v5.1 esp32c3\x00")
    HW.model = model_none
    HW._debug_cache = None
    HW._cross_cache = {}
    res3 = HW.cross(str(hint_fw), "")
    assert any(h["kind"] == "hint" and "ESP32" in h["model"].upper() for h in res3["hints"]), res3["hints"]
    assert not res3["suggested"].get("proc") and res3["suggested"].get("loadable") is False, res3["suggested"]
    assert any("没有识别到 MCU" in n for n in res3["notes"]), res3["notes"]
    elf_fw = td / "app.elf"
    elf_fw.write_bytes(b"\x7fELF" + b"\x00" * 60)
    HW._cross_cache = {}
    res4 = HW.cross(str(elf_fw), "")
    assert res4["firmware"]["magic"]["type"] == "ELF" and res4["suggested"]["loadable"] is True, res4["suggested"]
    assert any("ELF" in n for n in res4["notes"]), res4["notes"]
    try:
        HW.cross(str(td / "missing.bin"), "")
    except RuntimeError as e:
        assert "不存在" in str(e), e
    else:
        raise AssertionError("missing firmware should raise")
    print("    suggested:", sug["proc"], sug["base"], "| matches:", sorted(pairs),
          "| fit:", res["fit"]["firmware_label"], "/", res["fit"]["capacity_label"],
          "| risks:", res["summary"])

print("[14] cross: hardware interface -> firmware attack surface mapping")
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    comps2 = [
        {"designator": "U1", "comment": "STM32F103C8T6", "pattern": "LQFP48", "sheet": SHEET},
        {"designator": "U2", "comment": "W25Q64JVSSIQ", "pattern": "SOIC8", "sheet": SHEET},
        {"designator": "U3", "comment": "RTL8211E", "pattern": "QFN48", "sheet": SHEET},
        {"designator": "U4", "comment": "CH340C", "pattern": "SOP16", "sheet": SHEET},
        {"designator": "U5", "comment": "ATECC608A", "pattern": "SOIC8", "sheet": SHEET},
        {"designator": "J1", "comment": "Header 4", "pattern": "HDR1X4", "sheet": SHEET},
        {"designator": "J2", "comment": "RJ45", "pattern": "RJ45", "sheet": SHEET},
    ]
    nets2 = [
        _net("3V3", [("U1", 1, "VDD")], power=True),
        _net("GND", [("U1", 2, "GND")], power=True),
        _net("BOOT0", [("U1", 3, "BOOT0"), ("J1", 1, "1")]),
        _net("UART1_TX", [("U1", 4, "TX"), ("J1", 2, "2")]),
        _net("UART1_RX", [("U1", 5, "RX"), ("J1", 3, "3")]),
        _net("SWDIO", [("U1", 6, "SWDIO"), ("J1", 4, "4")]),
        _net("SWCLK", [("U1", 7, "SWCLK"), ("J1", 4, "4")]),
        _net("SPI1_CLK", [("U1", 8, "PA5"), ("U2", 1, "CLK"), ("J1", 4, "4")]),
        _net("SPI1_CS", [("U1", 9, "PA4"), ("U2", 2, "CS#")]),
        _net("ETH_TX+", [("U3", 1, "TX+"), ("J2", 1, "1")]),
        _net("ETH_RX+", [("U3", 2, "RX+"), ("J2", 2, "2")]),
        _net("USB_DP", [("U4", 1, "D+")]),
        _net("USB_DM", [("U4", 2, "D-")]),
        _net("I2C1_SDA", [("U1", 10, "PB7"), ("U5", 1, "SDA")]),
    ]
    model2 = {"kind": "sch", "components": comps2,
              "nets": [{"name": n["name"], "count": n["pin_total"]} for n in nets2],
              "sch_netlist": {"sheets": [SHEET], "nets": nets2,
                              "stats": {"sheets": 1, "nets": len(nets2),
                                        "pins": sum(n["pin_total"] for n in nets2)}},
              "sch_texts": []}
    fw2 = td / "fw2.bin"
    fw2.write_bytes(b"\x00" * 32 + b"STM32F103C8T6 W25Q64JVSSIQ\nconsole=ttyS0,115200\n"
                    b"bootargs=console=ttyS0,115200 root=/dev/mtdblock3\nsecure boot enabled\n")
    root2 = td / "rootfs2"
    (root2 / "etc" / "init.d").mkdir(parents=True)
    (root2 / "etc" / "inittab").write_text("::respawn:/sbin/getty -L ttyS0 115200 vt100\n", encoding="utf-8")
    (root2 / "etc" / "init.d" / "rcS").write_text("httpd -p 80\ntelnetd -l /bin/sh\n", encoding="utf-8")
    (root2 / "etc" / "app.conf").write_text("password=SuperSecret123\n", encoding="utf-8")
    HW.path = str(td / "board2.SchDoc")
    HW.kind = "sch"
    HW.model = model2
    HW._debug_cache = None
    HW._audit_cache = None
    HW._cross_cache = {}
    res5 = HW.cross(str(fw2), str(root2))
    flags = res5["surface"]["flags"]
    assert flags["has_ethernet"] and flags["has_network"] and flags["has_usb"], flags
    assert flags["has_debug_bridge"] and flags["has_secure_element"], flags
    types = {x["type"] for x in res5["surface"]["interfaces"]}
    assert {"ethernet", "debug_bridge", "secure"} <= types, types
    rules = {r["rule"] for r in res5["risks"] if r["source"] == "joint"}
    assert "joint-uart-console" in rules, rules
    assert "joint-network-services" in rules, rules
    assert "joint-secure-element-plaintext" in rules, rules
    map_rules = {m["rule"] for m in res5["mapping"]}
    assert {"map-uart-console", "map-network", "map-secure"} <= map_rules, map_rules
    # 架构不一致：ARM 板 + x86-64 ELF 固件
    elf = bytearray(128)
    elf[:4] = b"\x7fELF"
    elf[4] = 2  # ELF64
    elf[5] = 1  # LE
    struct.pack_into("<H", elf, 18, 62)  # x86-64
    bad = td / "x86.elf"
    bad.write_bytes(bytes(elf))
    HW._cross_cache = {}
    res6 = HW.cross(str(bad), "")
    assert res6["evidence"]["arch"]["match"] is False, res6["evidence"]["arch"]
    assert any(r["rule"] == "joint-arch-mismatch" for r in res6["risks"]), [r["rule"] for r in res6["risks"]]
    print("    interfaces:", sorted(types), "| joint rules:", sorted(rules),
          "| arch mismatch ok")

print("[15] watchdog threat hypotheses: hw + fw + lockout + exposed")
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    comps3 = [
        {"designator": "U1", "comment": "STM32F103C8T6", "pattern": "LQFP48", "sheet": SHEET},
        {"designator": "U2", "comment": "W25Q64JVSSIQ", "pattern": "SOIC8", "sheet": SHEET},
        {"designator": "U6", "comment": "TPS3823-33DBVR", "pattern": "SOT23-5", "sheet": SHEET},
        {"designator": "J1", "comment": "Header 4", "pattern": "HDR1X4", "sheet": SHEET},
    ]
    nets3 = [
        _net("3V3", [("U1", 1, "VDD"), ("U6", 1, "VDD")], power=True),
        _net("GND", [("U1", 2, "GND"), ("U6", 2, "GND")], power=True),
        _net("WDI", [("U1", 9, "PA0"), ("U6", 3, "WDI"), ("J1", 1, "1")]),
        _net("WDO", [("U6", 5, "WDO"), ("U1", 4, "NRST")]),
        _net("UART1_TX", [("U1", 5, "TX"), ("J1", 2, "2")]),
        _net("UART1_RX", [("U1", 6, "RX"), ("J1", 3, "3")]),
        _net("SWDIO", [("U1", 7, "SWDIO"), ("J1", 4, "4")]),
        _net("SWCLK", [("U1", 8, "SWCLK"), ("J1", 4, "4")]),
    ]
    model3 = {"kind": "sch", "components": comps3,
              "nets": [{"name": n["name"], "count": n["pin_total"]} for n in nets3],
              "sch_netlist": {"sheets": [SHEET], "nets": nets3,
                              "stats": {"sheets": 1, "nets": len(nets3),
                                        "pins": sum(n["pin_total"] for n in nets3)}},
              "sch_texts": []}
    fw3 = td / "fw3.bin"
    fw3.write_bytes(b"\x00" * 32
                    + b"STM32F103C8T6\x00W25Q64JVSSIQ\x00IWDG\x00HAL_IWDG_Refresh\x00"
                    + b"timeout-sec=30\x00max_attempts=3\x00lockout\x00")
    root3 = td / "rootfs3"
    (root3 / "etc" / "init.d").mkdir(parents=True)
    (root3 / "etc" / "init.d" / "rcS").write_text(
        "echo 1 > /dev/watchdog\nwatchdogd -T 30\n", encoding="utf-8")
    (root3 / "etc" / "app.conf").write_text("max_attempts=3\nlockout=1\n", encoding="utf-8")
    HW.path = str(td / "board3.SchDoc")
    HW.kind = "sch"
    HW.model = model3
    HW._debug_cache = None
    HW._audit_cache = None
    HW._cross_cache = {}
    res7 = HW.cross(str(fw3), str(root3))
    wd = res7["threats"]["watchdog"]
    assert wd["present"] is True and wd["fw_present"] is True and wd["state"] == "hw+fw", wd
    assert wd["reset_link"] is True and wd["exposed"] is True, wd
    assert wd["wdi_pin"] and wd["wdi_pin"]["label"].startswith("U1.9"), wd["wdi_pin"]
    assert any(x["designator"] == "U6" for x in wd["external_ics"]), wd["external_ics"]
    assert res7["surface"]["flags"]["has_watchdog"] is True, res7["surface"]["flags"]
    assert any(x["type"] == "watchdog" for x in res7["surface"]["interfaces"]), res7["surface"]["interfaces"]
    assert any("timeout-sec=30" in x for x in wd["timeout_hints"]), wd["timeout_hints"]
    hyps = {h["id"]: h for h in res7["threats"]["hypotheses"]}
    assert {"wd-reverse-patch-feed", "wd-physical-bypass",
            "wd-bruteforce-lockout", "wd-dos-feed-path"} <= set(hyps), sorted(hyps)
    assert "逆向" in hyps["wd-reverse-patch-feed"]["techniques"]
    assert "爆破" in hyps["wd-bruteforce-lockout"]["techniques"]
    assert hyps["wd-reverse-patch-feed"]["steps"] and hyps["wd-physical-bypass"]["steps"]
    rules7 = {r["rule"] for r in res7["risks"] if r["source"] == "joint"}
    assert {"joint-watchdog-bypass", "joint-watchdog-exposed", "joint-auth-reset"} <= rules7, sorted(rules7)
    assert any(m["rule"] == "map-watchdog" for m in res7["mapping"]), [m["rule"] for m in res7["mapping"]]
    assert any("看门狗" in s for s in res7["next_steps"]), res7["next_steps"]
    md7 = HW.cross_markdown(str(fw3), str(root3))
    assert "## 硬件威胁假设（含看门狗）" in md7 and "逆向：定位并 patch 看门狗" in md7, md7[:400]
    # 仅硬件：有看门狗、无固件线索 → 验证隐藏喂狗
    HW._cross_cache = {}
    res8 = HW.cross("", "")
    wd8 = res8["threats"]["watchdog"]
    assert wd8["present"] is True and wd8["fw_present"] is False and wd8["state"] == "hw-only", wd8
    ids8 = {h["id"] for h in res8["threats"]["hypotheses"]}
    assert "wd-verify-feed" in ids8, sorted(ids8)
    # 仅固件：无外部看门狗、固件出现 IWDG → 内部/软件看门狗假设
    HW.model = {"kind": "pcb", "nets": [], "pads": [], "texts": [], "components": [], "layers": []}
    HW._debug_cache = None
    HW._cross_cache = {}
    res9 = HW.cross(str(fw3), "")
    wd9 = res9["threats"]["watchdog"]
    assert wd9["present"] is False and wd9["fw_present"] is True and wd9["state"] == "fw-only", wd9
    ids9 = {h["id"] for h in res9["threats"]["hypotheses"]}
    assert "wd-fw-only" in ids9, sorted(ids9)
    print("    watchdog:", wd["state"], "| wdi:", wd["wdi_pin"]["label"],
          "| hyps:", sorted(hyps), "| joint:", sorted(rules7))

print("[16] more hardware-implied threat hypotheses (boot/flash/usb/fieldbus/rfid/cellular/gnss/sensor/actuator/keypad/pmic/backup/otp)")
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    comps4 = [
        {"designator": "U1", "comment": "STM32F103C8T6", "pattern": "LQFP48", "sheet": SHEET},
        {"designator": "U2", "comment": "W25Q64JVSSIQ", "pattern": "SOIC8", "sheet": SHEET},
        {"designator": "U3", "comment": "TJA1050", "pattern": "SOIC8", "sheet": SHEET},
        {"designator": "U4", "comment": "PN532", "pattern": "QFN40", "sheet": SHEET},
        {"designator": "U5", "comment": "SIM7600", "pattern": "LGA", "sheet": SHEET},
        {"designator": "U6", "comment": "NEO-6M", "pattern": "MODULE", "sheet": SHEET},
        {"designator": "U7", "comment": "MPU6050", "pattern": "QFN24", "sheet": SHEET},
        {"designator": "U8", "comment": "ULN2003", "pattern": "SOIC16", "sheet": SHEET},
        {"designator": "U9", "comment": "AXP192", "pattern": "QFN", "sheet": SHEET},
        {"designator": "J1", "comment": "Header 6", "pattern": "HDR1X6", "sheet": SHEET},
        {"designator": "J2", "comment": "USB-C", "pattern": "TYPEC16", "sheet": SHEET},
        {"designator": "J3", "comment": "KEYPAD", "pattern": "HDR1X4", "sheet": SHEET},
    ]
    nets4 = [
        _net("3V3", [("U1", 1, "VDD"), ("U9", 1, "VIN")], power=True),
        _net("GND", [("U1", 2, "GND"), ("U9", 2, "GND")], power=True),
        _net("BOOT0", [("U1", 3, "BOOT0"), ("J1", 1, "1")]),
        _net("UART1_TX", [("U1", 4, "TX"), ("J1", 2, "2")]),
        _net("UART1_RX", [("U1", 5, "RX"), ("J1", 3, "3")]),
        _net("SPI1_CLK", [("U1", 6, "PA5"), ("U2", 4, "CLK"), ("J1", 4, "4")]),
        _net("SPI1_CS", [("U1", 7, "PA4"), ("U2", 1, "CS#")]),
        _net("CAN_TX", [("U1", 8, "PA12"), ("U3", 1, "TXD")]),
        _net("CAN_RX", [("U1", 9, "PA11"), ("U3", 4, "RXD")]),
        _net("I2C1_SDA", [("U1", 10, "PB7"), ("U4", 1, "SDA"), ("U7", 1, "SDA"), ("U9", 3, "SDA")]),
        _net("I2C1_SCL", [("U1", 11, "PB6"), ("U4", 2, "SCL"), ("U7", 2, "SCL"), ("U9", 4, "SCL")]),
        _net("USB_DP", [("U1", 12, "PA12"), ("J2", 1, "D+")]),
        _net("USB_DM", [("U1", 13, "PA11"), ("J2", 2, "D-")]),
        _net("KEY_ROW0", [("U1", 14, "PB0"), ("J3", 1, "1")]),
        _net("KEY_COL0", [("U1", 15, "PB1"), ("J3", 2, "2")]),
        _net("VBAT", [("U1", 16, "VBAT")]),
        _net("EFUSE", [("U1", 17, "EFUSE")]),
    ]
    model4 = {"kind": "sch", "components": comps4,
              "nets": [{"name": n["name"], "count": n["pin_total"]} for n in nets4],
              "sch_netlist": {"sheets": [SHEET], "nets": nets4,
                              "stats": {"sheets": 1, "nets": len(nets4),
                                        "pins": sum(n["pin_total"] for n in nets4)}},
              "sch_texts": []}
    fw4 = td / "fw4.bin"
    fw4.write_bytes(
        b"\x00" * 32
        + b"STM32F103C8T6\x00W25Q64JVSSIQ\x00console=ttyS0,115200\x00fastboot\x00"
        + b"socketcan\x00canopen\x00MIFARE\x00NFC\x00AT+CMGS\x00IMSI\x00"
        + b"GPRMC\x00NMEA\x00MPU6050\x00accel\x00relay\x00motor\x00"
        + b"PMIC\x00brownout\x00keypad\x00max_attempts=3\x00lockout\x00"
        + b"vbat\x00backup\x00EFUSE\x00secure boot enabled\x00readout protection\x00")
    root4 = td / "rootfs4"
    (root4 / "etc" / "init.d").mkdir(parents=True)
    (root4 / "etc" / "init.d" / "rcS").write_text("telnetd -l /bin/sh\n", encoding="utf-8")
    HW.path = str(td / "board4.SchDoc")
    HW.kind = "sch"
    HW.model = model4
    HW._debug_cache = None
    HW._audit_cache = None
    HW._cross_cache = {}
    res10 = HW.cross(str(fw4), str(root4))
    flags10 = res10["surface"]["flags"]
    assert flags10["has_rfid"] and flags10["has_gnss"] and flags10["has_sensor"], flags10
    assert flags10["has_actuator"] and flags10["has_pmic"] and flags10["has_can"], flags10
    assert flags10["has_keypad"] and flags10["has_backup"] and flags10["has_otp"], flags10
    types10 = {x["type"] for x in res10["surface"]["interfaces"]}
    assert {"rfid", "gnss", "sensor", "actuator", "pmic", "can", "cellular"} <= types10, types10
    ids10 = {h["id"] for h in res10["threats"]["hypotheses"]}
    expected10 = {
        "uart-console-access", "boot-download-bypass", "flash-dump-patch", "usb-download-mode",
        "fieldbus-inject", "rfid-clone-replay", "cellular-at-injection", "gnss-spoof",
        "sensor-spoof", "actuator-force", "keypad-bruteforce", "pmic-glitch",
        "vbatt-retention", "otp-fuse-bypass",
    }
    assert expected10 <= ids10, sorted(ids10)
    hyp10 = {h["id"]: h for h in res10["threats"]["hypotheses"]}
    assert hyp10["rfid-clone-replay"]["pairing"] == "both", hyp10["rfid-clone-replay"]
    assert hyp10["boot-download-bypass"]["pairing"] == "both", hyp10["boot-download-bypass"]
    rules10 = {r["rule"] for r in res10["risks"] if r["source"] == "joint"}
    assert {"joint-uart-console", "joint-boot-download", "joint-flash-exposed"} <= rules10, sorted(rules10)
    map10 = {m["rule"] for m in res10["mapping"]}
    assert {"map-rfid", "map-gnss", "map-sensor", "map-actuator", "map-pmic",
            "map-keypad", "map-backup", "map-otp"} <= map10, sorted(map10)
    md10 = HW.cross_markdown(str(fw4), str(root4))
    assert "## 硬件威胁假设（含看门狗）" in md10 and "NFC/RFID" in md10 and "PMIC" in md10, md10[:400]
    print("    types:", sorted(types10), "| hyps:", sorted(ids10))
HW.reset()

print("[17] Signal Harness netlist, 1-hop reachability, cross-probing & raw MMIO scan")
from takeapart import mmio_db
import struct

# 合成 Signal Harness 双页子图：Core 页通过 Harness Connector (RECORD=215/216/218) + Port(RECORD=18)
# 连到 Peripheral 页同名 Port，再经串阻 R10 (1-hop) 连到外露排针 J9
_h_sheet_a = {
    "name": "Core.SchDoc",
    "components": [
        {"designator": "U1", "comment": "STM32F407VGT6", "pattern": "LQFP100",
         "pins": [_pin("1", "USART1_TX", 100, 100)]},
    ],
    "wires": [{"points": [(100, 100), (120, 100)]}],
    "signal_harnesses": [{"points": [(140, 100), (160, 100)]}],
    "harnesses": [
        {"nose_x": 140, "nose_y": 100, "harness_type": "DBG_BUS",
         "entries": [{"name": "UART_TX", "x": 120, "y": 100}]},
    ],
    "ports": [{"name": "DBG_PORT", "harness_type": "DBG_BUS", "x": 160, "y": 100, "width": 0}],
    "netlabels": [], "power": [], "offsheet": [], "junctions": [], "no_erc": [], "sheet_symbols": [],
}
_h_sheet_b = {
    "name": "Peripherals.SchDoc",
    "components": [
        {"designator": "R10", "comment": "22R", "pattern": "0402",
         "pins": [_pin("1", "1", 40, 100), _pin("2", "2", 60, 100)]},
        {"designator": "J9", "comment": "Header 1x3", "pattern": "HDR1X3",
         "pins": [_pin("1", "1", 80, 100)]},
    ],
    "wires": [{"points": [(60, 100), (80, 100)]}],
    "signal_harnesses": [{"points": [(10, 100), (20, 100)]}],
    "harnesses": [
        {"nose_x": 20, "nose_y": 100, "harness_type": "DBG_BUS",
         "entries": [{"name": "UART_TX", "x": 40, "y": 100}]},
    ],
    "ports": [{"name": "DBG_PORT", "harness_type": "DBG_BUS", "x": 10, "y": 100, "width": 0}],
    "netlabels": [{"name": "MCU_DBG_TX", "x": 70, "y": 100}],
    "power": [], "offsheet": [], "junctions": [], "no_erc": [], "sheet_symbols": [],
}
_h_nl = build_sch_netlist([_h_sheet_a, _h_sheet_b])
_tx_nets = [n for n in _h_nl["nets"] if any(p["designator"] == "U1" for p in n["pins"])]
assert _tx_nets and any(p["designator"] == "R10" for p in _tx_nets[0]["pins"]), _h_nl
_h_comps = _h_sheet_a["components"] + _h_sheet_b["components"]
_h_model = {
    "kind": "project",
    "components": _h_comps,
    "nets": [{"name": n["name"], "count": n["pin_total"]} for n in _h_nl["nets"]],
    "sch_netlist": _h_nl,
    "sch_texts": [],
}
_h_audit = hwaudit.audit_schematic(_h_model)
assert any(f["rule"] == "debug-exposed" and "J9" in (f.get("evidence", {}).get("components") or [])
           for f in _h_audit["findings"]), _h_audit["findings"]

# 合成 STM32 裸机固件：Cortex-M 向量表 + 字面量池指向 GPIOA (0x40020014) 与 USART1 (0x40011004)
_fake_fw = bytearray(256)
struct.pack_into("<II", _fake_fw, 0, 0x20020000, 0x08000041)
struct.pack_into("<II", _fake_fw, 0x80, 0x40020014, 0x40011004)
_mm = mmio_db.scan_raw_mmio(bytes(_fake_fw), "STM32F407VGT6", base=0x08000000)
assert _mm["vector_table"] and _mm["vector_table"]["reset_handler"] == "0x08000040", _mm
assert _mm["base_source"] == "caller", _mm

# An unhinted RP2040 image must use the vector-table base rather than the old
# unconditional STM32 flash default.  This guards the reported EA as well as
# the explicit source of the address assumption.
_rp = bytearray(0x24)
struct.pack_into("<II", _rp, 0, 0x20001000, 0x10000101)
struct.pack_into("<I", _rp, 0x20, 0xD0000010)
_rp_mm = mmio_db.scan_raw_mmio(bytes(_rp))
assert _rp_mm and _rp_mm["family"] == "RP2040", _rp_mm
assert _rp_mm["base"] == "0x10000000" and _rp_mm["base_source"] == "vector_inferred", _rp_mm
assert _rp_mm["hits"] and _rp_mm["hits"][0]["ea"] == 0x10000020, _rp_mm
assert _rp_mm["vector_table"]["base_source"] == "vector_inferred", _rp_mm
_pnames = {h["peripheral"] for h in _mm["hits"]}
assert {"GPIOA", "USART1"} <= _pnames, _mm
print("    Signal Harness + 1-hop reachability -> J9 exposed; raw MMIO ->", sorted(_pnames))

print("HW SMOKE: PASS")
