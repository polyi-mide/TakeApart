"""Smoke test for the offline Altium hardware engine.

Uses local sample fixtures when present; skips those cases otherwise.
"""

import json
import os
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from takeapart import hwaudit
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
assert chipdb.lookup_mcu("ESP32-C3")["proc"] == "riscv" and "RISC-V" in chipdb.lookup_mcu("ESP32-C3")["arch_label"]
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
print("    STM32F103C8T6 ->", p["core"], p["proc"], p["base"], "| W25Q64 ->", f["capacity_label"])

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
    assert "U-Boot" in res["firmware"]["markers"], res["firmware"]["markers"]
    assert res["rootfs"]["summary"]["high"] >= 1 and res["rootfs"]["findings"], res["rootfs"]["summary"]
    assert res["rootfs"]["credentials"] >= 1 and res["rootfs"]["credentials_masked"] is True
    assert "SuperSecret123" not in json.dumps(res, ensure_ascii=False), "凭据明文不应进入联动结果"
    joint = [r for r in res["risks"] if r["source"] == "joint"]
    assert joint and joint[0]["severity"] == "high" and "调试" in joint[0]["title"], [r["title"] for r in joint]
    assert any("硬编码凭据" in r["title"] for r in joint), [r["title"] for r in joint]
    assert res["summary"]["high"] >= 1 and res["summary"]["total"] == len(res["risks"]), res["summary"]
    md = HW.cross_markdown(str(fw), str(root))
    assert "# TakeApart 软硬联动分析报告" in md and "STM32F103C8T6" in md and "联合风险" in md, md[:300]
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
HW.reset()

print("HW SMOKE: PASS")
