"""Offline hardware import regression tests. No external sample files."""
import sys
import tempfile
from unittest.mock import patch
import subprocess
from pathlib import Path
from xml.etree import ElementTree

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
from takeapart.hardware import HardwareEngine
from takeapart import lifecycle
from takeapart.pdf_pins import _rows, _explicit_rows, _pin_pages
from takeapart.pdf_ocr import _layout


def pdf_fixture():
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
    import io
    writer = PdfWriter()
    for header, lines in [("Pin No.   Pin Name   Description", ["1   UART_TX   TX <out>", "2   GND   Ground"]),
                          ("Signal Name   Pin Number", ["SWDIO   B2", "SWCLK   B3"])]:
        page = writer.add_blank_page(600, 800)
        font = DictionaryObject({NameObject("/Type"): NameObject("/Font"),
                                 NameObject("/Subtype"): NameObject("/Type1"),
                                 NameObject("/BaseFont"): NameObject("/Courier")})
        page[NameObject("/Resources")] = DictionaryObject({
            NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})})
        stream = DecodedStreamObject()
        ops = "BT /F1 12 Tf 40 750 Td " + " 0 -18 Td ".join("(%s) Tj" % s for s in [header, *lines]) + " ET"
        stream.set_data(ops.encode())
        page[NameObject("/Contents")] = writer._add_object(stream)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


SCH = '''(kicad_sch (version 20231120)
 (lib_symbols (symbol "Device:X" (symbol "X_1_1"
   (pin output line (at -2.54 0 0) (length 1.27) (name "TX") (number "1")))
   (symbol "X_2_1" (pin input line (at 2.54 0 180) (length 1.27) (name "RX") (number "2")))))
 (symbol (lib_id "Device:X") (at 10 10 90) (unit 1) (property "Reference" "U1") (property "Value" "STM32F103"))
 (symbol (lib_id "Device:X") (at 20 12.54 0) (mirror y) (unit 2) (property "Reference" "J1"))
 (wire (pts (xy 10 12.54) (xy 17.46 12.54)))
 (global_label "UART_TX" (at 10 12.54 0))
 (label "uart_tx" (at 32 20 0))
 (text "<script>" (at 2 5)))'''
PCB = '''(kicad_pcb (version 20221018) (net 1 "UART_TX")
 (footprint "Conn" (layer "F.Cu") (at 10 10 90)
   (fp_text reference "J1") (fp_text value "Header")
   (pad "1" thru_hole circle (at 2 0 90) (size 2 2) (drill 1) (layers "*.Cu" "*.Mask") (net 1 "UART_TX")))
 (footprint "MCU" (layer "B.Cu") (at 20 8) (property "Reference" "U1")
   (pad "9" smd rect (at 0 0) (size 1 1) (layers "B.Cu") (net 1 "UART_TX")))
 (gr_rect (start 0 0) (end 30 20) (layer "Edge.Cuts"))
 (segment (start 10 8) (end 20 8) (width 0.25) (layer "B.Cu") (net 1))
 (via (at 12 8) (size .8) (drill .3) (net 1)))'''

with tempfile.TemporaryDirectory() as tmp:
    hw = HardwareEngine(tmp)
    root = Path(tmp) / "main.kicad_sch"
    child = Path(tmp) / "cell.kicad_sch"
    child.write_text("""(kicad_sch
      (lib_symbols (symbol "Cell" (symbol "Cell_1_1"
         (pin input line (at 0 0 0) (length 1) (name "A") (number "1"))
         (pin input line (at 0 -2 0) (length 1) (name "B") (number "2")))))
      (symbol (lib_id "Cell") (at 10 10) (property "Reference" "U?")
        (instances (project "main" (path "/main/a" (reference "U1"))
                                   (path "/main/b" (reference "U2")))))
      (hierarchical_label "DATA[0..1]" (at 20 15))
      (bus (pts (xy 20 15) (xy 40 15)))
      (label "DATA0" (at 10 10)) (label "DATA1" (at 10 12))
      (label "PRIVATE" (at 30 30))
      (sheet (property "Sheetfile" "main.kicad_sch")))""", encoding="utf8")
    root.write_text("""(kicad_sch (uuid main)
      (bus (pts (xy 1 1) (xy 5 1))) (label "IO[0..1]" (at 1 1))
      (sheet (uuid a) (property "Sheetfile" "cell.kicad_sch")
         (pin "DATA[0..1]" input (at 5 1)))
      (sheet (uuid b) (property "Sheet file" "cell.kicad_sch")
         (pin "DATA[0..1]" input (at 3 1)))
      (sheet (property "Sheetfile" "../outside.kicad_sch")))""", encoding="utf8")
    state = hw.open(root)
    assert state["stats"]["sheets"] == 3
    assert len(state["warnings"]) >= 3
    nets = hw.model["sch_netlist"]["nets"]
    for i in range(2):
        net = next(n for n in nets if n["name"] == "IO" + str(i))
        assert {(p["designator"], p["pin"]) for p in net["pins"]} == {("U1", str(i+1)), ("U2", str(i+1))}
    assert len([n for n in nets if "PRIVATE" in n["aliases"]]) == 2
    # An alias declared on a later sibling is visible in both earlier instances.
    (root.parent / "defs.kicad_sch").write_text(
        '(kicad_sch (bus_alias "PAIR" (members "A" "B")))', encoding="utf8")
    original = root.read_text(encoding="utf8")
    alias = root.with_name("alias.kicad_sch")
    alias.write_text(original.replace("DATA[0..1]", "DATA{PAIR}")[:-1] +
                     '(sheet (property "Sheetfile" "defs.kicad_sch")))', encoding="utf8")
    child_text = child.read_text(encoding="utf8")
    child.write_text(child_text.replace("DATA[0..1]", "DATA{PAIR}").replace(
        "DATA0", "DATA.A").replace("DATA1", "DATA.B"), encoding="utf8")
    other = HardwareEngine(tmp)
    result = other.open(alias)
    assert not any("宽度不一致" in msg for msg in result["warnings"])
    for i in range(2):
        net = next(n for n in other.model["sch_netlist"]["nets"] if "IO"+str(i) in n["aliases"])
        assert len(net["pins"]) == 2, net
    other.reset()
    child.write_text(child_text, encoding="utf8")
    for view in state["views"]:
        hw.select_view(view["id"])
        ElementTree.fromstring(hw.svg())
    hw.reset()
    print("hierarchy, bus and repeated instances OK")
    for ext, raw in [("kicad_sch", SCH.encode()), ("kicad_pcb", PCB.encode()), ("pdf", pdf_fixture())]:
        path = Path(tmp) / ("板卡." + ext)
        path.write_bytes(raw)
        for _ in range(2):
            state = hw.open(path)
            ElementTree.fromstring(hw.svg())
            assert "<script>" not in hw.svg()
            if ext == "pdf":
                assert not state["has_netlist"]
                assert state["stats"]["pins"] == 4, state
                assert "2,B2,SWDIO" in hw.bom_csv()
                assert "&lt;out&gt;" in hw.svg()
                dbg = hw.debug()
                bus_kinds = {b["bus"] for b in dbg["buses"]}
                assert "UART" in bus_kinds and "SWD" in bus_kinds, dbg["buses"]
            else:
                nets = hw.model["sch_netlist"]["nets"]
                if ext == "kicad_sch":
                    assert 'class="wire" data-net="UART_TX"' in hw.svg()
                    assert hw.svg().count('class="pin" data-net="UART_TX"') == 2
                    assert {n["name"] for n in nets} == {"uart_tx", "UART_TX"}
                net = next(n for n in nets if n["name"] == "UART_TX")
                assert net["name"] == "UART_TX" and net["pin_total"] == 2, net
                assert hw.audit() and hw.debug() and hw.cross()
                if ext == "kicad_pcb":
                    assert hw.model["pads"][0]["y"] == -8
                    assert state["stats"]["vias"] == 1
                    assert state["summary"]["board"] == "30.00 × 20.00 mm"
            hw.reset()
            assert hw.state() == {"open": False} and not lifecycle._tracked
        if ext == "kicad_pcb":
            direct = PCB.replace('(net 1 "UART_TX")', '', 1)
            direct = direct.replace('(net 1 "UART_TX")', '(net "UART_TX")').replace('(net 1)', '(net "UART_TX")')
            path.write_text(direct, encoding="utf8")
            assert hw.open(path)["nets"] == [{"name": "UART_TX", "count": 2}]
            assert hw.model["tracks"][-1]["net_name"] == "UART_TX"
        hw.open(path)
        before = hw.svg()
        if ext == "pdf":
            with patch.object(subprocess.Popen, "communicate",
                              side_effect=subprocess.TimeoutExpired("reader", 35)):
                try:
                    hw.open(path)
                except RuntimeError as exc:
                    assert "超时" in str(exc)
                else:
                    raise AssertionError("timeout")
            assert not lifecycle._tracked and hw.svg() == before
        path.write_bytes(b"(" * 128 if ext != "pdf" else b"%PDF-1.5\nbroken")
        try:
            hw.open(path)
        except RuntimeError:
            assert not lifecycle._tracked and hw.svg() == before
        else:
            raise AssertionError(ext)
        hw.reset()
        path.unlink()
        print(ext, "OK")

    # KiCad .kicad_pro project pairing + lib_symbols (extends ...) + arc + Sch<->PCB cross-probing
    pro_path = Path(tmp) / "paired.kicad_pro"
    sch_path = Path(tmp) / "paired.kicad_sch"
    pcb_path = Path(tmp) / "paired.kicad_pcb"
    pro_path.write_text('{"meta": {"filename": "paired.kicad_pro"}}', encoding="utf8")
    sch_path.write_text("""(kicad_sch (version 20231120)
      (lib_symbols
        (symbol "MCU:Base" (symbol "Base_1_1"
          (arc (start -2 -2) (mid 0 -3) (end 2 -2) (stroke (width 0.2)))
          (pin output line (at -2.54 0 0) (length 1.27) (name "TX") (number "1"))))
        (symbol "MCU:Derived" (extends "Base") (property "Reference" "U"))
        (symbol "Conn:Hdr" (symbol "Hdr_1_1"
          (pin input line (at 2.54 0 180) (length 1.27) (name "RX") (number "1")))))
      (symbol (lib_id "MCU:Derived") (at 10 10 90) (unit 1) (property "Reference" "U1") (property "Value" "STM32F407"))
      (symbol (lib_id "Conn:Hdr") (at 20 12.54 0) (mirror y) (unit 1) (property "Reference" "J1"))
      (wire (pts (xy 10 12.54) (xy 17.46 12.54)))
      (global_label "UART_TX" (at 10 12.54 0)))""", encoding="utf8")
    pcb_path.write_text(PCB[:-1] + '\n (gr_text "TX_DBG" (at 10 9) (layer "F.SilkS")))', encoding="utf8")
    pstate = hw.open(pro_path)
    assert pstate["kind"] == "project" and len(pstate["views"]) == 3, pstate["views"]
    loc = hw.locate(designator="U1")
    assert loc["sch"] and loc["pcb"] and loc["pcb"]["view"] == "pcb:paired.kicad_pcb", loc
    v_pcb = hw.select_view("pcb:paired.kicad_pcb")
    assert v_pcb["kind"] == "pcb" and v_pcb["stats"]["texts"] >= 1, v_pcb["stats"]
    ElementTree.fromstring(hw.svg())
    hw.reset()
    assert not lifecycle._tracked
    print("kicad_pro + extends + cross-probe OK")
class LongManual:
    class Bookmark:
        title = "Pin Definitions"

    outline = [[Bookmark()]]

    def get_destination_page_number(self, item):
        return 588


pages = _pin_pages(LongManual(), 615)
assert 590 in pages and len(pages) <= 80
physical = list(_explicit_rows("1 SPI0\n2 SPI1\nName Number Type\nGPIO26 / ADC0 38 Digital\n"
                               "Table 2.\nName Number(s) Description\nIOVDD 1, 10 Supply"))
assert [(r["number"], r["name"]) for r in physical] == [("38", "GPIO26/ADC0"), ("1", "IOVDD"), ("10", "IOVDD")]
packages = list(_rows("""                 PIN
 NAME         DIP       QFN       I/O     DESCRIPTION
 IN–           5         2         I      Input
 Q'            7         4         O      Output
 NC            —         6         —      No connect"""))
assert [(p["package"], p["number"]) for p in packages] == [
    ("DIP", "5"), ("QFN", "2"), ("DIP", "7"), ("QFN", "4"), ("QFN", "6")]
ocr = _layout([("Pin", 0, 0, 40, 20), ("Number", 55, 0, 80, 20),
               ("Name", 300, 0, 40, 20), ("GND", 300, 102, 60, 20),
               ("2", 0, 100, 10, 20)])
assert list(_rows(ocr))[0]["name"] == "GND"
assert not list(_rows("1 PAGE\n2 OF\n3 Other"))
assert list(_rows("引脚号 引脚名称 说明\n1 PA0 输入"))[0]["name"] == "PA0"
