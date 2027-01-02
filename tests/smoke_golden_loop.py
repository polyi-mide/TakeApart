"""Golden Loop E2E regression: Schematic -> SVD/DTS -> Thumb-2 FW -> CFG/MMIO Index -> Evidence Graph -> SQLite/Headless CLI.

Completely self-contained public-safe synthetic STM32F103 fixture with machine
assertions on every cross-layer hop:
  1. KiCad schematic net (UART1_TX, PB3_DEBUG_EN) -> component/connector pads.
  2. CMSIS-SVD (<readAction> parsing) + DTS alias -> ChipKB alias correlation.
  3. Real Thumb-2 Cortex-M firmware binary with literal pool loads for USART1
     (0x40013800) and GPIOB (0x40010C00), reading USART1->DR (read-sensitive)
     and writing bit3 (PB3) to GPIOB->BSRR.
  4. Address-space assumption confidence capping while unverified (<= 0.65)
     and confidence promotion once verified (analyst_verified).
  5. Bidirectional Peripheral Access Fingerprint Index (by_peripheral & by_function).
  6. Versioned JSON v1.1 + SQLite evidence store export, verification audit
     trail, lossless reload, graph diff, and headless CLI subcommands.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import evidence_graph, evidence_store, pipeline, svd_dtb


GOLDEN_KICAD_SCH = """(kicad_sch (version 20231120) (generator "takeapart-golden")
  (paper "A4")
  (lib_symbols
    (symbol "MCU:STM32F103C8T6"
      (symbol "STM32F103C8T6_1_1"
        (pin bidirectional line (at 0 0 0) (length 2.54) (name "PA9" (effects (font (size 1.27 1.27)))) (number "30" (effects (font (size 1.27 1.27)))))
        (pin bidirectional line (at 0 -2.54 0) (length 2.54) (name "PA10" (effects (font (size 1.27 1.27)))) (number "31" (effects (font (size 1.27 1.27)))))
        (pin bidirectional line (at 0 -5.08 0) (length 2.54) (name "PB3" (effects (font (size 1.27 1.27)))) (number "39" (effects (font (size 1.27 1.27)))))
      )
    )
    (symbol "Connector:Conn_01x03"
      (symbol "Conn_01x03_1_1"
        (pin passive line (at 0 0 180) (length 2.54) (name "Pin_1" (effects (font (size 1.27 1.27)))) (number "1" (effects (font (size 1.27 1.27)))))
        (pin passive line (at 0 -2.54 180) (length 2.54) (name "Pin_2" (effects (font (size 1.27 1.27)))) (number "2" (effects (font (size 1.27 1.27)))))
        (pin passive line (at 0 -5.08 180) (length 2.54) (name "Pin_3" (effects (font (size 1.27 1.27)))) (number "3" (effects (font (size 1.27 1.27)))))
      )
    )
  )
  (symbol (lib_id "MCU:STM32F103C8T6") (at 50 50 0)
    (property "Reference" "U1" (at 50 45 0))
    (property "Value" "STM32F103C8T6" (at 50 47 0))
  )
  (symbol (lib_id "Connector:Conn_01x03") (at 80 50 0)
    (property "Reference" "J1" (at 80 45 0))
    (property "Value" "DEBUG_HDR" (at 80 47 0))
  )
  (wire (pts (xy 50 50) (xy 80 50)))
  (wire (pts (xy 50 52.54) (xy 80 52.54)))
  (wire (pts (xy 50 55.08) (xy 80 55.08)))
  (label "UART1_TX" (at 65 50 0))
  (label "UART1_RX" (at 65 52.54 0))
  (label "PB3_DEBUG_EN" (at 65 55.08 0))
)
"""

GOLDEN_SVD = """<?xml version="1.0" encoding="utf-8"?>
<device schemaVersion="1.1">
  <name>STM32F103</name>
  <description>Golden Loop Synthetic STM32F103 SVD</description>
  <cpu><name>CM3</name><revision>r1p1</revision><endian>little</endian></cpu>
  <peripherals>
    <peripheral>
      <name>USART1</name>
      <groupName>USART</groupName>
      <description>Universal synchronous asynchronous receiver transmitter 1</description>
      <baseAddress>0x40013800</baseAddress>
      <addressBlock><offset>0</offset><size>0x400</size><usage>registers</usage></addressBlock>
      <registers>
        <register>
          <name>SR</name>
          <description>Status register</description>
          <addressOffset>0x00</addressOffset>
          <size>32</size>
          <access>read-write</access>
          <readAction>clear</readAction>
        </register>
        <register>
          <name>DR</name>
          <description>Data register</description>
          <addressOffset>0x04</addressOffset>
          <size>32</size>
          <access>read-write</access>
          <readAction>modifyExternal</readAction>
        </register>
      </registers>
    </peripheral>
    <peripheral>
      <name>GPIOB</name>
      <groupName>GPIO</groupName>
      <description>General purpose I/O port B</description>
      <baseAddress>0x40010C00</baseAddress>
      <addressBlock><offset>0</offset><size>0x400</size><usage>registers</usage></addressBlock>
      <registers>
        <register>
          <name>ODR</name>
          <description>Port output data register</description>
          <addressOffset>0x0C</addressOffset>
          <size>32</size>
          <access>read-write</access>
        </register>
        <register>
          <name>BSRR</name>
          <description>Port bit set/reset register</description>
          <addressOffset>0x10</addressOffset>
          <size>32</size>
          <access>write-only</access>
        </register>
      </registers>
    </peripheral>
  </peripherals>
</device>
"""

GOLDEN_DTS = """/dts-v1/;
/ {
  model = "STM32F103 Golden Loop Board";
  compatible = "st,stm32f103";
  aliases {
    serial0 = &usart1;
  };
  soc {
    #address-cells = <1>;
    #size-cells = <1>;
    usart1: serial@40013800 {
      compatible = "st,stm32-usart";
      reg = <0x40013800 0x400>;
      status = "okay";
    };
    gpiob: gpio@40020400 {
      compatible = "st,stm32-gpio";
      reg = <0x40020400 0x400>;
      status = "okay";
    };
  };
};
"""


def _build_golden_thumb_firmware() -> bytes:
    """Build a real ARMv7-M Thumb binary at load base 0x08000000.

    Layout:
      0x08000000: Vector table (SP=0x20005000, Reset=0x08000011, NMI/HardFault=0x08000011)
      0x08000010: Reset_Handler (Thumb-16):
        0x10: ldr  r0, [pc, #0x0C]   ; pc_aligned=0x14, pool=0x20 -> 0x40013800 (USART1)
        0x12: ldr  r1, [r0, #0x04]   ; read USART1->DR (0x40013804, read-sensitive!)
        0x14: ldr  r2, [pc, #0x0C]   ; pc_aligned=0x18, pool=0x24 -> 0x40010C00 (GPIOB)
        0x16: movs r3, #8            ; bit 3 (PB3)
        0x18: str  r3, [r2, #0x10]   ; write GPIOB->BSRR (0x40010C10)
        0x1A: bx   lr
        0x1C: nop; nop
      0x08000020: .word 0x40013800   ; USART1 base
      0x08000024: .word 0x40010C00   ; GPIOB base
    """
    vec = struct.pack("<IIII", 0x20005000, 0x08000011, 0x08000011, 0x08000011)
    # Thumb-16 encodings (little-endian halfwords):
    # ldr  r0, [pc, #0x0C]  -> 01001 000 00000011 = 0x4803
    # ldr  r1, [r0, #0x04]  -> 01101 00001 000 001 = 0x6841
    # ldr  r2, [pc, #0x0C]  -> 01001 010 00000011 = 0x4A03
    # movs r3, #8           -> 00100 011 00001000 = 0x2308
    # str  r3, [r2, #0x10]  -> 01100 00100 010 011 = 0x6113
    # bx   lr               -> 0100011101110000   = 0x4770
    # nop; nop              -> 0xBF00, 0xBF00
    code = struct.pack("<HHHHHHHH", 0x4803, 0x6841, 0x4A03, 0x2308, 0x6113, 0x4770, 0xBF00, 0xBF00)
    pool = struct.pack("<II", 0x40013800, 0x40010C00)
    return vec + code + pool


def main():
    with tempfile.TemporaryDirectory(prefix="takeapart_golden_") as td:
        base = Path(td).resolve()
        sch_path = base / "golden_board.kicad_sch"
        svd_path = base / "STM32F103.svd"
        dts_path = base / "golden_board.dts"
        fw_path = base / "golden_fw.bin"
        sch_path.write_text(GOLDEN_KICAD_SCH, encoding="utf-8")
        svd_path.write_text(GOLDEN_SVD, encoding="utf-8")
        dts_path.write_text(GOLDEN_DTS, encoding="utf-8")
        fw_path.write_bytes(_build_golden_thumb_firmware())

        # Hop 1 & 2: Verify SVD <readAction> + ChipKB DTS-alias correlation
        svd_map = svd_dtb.load_hw_map(str(svd_path))
        dts_map = svd_dtb.load_hw_map(str(dts_path))
        usart1 = next(p for p in svd_map["peripherals"] if p["name"] == "USART1")
        dr_reg = next(r for r in usart1["regs"] if r["field_name"] == "DR")
        sr_reg = next(r for r in usart1["regs"] if r["field_name"] == "SR")
        assert dr_reg["read_sensitive"] is True and dr_reg["read_action"] == "modifyExternal", dr_reg
        assert sr_reg["read_sensitive"] is True and sr_reg["read_action"] == "clear", sr_reg
        assert svd_map["stats"]["read_sensitive_registers"] >= 2, svd_map["stats"]

        corr = svd_dtb.correlate_svd_dt(svd_map, dts_map)
        assert corr["chip_status"] == "match", corr
        assert corr["matched"] >= 1, corr
        assert corr["alias_matched"] >= 1 and any(
            "GPIOB" in m["svd"] for m in corr["alias_matches"]
        ), corr

        # Hop 3 & 4: Full Golden Pipeline (UNVERIFIED load base -> confidence MUST be capped!)
        rep_unverified = pipeline.run_full_pipeline(
            board_path=str(sch_path),
            hwmap_path=str(svd_path),
            firmware_path=str(fw_path),
        )
        fw_stage = rep_unverified["stages"]["firmware"]
        aspace = fw_stage["address_space"]
        assert aspace["load_base"] == "0x8000000", aspace
        assert aspace["verification_status"] == "unverified", aspace

        pidx = fw_stage["peripheral_index"]
        assert pidx["address_space_status"] == "unverified", pidx
        assert pidx["confidence_cap"] <= 0.65, pidx
        assert pidx["summary"]["peripherals_total"] >= 2, pidx["summary"]
        assert pidx["summary"]["functions_total"] >= 1, pidx["summary"]
        assert pidx["summary"]["read_sensitive_hits"] >= 1, pidx["summary"]

        by_p = {p["peripheral"]: p for p in pidx["by_peripheral"]}
        assert "USART1" in by_p and "GPIOB" in by_p, by_p.keys()
        usart_dr = next(r for r in by_p["USART1"]["registers"] if r["register"] == "USART1->DR")
        assert "read" in usart_dr["access_types"] and usart_dr["read_sensitive"] is True, usart_dr
        assert all(fn["confidence"] <= 0.65 and fn["confidence_capped"] is True for fn in usart_dr["functions"]), usart_dr

        gpiob_bsrr = next(r for r in by_p["GPIOB"]["registers"] if r["register"] == "GPIOB->BSRR")
        assert "write" in gpiob_bsrr["access_types"], gpiob_bsrr
        assert any(3 in (fn.get("gpio_bits") or []) for fn in gpiob_bsrr["functions"]), gpiob_bsrr
        assert any("PB3_DEBUG_EN" in n for n in by_p["GPIOB"].get("board_nets") or []), by_p["GPIOB"]
        assert any("UART1_TX" in n for n in by_p["USART1"].get("board_nets") or []), by_p["USART1"]

        # Verify by_function projection has Reset_Handler accessing both USART1 & GPIOB
        by_f = {f["function_name"]: f for f in pidx["by_function"]}
        assert "Reset_Handler" in by_f, by_f.keys()
        assert {"USART1", "GPIOB"} <= set(by_f["Reset_Handler"]["peripherals"]), by_f["Reset_Handler"]

        # Verify Evidence Graph joins HW/HWMAP -> Register <- Function -> CFG -> Dataflow
        graph_u = rep_unverified["evidence_graph"]
        assert graph_u["address_space_policy"]["confidence_cap"] <= 0.65, graph_u["address_space_policy"]
        edge_rels = {e["relation"] for e in graph_u["edges"]}
        assert {"declares", "declares_register", "mmio_read", "mmio_write", "cfg_contains"} <= edge_rels, edge_rels
        mmio_edges_u = [e for e in graph_u["edges"] if e["relation"] in ("mmio_read", "mmio_write")]
        assert mmio_edges_u and all(e["confidence"] <= 0.65 and e.get("confidence_capped") for e in mmio_edges_u), mmio_edges_u

        # Hop 5: Verified load base -> confidence cap lifted & diff captures the change!
        rep_verified = pipeline.run_full_pipeline(
            board_path=str(sch_path),
            hwmap_path=str(svd_path),
            firmware_path=str(fw_path),
            address_space_override={
                "load_base": "0x08000000",
                "bus": "cpu-physical",
                "mapping_source": "analyst_confirmed",
                "verification_status": "analyst_verified",
            },
        )
        graph_v = rep_verified["evidence_graph"]
        assert graph_v["address_space_policy"]["confidence_cap"] > 0.9, graph_v["address_space_policy"]
        mmio_edges_v = [e for e in graph_v["edges"] if e["relation"] in ("mmio_read", "mmio_write")]
        assert mmio_edges_v and all(e["confidence"] > 0.75 and not e.get("confidence_capped") for e in mmio_edges_v), mmio_edges_v

        delta = evidence_graph.diff(rep_unverified, rep_verified)
        assert delta["summary"]["edges_changed"] >= 2 or delta["summary"]["nodes_changed"] >= 2, delta["summary"]

        # Hop 6: Versioned JSON v1.1 + SQLite Store + Verification Audit + Headless CLI
        out_json = base / "out" / "golden.json"
        out_db = base / "out" / "golden.sqlite"
        out_sarif = base / "out" / "golden.sarif"
        out_md = base / "out" / "golden.md"
        proc = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "run.py"), "pipeline",
                "--board", str(sch_path),
                "--hwmap", str(svd_path),
                "--firmware", str(fw_path),
                "--label", "golden-v1",
                "--out-json", str(out_json),
                "--out-sqlite", str(out_db),
                "--out-sarif", str(out_sarif),
                "--out-md", str(out_md),
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        assert proc.returncode == 0, f"headless pipeline failed: {proc.stderr}\n{proc.stdout}"
        cli_summary = json.loads(proc.stdout)
        assert cli_summary["ok"] is True and cli_summary["nodes"] > 0 and cli_summary["edges"] > 0, cli_summary
        assert out_json.is_file() and out_db.is_file() and out_sarif.is_file() and out_md.is_file()

        artifact = json.loads(out_json.read_text(encoding="utf-8"))
        ok, errs = evidence_store.validate_graph_artifact(artifact)
        assert ok, f"exported JSON schema validation failed: {errs}"

        md_text = out_md.read_text(encoding="utf-8")
        assert "外设访问指纹双向索引" in md_text and "USART1->DR" in md_text and "GPIOB->BSRR" in md_text, md_text

        # Update verification_status in SQLite via headless CLI and verify round-trip audit trail
        loaded_before = evidence_store.load_sqlite_graph(out_db)
        target_eid = next(
            n["evidence_id"] for n in loaded_before["evidence_graph"]["nodes"]
            if "USART1->DR" in n["label"]
        )
        proc_ver = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "run.py"), "verify", str(out_db),
                "--evidence-id", target_eid,
                "--status", "confirmed_by_runtime",
                "--actor", "openocd-probe",
                "--note", "observed on live SWD target",
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        assert proc_ver.returncode == 0, proc_ver.stderr
        loaded_after = evidence_store.load_sqlite_graph(out_db)
        updated_node = next(n for n in loaded_after["evidence_graph"]["nodes"] if n["evidence_id"] == target_eid)
        assert updated_node["verification_status"] == "confirmed_by_runtime", updated_node
        assert len(loaded_after["verification_audit"]) == 1, loaded_after["verification_audit"]
        assert loaded_after["verification_audit"][0]["actor"] == "openocd-probe"

        # Headless diff between JSON (before verify) and SQLite (after verify)
        proc_diff = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run.py"), "diff", str(out_json), str(out_db)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        assert proc_diff.returncode == 0, proc_diff.stderr
        diff_out = json.loads(proc_diff.stdout)
        assert diff_out["summary"]["nodes_changed"] >= 1, diff_out["summary"]

        # Headless chipkb manifest command
        proc_kb = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run.py"), "chipkb"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        assert proc_kb.returncode == 0, proc_kb.stderr
        kb_info = json.loads(proc_kb.stdout)
        assert kb_info["packs_count"] >= 4 and not kb_info["errors"], kb_info

    print("GOLDEN LOOP E2E SMOKE: PASS")


if __name__ == "__main__":
    main()
