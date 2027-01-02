"""Regression suite for P0-1 degraded bare-metal / RISC-V Join, IP templates, and unresolved MMIO tracking."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import cfg_core, chip_kb, mmio_db, mmio_index, pipeline
from tests.smoke_golden_loop import GOLDEN_KICAD_SCH, GOLDEN_SVD, _build_golden_thumb_firmware


def main():
    # 1. ChipKB negative mismatch checks: ESP32-C3 & generic RV32 must NEVER mis-match CH32V/STM32F1.
    esp = chip_kb.mmio_profile_for("ESP32-C3", "RISCV:LE:32:default")
    assert esp is not None and esp["id"] == "esp32c3", esp
    assert any(r["addr"] == 0x60000000 and r["peripheral"] == "UART0" for r in esp["reg_details"]), esp
    generic_rv = chip_kb.mmio_profile_for("unknown-vendor-rv32", "RISCV:LE:32:default")
    assert generic_rv is None, f"Generic RV32 must not silently map to a specific chip: {generic_rv}"
    ch32 = chip_kb.mmio_profile_for("CH32V307")
    assert ch32 is not None and ch32["id"] == "ch32v", ch32

    # 2. Bare-metal NO_SVD_NO_DTS and WITH_SVD_NO_DTS MUST preserve GPIOB PB3_DEBUG_EN board_nets!
    with tempfile.TemporaryDirectory(prefix="takeapart_degraded_") as td:
        base = Path(td)
        sch = base / "board.kicad_sch"
        svd = base / "STM32F103.svd"
        fw = base / "fw.bin"
        sch.write_text(GOLDEN_KICAD_SCH, encoding="utf-8")
        svd.write_text(GOLDEN_SVD, encoding="utf-8")
        fw.write_bytes(_build_golden_thumb_firmware())

        rep_svd = pipeline.run_full_pipeline(board_path=str(sch), hwmap_path=str(svd), firmware_path=str(fw))
        by_p_svd = {p["peripheral"]: p for p in rep_svd["stages"]["firmware"]["peripheral_index"]["by_peripheral"]}
        assert any("PB3_DEBUG_EN" in n for n in by_p_svd["GPIOB"]["board_nets"]), by_p_svd["GPIOB"]
        assert any("UART1_TX" in n for n in by_p_svd["USART1"]["board_nets"]), by_p_svd["USART1"]

        rep_bare = pipeline.run_full_pipeline(board_path=str(sch), firmware_path=str(fw))
        pidx_bare = rep_bare["stages"]["firmware"]["peripheral_index"]
        by_p_bare = {p["peripheral"]: p for p in pidx_bare["by_peripheral"]}
        assert "GPIOB" in by_p_bare and "USART1" in by_p_bare, by_p_bare.keys()
        assert any("PB3_DEBUG_EN" in n for n in by_p_bare["GPIOB"]["board_nets"]), by_p_bare["GPIOB"]
        assert any("UART1_TX" in n for n in by_p_bare["USART1"]["board_nets"]), by_p_bare["USART1"]
        assert "chip_kb_profile" in (pidx_bare["summary"].get("catalog_sources") or []), pidx_bare["summary"]

        # 3. User custom register table (JSON & CSV) for no-SVD / domestic RISC-V chips.
        reg_json = base / "custom_regs.json"
        reg_json.write_text(json.dumps({
            "registers": [
                {"addr": "0x40013804", "name": "MY_UART_DATA", "peripheral": "MY_UART",
                 "category": "uart", "desc": "Custom UART RX/TX", "read_action": "modifyExternal"},
                {"addr": "0x40010C10", "name": "MY_GPIO_SET", "peripheral": "GPIOB",
                 "category": "gpio", "desc": "Custom GPIO Set"},
            ]
        }), encoding="utf-8")
        rep_user = pipeline.run_full_pipeline(
            board_path=str(sch), firmware_path=str(fw), user_reg_table_path=str(reg_json),
        )
        pidx_u = rep_user["stages"]["firmware"]["peripheral_index"]
        assert "user_reg_table" in (pidx_u["summary"].get("catalog_sources") or []), pidx_u["summary"]
        assert any(a["peripheral"] == "MY_UART" and a["catalog_source"] == "user_reg_table"
                   for a in pidx_u["accesses"]), pidx_u["accesses"]

        reg_csv = base / "custom_regs.csv"
        reg_csv.write_text(
            "addr,name,peripheral,category,desc,read_action\n"
            "0x50000000,SEC_STAT,SEC,security,Status reg,clear\n",
            encoding="utf-8",
        )
        csv_prof = chip_kb.load_user_reg_table(reg_csv)
        assert csv_prof and csv_prof["catalog_source"] == "user_reg_table", csv_prof
        assert csv_prof["reg_details"][0]["read_sensitive"] is True, csv_prof["reg_details"]

    # 4. IP template offset-cluster inference when no SVD and no ChipKB profile exists.
    inferred = mmio_db.infer_ip_template_profile(
        [0x10000000, 0x10000004, 0x1000000C, 0x10000014], arch="riscv32",
    )
    assert inferred is not None and inferred["catalog_source"] == "ip_template_inferred", inferred
    assert any(t["template"] == "ns16550_uart" for t in inferred["matched_templates"]), inferred

    # 5. mmio_index reg+reg constant arithmetic & explicit param_base unresolved reporting.
    # Case A: HAL-style parameter base ``ldr r1, [r0, #4]; bx lr`` -> MUST emit unresolved param_base!
    hal_code = struct.pack("<HH", 0x6841, 0x4770)
    hal_cfg = cfg_core.analyze_bytes(hal_code, arch="thumb", base=0x08000100, entry=0x08000100)
    idx_hal = mmio_index.build_mmio_index(
        mmio_profile=chip_kb.mmio_profile_for("STM32F1"),
        cfg_functions=[{"function_name": "HAL_UART_Read", "function_ea": 0x08000100,
                        "graph": hal_cfg, "raw_bytes": hal_code, "raw_base": 0x08000100}],
    )
    assert idx_hal["summary"]["unresolved_total"] >= 1, idx_hal["summary"]
    assert any(u["reason"] == "param_base" and u["base_register"] == "r0"
               and u["next_provider"] == "ghidra_pcode"
               for u in idx_hal["unresolved_accesses"]), idx_hal["unresolved_accesses"]

    # Case B: Known-constant reg + reg (r0 = 0x40010000, r1 = 0x3800, adds r0, r0, r1, ldr r2, [r0, #4])
    # 0x00: ldr r0, [pc, #0x08]  -> 0x4802 (pc_aligned=0x04, pool=0x0C)
    # 0x02: movs r1, #0x38       -> 0x2138
    # 0x04: lsls r1, r1, #8      -> 0x0209
    # 0x06: adds r0, r0, r1      -> 0x1840
    # 0x08: ldr r2, [r0, #4]     -> 0x6842
    # 0x0A: bx lr                -> 0x4770
    # 0x0C: .word 0x40010000
    regreg_bin = struct.pack("<HHHHHHI", 0x4802, 0x2138, 0x0209, 0x1840, 0x6842, 0x4770, 0x40010000)
    regreg_cfg = cfg_core.analyze_bytes(regreg_bin, arch="thumb", base=0x08000200, entry=0x08000200)
    idx_rr = mmio_index.build_mmio_index(
        mmio_profile=chip_kb.mmio_profile_for("STM32F1"),
        cfg_functions=[{"function_name": "calc_uart_dr", "function_ea": 0x08000200,
                        "graph": regreg_cfg, "raw_bytes": regreg_bin, "raw_base": 0x08000200}],
    )
    assert any(a["register"] == "USART1->DR" and a["access_type"] == "read"
               for a in idx_rr["accesses"]), idx_rr

    # Case C: Merge Ghidra PCode escalated result back into idx_hal!
    cat = mmio_index.RegisterCatalog(mmio_profile=chip_kb.mmio_profile_for("STM32F1"))
    merged = mmio_index.merge_escalated_accesses(
        idx_hal,
        [{"function_name": "HAL_UART_Read", "function_ea": 0x08000100,
          "insn_ea": 0x08000100, "mmio_addr": 0x40013804, "access_type": "read"}],
        catalog=cat,
    )
    assert any(a["register"] == "USART1->DR" and a["source"] == "ghidra_pcode_escalated"
               for a in merged["accesses"]), merged["accesses"]
    assert any(u["status"] == "resolved_by_ghidra" for u in merged["unresolved_accesses"]), merged["unresolved_accesses"]

    print("DEGRADED JOIN & CHIPKB SMOKE: PASS")


if __name__ == "__main__":
    main()
