"""Regression test for P1-3 symbol/semantic cross-version diff and stripped function matching.

Verifies two real-world scenarios that break raw-address diffing:
  1. Inserting a 2-byte NOP before Reset_Handler (shifting all function/insn
     addresses by +2 and changing the firmware SHA-256) produces ZERO false
     peripheral/register diffs and matches the relocated stripped function as
     ``relocated_only=True``.
  2. Mutating GPIOB->BSRR bit 3 (PB3) -> bit 4 (PB4) *on top of* the 2-byte
     NOP shift is accurately reported as a GPIOB->BSRR ``gpio_bits`` change
     even after symbol stripping.
"""

from __future__ import annotations

import copy
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import evidence_graph, pipeline, version_diff
from tests.smoke_golden_loop import GOLDEN_KICAD_SCH, GOLDEN_SVD, _build_golden_thumb_firmware


def _build_shifted_fw(*, gpio_bit_mask: int = 8) -> bytes:
    """Insert a 2-byte NOP before Reset_Handler so every code address shifts by +2."""
    # Reset handler now starts at 0x08000012 (Thumb bit -> 0x08000013).
    # Layout:
    #   0x00..0x0F: vector table
    #   0x10: nop (0xBF00)  <-- 2-byte shift!
    #   0x12: ldr  r0, [pc, #0x0C]  ; pc_aligned=(0x12+4)&~3 = 0x14, pool=0x20 -> USART1
    #   0x14: ldr  r1, [r0, #0x04]  ; read USART1->DR
    #   0x16: ldr  r2, [pc, #0x0C]  ; pc_aligned=(0x16+4)&~3 = 0x18, pool=0x24 -> GPIOB
    #   0x18: movs r3, #gpio_bit_mask
    #   0x1A: str  r3, [r2, #0x10]  ; write GPIOB->BSRR
    #   0x1C: bx   lr
    #   0x1E: nop
    #   0x20: .word 0x40013800
    #   0x24: .word 0x40010C00
    vec = struct.pack("<IIII", 0x20005000, 0x08000013, 0x08000013, 0x08000013)
    movs_r3 = 0x2300 | (gpio_bit_mask & 0xFF)
    code = struct.pack(
        "<HHHHHHHH",
        0xBF00, 0x4803, 0x6841, 0x4A03, movs_r3, 0x6113, 0x4770, 0xBF00,
    )
    pool = struct.pack("<II", 0x40013800, 0x40010C00)
    return vec + code + pool


def _strip_fn_names(report: dict, prefix: str) -> dict:
    rep = copy.deepcopy(report)
    fw = rep["stages"]["firmware"]
    for fn in fw["peripheral_index"]["by_function"]:
        fn["function_name"] = f"{prefix}_{fn['function_ea_hex']}"
    for acc in fw["peripheral_index"]["accesses"]:
        acc["function_name"] = f"{prefix}_{acc['function_ea_hex']}"
    for anc in fw.get("cfg_anchors") or []:
        anc["function_name"] = f"{prefix}_0x{anc['function_ea']:x}"
    return rep


def main():
    with tempfile.TemporaryDirectory(prefix="takeapart_semdiff_") as td:
        base = Path(td)
        sch = base / "board.kicad_sch"
        svd = base / "STM32F103.svd"
        fw_v1 = base / "fw_v1.bin"
        fw_v2_nop = base / "fw_v2_nop.bin"
        fw_v3_bit4 = base / "fw_v3_bit4.bin"

        sch.write_text(GOLDEN_KICAD_SCH, encoding="utf-8")
        svd.write_text(GOLDEN_SVD, encoding="utf-8")
        fw_v1.write_bytes(_build_golden_thumb_firmware())
        fw_v2_nop.write_bytes(_build_shifted_fw(gpio_bit_mask=8))
        fw_v3_bit4.write_bytes(_build_shifted_fw(gpio_bit_mask=16))

        r1 = pipeline.run_full_pipeline(board_path=str(sch), hwmap_path=str(svd), firmware_path=str(fw_v1))
        r2 = pipeline.run_full_pipeline(board_path=str(sch), hwmap_path=str(svd), firmware_path=str(fw_v2_nop))
        r3 = pipeline.run_full_pipeline(board_path=str(sch), hwmap_path=str(svd), firmware_path=str(fw_v3_bit4))

        # Scenario 1: 2-byte NOP shift + stripped names -> ZERO peripheral logic diffs!
        r1_s = _strip_fn_names(r1, "sub")
        r2_s = _strip_fn_names(r2, "FUN")
        d_nop = version_diff.diff_reports(r1_s, r2_s)
        assert d_nop["summary"]["peripheral_index"] == {"added": 0, "removed": 0, "changed": 0}, d_nop["domains"]["peripheral_index"]
        assert d_nop["semantic_summary"]["peripheral_changed"] == 0, d_nop["semantic_summary"]
        assert d_nop["semantic_summary"]["relocated_only_functions"] >= 1, d_nop["function_matches"]
        assert any(m["address_relocated"] and m["relocated_only"] and m["match_tier"] == "exact"
                   for m in d_nop["function_matches"]["matches"]), d_nop["function_matches"]

        eg_diff = evidence_graph.diff(r1, r2)
        assert eg_diff["semantic_diff"]["summary"]["peripheral_nodes_changed"] == 0, eg_diff["semantic_diff"]

        # Scenario 2: 2-byte NOP shift + stripped names + GPIOB->BSRR bit 3 -> bit 4 mutation!
        r3_s = _strip_fn_names(r3, "FUN")
        d_mut = version_diff.diff_reports(r1_s, r3_s)
        changed_regs = d_mut["domains"]["peripheral_index"]["changed"]
        assert any(c["key"] == "GPIOB->BSRR" and "gpio_bits" in c["fields"]
                   and c["before"]["gpio_bits"] == [3] and c["after"]["gpio_bits"] == [4]
                   for c in changed_regs), changed_regs
        assert d_mut["semantic_summary"]["gpio_bit_changes"] == 1, d_mut["semantic_summary"]
        assert d_mut["semantic_summary"]["semantically_changed_functions"] >= 1, d_mut["function_matches"]
        assert any(
            not m["relocated_only"] and m["address_relocated"]
            and any(g["register"] == "GPIOB->BSRR" and g["before"] == [3] and g["after"] == [4]
                    for g in m["gpio_bits_changed"])
            for m in d_mut["function_matches"]["matches"]
        ), d_mut["function_matches"]

    print("SEMANTIC VERSION DIFF & STRIP FUNC MATCH SMOKE: PASS")


if __name__ == "__main__":
    main()
