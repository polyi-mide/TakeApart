"""Per-rule ChipKB regression assertions and automated SVD->ChipKB generator verification."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import chip_kb
from tests.smoke_golden_loop import GOLDEN_SVD


def main():
    # 1. All built-in packs load with zero validation errors and deterministic digest.
    m1 = chip_kb.kb_manifest()
    assert not m1["errors"], m1["errors"]
    assert m1["packs_count"] >= 5, m1
    assert m1["mmio_profiles_count"] >= 6, m1
    assert m1["ip_templates_count"] >= 20, m1
    assert m1["digest"].startswith("sha256:") and m1["digest"] == chip_kb.kb_digest()

    # 2. Per-profile flagship register & non-mismatch regression matrix.
    expected_profiles = [
        ("STM32F103", "", "stm32f1", 0x40013804, "USART1", True),
        ("STM32F407", "", "stm32f4", 0x40011004, "USART1", True),
        ("NRF52840", "", "nrf52", 0x40002518, "UART0", True),
        ("RP2040", "", "rp2040", 0x40034000, "UART0", True),
        ("CH32V307", "", "ch32v", 0x40013804, "USART1", True),
        ("ESP32-C3", "RISCV:LE:32:default", "esp32c3", 0x60000000, "UART0", True),
    ]
    for chip_name, lang_id, exp_id, exp_addr, exp_periph, exp_rs in expected_profiles:
        prof = chip_kb.mmio_profile_for(chip_name, lang_id)
        assert prof is not None and prof["id"] == exp_id, (chip_name, prof)
        match_reg = next((r for r in prof["reg_details"] if r["addr"] == exp_addr), None)
        assert match_reg is not None and match_reg["peripheral"] == exp_periph, (chip_name, match_reg)
        assert bool(match_reg.get("read_sensitive")) == exp_rs, (chip_name, match_reg)

    # 3. Negative non-mismatch guards: generic / unknown RISC-V & ARM must NOT mis-map.
    assert chip_kb.mmio_profile_for("GENERIC-RV32", "RISCV:LE:32:default") is None
    assert chip_kb.mmio_profile_for("UNKNOWN-SOC-999", "ARM:LE:32:Cortex") is None

    # 4. Automated SVD -> ChipKB pack generator round-trip + external pack hot-load!
    with tempfile.TemporaryDirectory(prefix="takeapart_kbgen_") as td:
        base = Path(td)
        svd = base / "SYNTHMCU.svd"
        out_pack = base / "packs" / "synth_mcu.json"
        svd.write_text(GOLDEN_SVD, encoding="utf-8")

        proc = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "scripts" / "gen_chip_kb.py"),
                "--from-svd", str(svd),
                "--pack-id", "synth-mcu-test",
                "--family", "SYNTHMCU42",
                "--vendor", "SyntheticTest",
                "--match-token", "SYNTHMCU42",
                "--out", str(out_pack),
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        assert proc.returncode == 0, proc.stderr + proc.stdout
        gen_res = json.loads(proc.stdout)
        assert gen_res["ok"] and gen_res["registers"] >= 4, gen_res

        # Reload with extra external pack dir and verify new chip resolves cleanly.
        try:
            chip_kb.reload_kb(extra_dirs=[out_pack.parent])
            synth = chip_kb.mmio_profile_for("SYNTHMCU42")
            assert synth is not None and synth["pack_id"] == "synth-mcu-test", synth
            assert any(r["addr"] == 0x40013804 and r["read_sensitive"] for r in synth["reg_details"]), synth
        finally:
            chip_kb.reload_kb()

    print("CHIPKB REGRESSION & GENERATOR SMOKE: PASS")


if __name__ == "__main__":
    main()
