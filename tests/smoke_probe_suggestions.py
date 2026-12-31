"""Offline chip-database to probe-target recommendation checks."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart import chipdb, probe


def main():
    class Hostile:
        def __str__(self):
            raise AssertionError("chip lookup invoked hostile __str__")

    assert chipdb.lookup_mcu(Hostile()) is None
    assert chipdb.decode_flash(Hostile()) is None
    stm = probe.suggestions([{"designator": "U1", "comment": "STM32F407VGT6"}])
    assert stm and stm[0]["openocd"] == "stm32f4x"
    rk = probe.suggestions([{"designator": "U2", "comment": "RK3588"}])
    assert rk and rk[0]["pyocd"] == "rk358" and rk[0]["jlink"] == "RK358"
    assert rk[0]["openocd"] == "" and rk[0]["manual_review"] is True
    unknown = probe.suggestions([{"comment": "mystery-chip"}])
    assert unknown == []
    assert chipdb.lookup_mcu("RK3588")["family"] == "RK3588"
    assert probe.suggestions([Hostile(), None]) == []
    assert probe.suggestions(Hostile()) == []
    print("PROBE SUGGESTIONS SMOKE: PASS")


if __name__ == "__main__":
    main()
