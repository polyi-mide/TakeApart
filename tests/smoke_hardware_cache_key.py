"""Regression check for canonical hardware PCB cache keys."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart.hardware import HardwareEngine


def main():
    root = Path(__file__).resolve().parent / "_cache-key-fixture"
    root.mkdir(exist_ok=True)
    pcb = root / "board.kicad_pcb"
    pcb.write_text("(kicad_pcb (version 20240108))\n", encoding="utf-8")
    try:
        engine = HardwareEngine(root)
        a = engine._pcb_cache_key(pcb)
        b = engine._pcb_cache_key(pcb.parent / "." / pcb.name)
        assert a == b
        assert Path(a).resolve() == pcb.resolve()
    finally:
        try:
            pcb.unlink()
            root.rmdir()
        except OSError:
            pass
    print("HARDWARE CACHE KEY SMOKE: PASS")


if __name__ == "__main__":
    main()
