"""Boundary checks for bounded Ghidra worker heap selection."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart import static_engine


def main():
    malformed = (None, "", "nan", "inf", "-1g", "1e9g", 2 ** 200, object())
    for value in malformed:
        parsed = static_engine.parse_heap(value)
        assert isinstance(parsed, int) and parsed >= 0, (value, parsed)
        cap = static_engine.heap_cap(value)
        assert isinstance(cap, int) and cap >= 1024 ** 3, (value, cap)
        chosen = static_engine.pick_heap(file_size=value, ram=value, boost=value)
        assert isinstance(chosen, str) and chosen, (value, chosen)
    assert static_engine.parse_heap("1.5g") == int(1.5 * 1024 ** 3)
    assert static_engine.pick_heap(ram=8 * 1024 ** 3, boost=10).endswith(("g", "m"))
    print("STATIC ENGINE SMOKE: PASS")


if __name__ == "__main__":
    main()
