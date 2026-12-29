"""Large-scan ordering regression for structural firmware containers."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart import firmware


def main():
    hits = [{"kind": "elf", "offset": i, "size": 4} for i in range(0, 400)]
    hits += [
        {"kind": "rkfw", "offset": 0x10, "size": 0x1000},
        {"kind": "fit", "offset": 0x200000, "size": 0x4000},
        {"kind": "ext", "offset": 0x70000000, "size": 0x200000},
    ]
    out = firmware._prioritize_hits(hits)
    assert len(out) == firmware.MAX_HITS
    kinds = {h["kind"] for h in out}
    assert {"rkfw", "fit", "ext"} <= kinds, kinds
    assert [h["offset"] for h in out] == sorted(h["offset"] for h in out)
    print("FIRMWARE PRIORITY SMOKE: PASS", len(out), sorted(kinds))


if __name__ == "__main__":
    main()
