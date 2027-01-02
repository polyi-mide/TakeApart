"""Unknown-chip raw Cortex-M MMIO must degrade explicitly, never disappear."""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import mmio_db


def main():
    image = bytearray(0x180)
    # Generic alias-window vector table, no STM32/RP2040 family hint.
    struct.pack_into("<II", image, 0, 0x20001000, 0x00000101)
    struct.pack_into("<I", image, 0x100, 0x50000020)
    result = mmio_db.scan_raw_mmio(bytes(image))
    assert result and result["family"] == "unknown-cortex-m", result
    assert result["profile_defined"] is False, result
    assert result["base_source"] == "vector_alias", result
    assert result["hits"] and result["hits"][0]["svd_defined"] is False, result
    print("UNKNOWN RAW MMIO: PASS")


if __name__ == "__main__":
    main()
