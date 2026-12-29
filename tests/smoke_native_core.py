"""Offline regression tests for the TakeApart-owned native triage loader."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import native_core


def main():
    raw = bytes.fromhex("e800000000c3") + b"\0/dev/light\0"
    for _ in range(5):
        result = native_core.analyze_image(raw, name="raw-test", arch="x86-64",
                                           base=0x1000, entry=0x1000)
        assert result["image"]["format"] == "raw"
        assert result["stats"]["functions"] >= 1
        assert result["stats"]["relations"] >= 1
        assert result["coverage"]["status"] == "complete"
        assert any(row["subsystem"] == "led" for row in result["hardware_hints"])

    malformed = native_core.analyze_image(b"\x7fELF\x02\x01" + b"x" * 20,
                                          name="malformed", arch="x86-64")
    assert malformed["image"]["valid"] is False
    assert malformed["stats"]["functions"] == 0

    sample = Path(__file__).resolve().parents[1] / "samples" / "keygenme.exe"
    if sample.is_file():
        result = native_core.analyze_path(sample, max_bytes=2 * 1024 * 1024,
                                          max_functions=16)
        assert result["image"]["format"] == "PE"
        assert result["image"]["arch"] == "x86-64"
        assert len(result["strings"]) <= native_core.MAX_STRINGS

    huge = native_core.analyze_image(b"A" * (native_core.MAX_IMAGE_BYTES + 1024),
                                     name="bounded", arch="x86-64")
    assert huge["image"]["truncated"] is True
    assert huge["coverage"]["status"] == "partial"
    print("NATIVE CORE SMOKE: PASS")


if __name__ == "__main__":
    main()
