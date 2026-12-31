"""Regression checks for firmware plaintext cleanup at lifecycle shutdown."""

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import firmware


def main():
    with tempfile.TemporaryDirectory(prefix="ta-fw-clean-") as td:
        root = Path(td)
        os.environ["TAKEAPART_DATA_DIR"] = str(root / "data")
        out = firmware.firmware_output_dir()
        out.mkdir(parents=True, exist_ok=True)
        (out / "plain.txt").write_text("world", encoding="utf-8")
        nested = out / "bundle" / "etc"
        nested.mkdir(parents=True)
        (nested / "passwd").write_text("root:x", encoding="utf-8")
        outside = root / "outside.txt"
        outside.write_text("must survive", encoding="utf-8")
        # A link must be unlinked, never traversed during cleanup.
        link = out / "outside-link"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            link = None

        result = firmware.purge_firmware_outputs()
        assert result["removed"] >= 2, result
        assert not (out / "plain.txt").exists()
        assert not (out / "bundle").exists()
        assert outside.read_text(encoding="utf-8") == "must survive"
        if link is not None:
            assert not link.exists()

        # Explicit export workflows may retain results.
        (out / "keep.txt").write_text("keep", encoding="utf-8")
        kept = firmware.purge_firmware_outputs(keep=True)
        assert kept["kept"] is True
        assert (out / "keep.txt").exists()

    print("FW OUTPUT CLEANUP SMOKE: PASS")


if __name__ == "__main__":
    main()
