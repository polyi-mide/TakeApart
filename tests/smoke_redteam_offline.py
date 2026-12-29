"""Offline red-team corpus checks for malformed and resource-heavy inputs."""

import io
import random
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart import firmware, modelfmt


def main():
    rng = random.Random(0x7A6B)  # deterministic corpus seed
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for round_no in range(5):
            for i in range(40):
                raw = bytearray(rng.getrandbits(8) for _ in range(rng.randrange(0, 8192)))
                if i % 5 == 0:
                    raw[:4] = b"ELF\x00"
                path = root / f"sample_{round_no}_{i}.bin"
                path.write_bytes(raw)
                scan = firmware.scan_firmware(str(path))
                assert len(scan.get("hits") or []) <= firmware.MAX_HITS
                deep = firmware.deep_scan_firmware(str(path), 0, min(len(raw), 65536), 80)
                assert len(deep.get("hits") or []) <= 80
                probe = modelfmt.probe(path)
                assert int(probe.get("size") or 0) == len(raw)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../../escape.txt", b"x")
            zf.writestr("safe/../nested.txt", b"y")
            zf.writestr("safe/normal.txt", b"z")
        out = root / "zip-out"
        out.mkdir()
        files, total, _note, _truncated, _stop_reason = firmware._unpack_zip(buf.getvalue(), out)
        assert files == 3 and total == 3
        assert not (root / "escape.txt").exists()
        assert all(out in p.parents for p in out.rglob("*"))
    print("OFFLINE REDTEAM SMOKE: PASS rounds=5 random_inputs=200 archive_traversal=checked")


if __name__ == "__main__":
    main()
