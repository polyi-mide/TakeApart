"""Deterministic offline red-team mutation harness.

The corpus is synthetic and stays in a temporary directory.  Every mutation is
processed by a bounded parser call and records elapsed time, RSS, output size,
exception class and whether an archive attempted to escape its output root.
"""

from __future__ import annotations

import gc
import io
import json
import os
import random
import struct
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart import firmware, lifecycle, modelfmt, native_core


def _rss():
    try:
        return int(lifecycle.process_memory_bytes(os.getpid()))
    except Exception:
        return 0


def _corpus(root):
    rng = random.Random(0x5441)
    rows = []
    for i in range(24):
        size = rng.randrange(0, 32 * 1024)
        raw = bytearray(rng.getrandbits(8) for _ in range(size))
        if i % 4 == 0:
            raw[:4] = b"\x7fELF"
        if i % 4 == 1:
            raw[:2] = b"MZ"
        if i % 4 == 2:
            raw[:4] = b"RKAF"
            if len(raw) >= 140:
                struct.pack_into("<I", raw, 136, 0xFFFFFFFF)
        path = root / f"mut_{i:02d}.bin"
        path.write_bytes(raw)
        rows.append(path)
    for i, cut in enumerate((0, 1, 21, 64, 4096)):
        path = root / f"zip_truncated_{i}.zip"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("../../escape.txt", b"x" * 64)
            archive.writestr("safe/normal.bin", b"y" * 1024)
        path.write_bytes(buf.getvalue()[:cut])
        rows.append(path)
    return rows


def _run(path, out_root):
    started = time.perf_counter()
    before = _rss()
    row = {"name": path.name, "bytes": path.stat().st_size, "ok": False}
    try:
        scan = firmware.scan_firmware(str(path))
        deep = firmware.deep_scan_firmware(str(path), 0, min(path.stat().st_size, 256 * 1024), 32) if path.stat().st_size else {}
        native = native_core.analyze_path(str(path), max_bytes=min(path.stat().st_size, 256 * 1024), max_functions=32)
        probe = modelfmt.probe(path)
        row.update(scan_hits=len(scan.get("hits") or []), deep_hits=len(deep.get("hits") or []),
                   native_format=(native.get("image") or {}).get("format"), model_format=probe.get("format"))
        if path.name.startswith("zip_truncated"):
            out = out_root / path.stem
            out.mkdir(parents=True, exist_ok=True)
            before_paths = {item.resolve() for item in path.parent.rglob("*")
                            if item != out and out not in item.parents}
            try:
                firmware._unpack_zip(str(path), out, 0, path.stat().st_size)
            except Exception as exc:
                row["archive_rejected"] = type(exc).__name__
            escaped = [item for item in path.parent.rglob("*")
                       if item.resolve() not in before_paths and item != out and out not in item.parents]
            output_bytes = sum(item.stat().st_size for item in out.rglob("*")
                               if item.is_file())
            row["archive_output_bytes"] = output_bytes
            if escaped:
                raise AssertionError("archive output escaped output root")
        row["ok"] = True
    except AssertionError:
        # Assertions belong to this harness. In particular, the archive
        # escape check below must fail the test instead of being re-labelled
        # as a valid parser rejection.
        raise
    except (ValueError, OSError, EOFError, UnicodeError, struct.error,
            zipfile.BadZipFile) as exc:
        # These are expected rejection classes for malformed mutation input.
        # Keep them visible in the report while treating the bounded rejection
        # as a successful safety outcome. Unexpected exception classes are
        # deliberately allowed to fail the harness because they may indicate
        # a parser regression.
        row["ok"] = True
        row["rejected"] = type(exc).__name__
        row["error"] = str(exc)[:180]
    finally:
        gc.collect()
        after = _rss()
        row["rss_before"] = before
        row["rss_after"] = after
        row["rss_delta"] = after - before if before and after else 0
        row["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return row


def _regression_archive_escape_guard():
    """Prove that an archive output escape cannot be reported as a rejection."""
    with tempfile.TemporaryDirectory(prefix="takeapart_redteam_escape_") as td:
        root = Path(td)
        out = root / "out"
        out.mkdir()
        path = root / "zip_truncated_escape.zip"
        path.write_bytes(b"not a real archive")
        original = firmware._unpack_zip

        def write_outside(_path, _out, _offset, _size):
            (root / "escape.txt").write_bytes(b"escape")

        firmware._unpack_zip = write_outside
        try:
            try:
                _run(path, out)
            except AssertionError as exc:
                assert "escaped output root" in str(exc)
            else:
                raise AssertionError("archive escape was not rejected by the harness")
        finally:
            firmware._unpack_zip = original


def main():
    _regression_archive_escape_guard()
    with tempfile.TemporaryDirectory(prefix="takeapart_redteam_") as td:
        root = Path(td)
        out = root / "out"
        out.mkdir()
        rows = [_run(path, out) for path in _corpus(root)]
    assert all(row["ok"] for row in rows)
    assert max(row["elapsed_ms"] for row in rows) < 5000
    assert max(row["rss_delta"] for row in rows) < 128 * 1024 * 1024
    assert all("escaped" not in str(row.get("error") or "").lower() for row in rows)
    print(json.dumps({"cases": len(rows), "max_elapsed_ms": max(row["elapsed_ms"] for row in rows),
                      "max_rss_delta": max(row["rss_delta"] for row in rows),
                      "max_archive_output_bytes": max(row.get("archive_output_bytes", 0) for row in rows),
                      "rejected": sum(1 for row in rows if row.get("rejected")),
                      "archive_rejected": sum(1 for row in rows if row.get("archive_rejected"))},
                     ensure_ascii=False, allow_nan=False))
    print("REDTEAM MUTATION HARNESS: PASS")


if __name__ == "__main__":
    main()
