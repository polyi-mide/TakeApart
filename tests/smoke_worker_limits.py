"""Regression checks for worker cancellation, bounded previews and file handling."""
import concurrent.futures
import io
import lzma
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from takeapart import firmware, hardware, hwaudit, hwthreat, modelfmt, native_core
from takeapart.static_engine import StaticBusy, StaticEngine


def fdt(body):
    names = b"reg\0"
    begin = 56
    size = begin + len(body) + len(names)
    return (struct.pack(">10I", 0xd00dfeed, size, begin, begin + len(body),
                        40, 17, 16, 0, len(names), len(body))
            + bytes(16) + body + names)


class Limits(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_cancel_export_while_peer_stays_open(self):
        engine = StaticEngine(self.root)
        engine.meta = {"path": "example"}
        engine._conn, peer = socket.socketpair()
        engine._file = engine._conn
        peer.settimeout(2)
        with patch.object(engine, "_ensure"), concurrent.futures.ThreadPoolExecutor(1) as pool, peer:
            task = pool.submit(engine.call, "decompile_all")
            self.assertIn(b"decompile_all", peer.recv(2048))
            self.assertTrue(engine.busy())
            self.assertEqual(engine.job_status()["operation"], "export_c")
            start = time.perf_counter()
            with self.assertRaises(StaticBusy):
                engine.start_open(__file__)
            engine.cancel_and_close()
            with self.assertRaises(StaticBusy):
                task.result(timeout=1)
            self.assertLess(time.perf_counter() - start, 1.5)
            self.assertFalse(engine.busy())
            self.assertIsNone(engine.meta)

    def test_worker_does_not_inherit_stdin(self):
        engine = StaticEngine(self.root)
        with patch("takeapart.static_engine.engine_ready", return_value=True), \
                patch("takeapart.static_engine.ascii_root", return_value=self.root), \
                patch.object(engine, "_env", return_value={}), \
                patch("takeapart.static_engine.subprocess.Popen", side_effect=OSError("stop")) as launch:
            with self.assertRaisesRegex(OSError, "stop"):
                engine._spawn()
            self.assertEqual(launch.call_args.kwargs["stdin"], subprocess.DEVNULL)
            self.assertIsNone(engine._listener)

    def test_export_target_changes(self):
        from takeapart import server
        engine = StaticEngine(self.root)
        target = self.root / "exports" / "example_decompiled.c"
        target.parent.mkdir()
        target.write_bytes(b"previous")
        for phase in ("closed", "reopened", "during_flush"):
            engine.meta = {"path": "example.elf"}

            def reply(*args):
                if phase != "during_flush":
                    engine.meta = None if phase == "closed" else dict(engine.meta)
                return {"items": []}

            def flush(fd):
                engine.meta = None

            with self.subTest(phase=phase), patch.object(server, "DATA", self.root), \
                    patch.object(server, "static", engine), patch.object(engine, "call", reply), \
                    patch.object(server.os, "fsync", flush):
                with self.assertRaises(server.HTTPException) as caught:
                    server.static_export_c()
                self.assertEqual(caught.exception.status_code, 409)
                self.assertEqual(target.read_bytes(), b"previous")
                self.assertFalse(list(target.parent.glob("*.part")))

    def test_export_counts_written_blocks(self):
        from takeapart import server
        engine = StaticEngine(self.root)
        engine.meta = {"path": "example.elf"}
        rows = [{"source": source, "ea": i, "text": "字" * 200}
                for i, source in enumerate(("decompiler", "pseudo", "pseudo"))]
        reply = {"items": rows, "count": 3, "fallback": 2, "decompiler": True}
        with patch.object(server, "DATA", self.root), patch.object(server, "static", engine), \
                patch.object(engine, "call", return_value=reply):
            for limit, count in ((1200, 1), (2000, 2), (3000, 3), (1200, 1)):
                with self.subTest(limit=limit), patch.object(server, "MAX_EXPORT_TEXT_BYTES", limit):
                    result = server.static_export_c()
                    raw = Path(result["path"]).read_bytes()
                    self.assertLessEqual(len(raw), limit)
                    self.assertEqual(len(raw), result["size"])
                    self.assertEqual(raw.count(b"// 0x"), count)
                    self.assertEqual(result["count"], count)
                    self.assertEqual(result["fallback"], count - 1)
                    self.assertEqual(result["truncated"], count < 3)
                    self.assertIn(f"导出 {count} 个", raw.decode())
                    self.assertEqual("已达上限" in raw.decode(), count < 3)

    def test_dtb_alignment_and_limits(self):
        path = self.root / "board.dtb"
        node = struct.pack(">I", 1) + b"a\xffb\0"
        end = struct.pack(">II", 2, 9)
        path.write_bytes(fdt(node + end))
        self.assertIn("};", firmware.dtb_text(path)["text"])
        path.write_bytes(fdt(node * 65 + end))
        with self.assertRaisesRegex(RuntimeError, "深度"):
            firmware.dtb_text(path)
        prop = struct.pack(">III", 3, 512, 0)
        path.write_bytes(fdt(node + prop + end))
        with self.assertRaisesRegex(RuntimeError, "属性越界"):
            firmware.dtb_text(path)
        path.write_bytes(fdt(node + (prop + bytes(512)) * 4100 + end))
        text = firmware.dtb_text(path)["text"]
        self.assertLess(len(text), 2 << 20)
        self.assertIn("512 字节", text)
        self.assertIn("输出已截断", text)

    def test_ratio_failure_leaves_no_output(self):
        dst = self.root / "out"
        data = lzma.compress(bytes(128 << 10), preset=0)
        with patch.object(firmware, "STREAM_RATIO_GRACE", 1024), \
                patch.object(firmware, "MAX_ARCHIVE_RATIO", 50):
            with self.assertRaisesRegex(RuntimeError, "膨胀比"):
                firmware._stream_decompress("xz", io.BytesIO(data), dst, "")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_pcb_without_outline(self):
        hw = hardware.HardwareEngine(self.root)
        ole = Mock()
        ole.exists.return_value = False
        tracks = [dict(x1=1, y1=7, x2=5, y2=2, layer=1)]
        with patch.object(hw, "_pcb_tracks", return_value=tracks):
            board = hw._load_pcb("empty.PcbDoc", ole)
        self.assertEqual(board["outline"], [(1, 2), (5, 2), (5, 7), (1, 7)])
        self.assertTrue(any("包围盒" in msg for msg in board["warnings"]))

    def test_invalid_components(self):
        for analyze in (hwaudit.audit_schematic, hwthreat.analyze_threats):
            model = {"components": [None, 1, [], {"designator": "U1"}]}
            self.assertIsInstance(analyze(model), dict)

    def test_hex_length(self):
        for size in (-1, 0, 65537):
            with self.assertRaises(ValueError):
                modelfmt.read_hex(__file__, 0, size)

    def test_pe_header(self):
        for magic, machine, bits in [(0x10b, 0x14c, 32), (0x20b, 0x8664, 64)]:
            data = bytearray(512)
            data[:2] = b"MZ"
            struct.pack_into("<I", data, 60, 128)
            struct.pack_into("<4sH14xH2xH", data, 128, b"PE\0\0", machine, 224, magic)
            struct.pack_into("<I", data, 152 + 16, 0x1000)
            struct.pack_into("<I", data, 152 + (28 if bits == 32 else 24), 0x400000)
            head = native_core.native_header(bytes(data), base=8)
            self.assertTrue(head["valid"])
            self.assertEqual(head["bits"], bits)
            self.assertEqual(head["runtime_entry"], 0x401008)


if __name__ == "__main__":
    unittest.main()
