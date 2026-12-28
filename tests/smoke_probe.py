"""Run with python tests/smoke_probe.py. No probe hardware or flash writes."""
import tempfile
import threading
import time
from pathlib import Path
import socket
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from takeapart import probe
from takeapart.gdb_engine import GdbSession


def serve(port):
    # Minimal ARM GDB Remote Serial Protocol peer, no target code is executed.
    with socket.socket() as server:
        server.bind(("127.0.0.1", port))
        server.listen(1)
        print("listening", flush=True)
        conn, _ = server.accept()
        pc, count = 0x08000200, 0
        with conn, conn.makefile("rb") as stream:
            while True:
                c = stream.read(1)
                if not c:
                    return
                if c != b"$":
                    continue
                msg = bytearray()
                while (c := stream.read(1)) != b"#":
                    if not c:
                        return
                    msg.extend(c)
                stream.read(2)
                q = msg.decode("ascii")
                reply = ""
                if q.startswith("qSupported"):
                    reply = "PacketSize=1000"
                elif q.startswith("H") or q in ("D", "!"):
                    reply = "OK"
                elif q == "qC":
                    reply = "QC1"
                elif q == "qfThreadInfo":
                    reply = "m1"
                elif q == "qsThreadInfo":
                    reply = "l"
                elif q in ("?", "s"):
                    if q == "s":
                        pc += 2
                    reply = "S05"
                elif q == "g":
                    reply = struct.pack("<16I", *([0]*13), 0x20001000, 0xffffffff, pc).hex() + "00"*100 + "20000000"
                elif q.startswith("m"):
                    addr, n = (int(x, 16) for x in q[1:].split(","))
                    if addr == 0x40020010 and n == 4:
                        count += 1
                        reply = struct.pack("<I", count).hex()
                    else:
                        reply = "00"*n
                elif q.startswith("qRcmd,"):
                    cmd = bytes.fromhex(q[6:]).decode()
                    print(cmd, flush=True)
                    if cmd in ("reset halt", "reset"):
                        pc = 0x08000100
                    reply = "OK" if cmd in ("reset halt", "reset", "halt") else "E01"
                elif q == "k":
                    return
                conn.sendall(f"+${reply}#{sum(reply.encode())%256:02x}".encode())


real_arguments = probe.arguments


def fake_args(kind, target, adapter, port, speed):
    real_arguments(kind, target, adapter, port, speed)
    return [str(Path(__file__).resolve()), "--serve", str(port)]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def arm_elf(reset):
    """Tiny ELF32 with a Thumb Reset_Handler symbol and a single .text section."""
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    symbols = b"\0Reset_Handler\0"
    data = bytearray(52)
    data += b"\x00\xbf"*2
    data += bytes(16) + struct.pack("<IIIBBH", 1, reset | 1, 4, 0x12, 0, 1)
    data += symbols + names
    data += bytes(-len(data) % 4)
    struct.pack_into("<16sHHIIIIIHHHHHH", data, 0, b"\x7fELF\1\1\1", 2, 40, 1,
                     reset | 1, 0, len(data), 0x05000000, 52, 0, 0, 40, 5, 4)
    data += bytes(40)
    data += struct.pack("<10I", 1, 1, 6, reset, 52, 4, 0, 0, 2, 0)
    data += struct.pack("<10I", 7, 2, 0, 0, 56, 32, 3, 1, 4, 16)
    data += struct.pack("<10I", 15, 3, 0, 0, 88, len(symbols), 0, 0, 1, 0)
    data += struct.pack("<10I", 23, 3, 0, 0, 88 + len(symbols), len(names), 0, 0, 1, 0)
    return data


class ProbeTest(unittest.TestCase):
    def setUp(self):
        self.gdb, self.bridge = GdbSession(), probe.Probe()
        self.addCleanup(self.bridge.stop)
        self.addCleanup(self.gdb.stop_session)
        self.req = SimpleNamespace(kind="openocd", adapter="stlink", target="stm32f4x",
                                   port=free_port(), speed=1000, path="")

    def test_arguments(self):
        args = probe.arguments("openocd", "stm32f4x", "cmsis-dap", 3333, 1000)
        self.assertIn("target/stm32f4x.cfg", args)
        self.assertIn("transport select swd", args)
        self.assertIn("interface/stlink.cfg", probe.arguments("openocd", "stm32f4x", "stlink", 3333, 1000))
        self.assertIn("1000000", probe.arguments("pyocd", "stm32f407vg", "", 3333, 1000))
        self.assertIn("-localhostonly", probe.arguments("jlink", "STM32F407VG", "", 2331, 1000))
        for bad in ("../other", "-c", "bad;exit", "", "foo.cfg"):
            with self.assertRaises(ValueError):
                probe.arguments("openocd", bad, "stlink", 3333, 1000)
        for port, speed in ((0, 1000), (65536, 10), (3333, -1)):
            with self.assertRaises(ValueError):
                probe.arguments("pyocd", "cortex_m", "", port, speed)

    def test_suggestions(self):
        self.assertEqual(probe.suggestions([dict(comment="unknown")]), [])
        chips = probe.suggestions([dict(comment="STM32F407VGT6"), dict(profile={"family":"STM32F1"})])
        self.assertEqual(chips[0]["jlink"], "STM32F407VG")
        self.assertEqual(chips[1]["openocd"], "stm32f1x")
        self.assertFalse(chips[1]["jlink"])

    def test_server_exits(self):
        with patch.object(probe, "detect", return_value={"openocd":sys.executable}), patch.object(
                probe, "arguments", return_value=["-c", "print('USB unavailable')"]):
            with self.assertRaisesRegex(RuntimeError, "USB unavailable"):
                self.bridge.connect(self.gdb, "unused", self.req)
            self.assertIsNone(self.bridge.proc)
            self.assertFalse(self.bridge.remote)
            self.assertTrue(probe._port_free(self.req.port))

    def test_cancel_stalled_server(self):
        def cancel():
            while self.bridge.proc is None and not finished.wait(0.02):
                pass
            self.bridge.cancel()

        finished = threading.Event()
        self.addCleanup(finished.set)
        with patch.object(probe, "detect", return_value={"openocd":sys.executable}), patch.object(
                probe, "arguments", return_value=["-c", "import time;time.sleep(30)"]):
            start = time.monotonic()
            threading.Thread(target=cancel, daemon=True).start()
            with self.assertRaisesRegex(RuntimeError, "取消"):
                self.bridge.connect(self.gdb, "unused", self.req)
            self.assertLess(time.monotonic()-start, 6)
            self.assertIsNone(self.bridge.proc)
            self.assertFalse(self.bridge.cancel())

    def test_cancel_stalled_handshake(self):
        exe = ROOT / "vendor/gdb/multiarch/gdb-multiarch.exe"
        if not exe.exists():
            self.skipTest("requires bundled gdb-multiarch")
        peer = ("import socket,time; s=socket.socket(); "
                f"s.bind(('127.0.0.1',{self.req.port})); s.listen(); "
                "c,_=s.accept(); print('accepted',flush=True); time.sleep(30)")
        def cancel():
            deadline = time.monotonic()+8
            while time.monotonic() < deadline:
                if "accepted" in self.bridge.log:
                    self.bridge.cancel()
                    return
                time.sleep(0.02)
        with patch.object(probe, "detect", return_value={"openocd":sys.executable}), patch.object(
                probe, "arguments", return_value=["-c", peer]):
            start = time.monotonic()
            threading.Thread(target=cancel, daemon=True).start()
            with self.assertRaisesRegex(RuntimeError, "取消"):
                self.bridge.connect(self.gdb, str(exe), self.req)
            self.assertIn("accepted", self.bridge.log)
            self.assertLess(time.monotonic()-start, 10)
            self.assertFalse(self.gdb.active)
            self.assertIsNone(self.bridge.proc)

    def test_rollback(self):
        with patch.object(probe, "detect", return_value={"openocd":sys.executable}), patch.object(probe, "arguments", fake_args):
            with self.assertRaisesRegex(RuntimeError, "GDB"):
                self.bridge.connect(self.gdb, "missing-probe-gdb.exe", self.req)
            self.assertIsNone(self.bridge.proc)
            self.assertFalse(self.gdb.active)
            self.assertTrue(probe._port_free(self.req.port))

    def test_symbols(self):
        exe = ROOT / "vendor/gdb/multiarch/gdb-multiarch.exe"
        if not exe.exists():
            self.skipTest("requires bundled gdb-multiarch")
        with tempfile.TemporaryDirectory() as tmp, patch.object(probe, "detect", return_value={"openocd":sys.executable}), patch.object(probe, "arguments", fake_args):
            for addr, expected in [(0x08000100, "已停在 Reset_Handler"), (0x08000300, "不同")]:
                elf = Path(tmp) / "board.elf"
                elf.write_bytes(arm_elf(addr))
                self.req.path = str(elf)
                snap = self.bridge.connect(self.gdb, str(exe), self.req)
                self.assertIn(expected, snap["probe_entry"])
                self.gdb.stop_session()
                self.bridge.stop()

    def test_peer_crash(self):
        exe = ROOT / "vendor/gdb/multiarch/gdb-multiarch.exe"
        if not exe.exists():
            self.skipTest("requires bundled gdb-multiarch")
        with patch.object(probe, "detect", return_value={"openocd":sys.executable}), patch.object(
                probe, "arguments", fake_args):
            for peer in ("server", "gdb"):
                self.bridge.connect(self.gdb, str(exe), self.req)
                server, debugger = self.bridge.proc, self.gdb.proc
                (server if peer == "server" else debugger).kill()
                deadline = time.monotonic() + 7
                while self.bridge.proc and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertIsNone(self.bridge.proc)
                self.assertIsNotNone(debugger.poll())
                self.assertIsNotNone(server.poll())
                self.assertFalse(self.gdb.active)
                self.assertTrue(self.bridge.fault)
                self.assertNotIn(server, probe.lifecycle._tracked)

    def test_remote(self):
        exe = ROOT / "vendor/gdb/multiarch/gdb-multiarch.exe"
        if not exe.exists():
            self.skipTest("requires bundled gdb-multiarch")
        with patch.object(probe, "detect", return_value={"openocd":sys.executable}), patch.object(probe, "arguments", fake_args):
            snap = self.bridge.connect(self.gdb, str(exe), self.req)
            self.assertEqual(snap.get("pc"), 0x08000100, (snap["console"][-12:],snap.get("regs",[])[:18]))
            self.assertIsNone(snap["pid"])
            self.assertIn("-nx", self.gdb.proc.args)
            self.assertIn("set auto-load off", self.gdb.proc.args)
            self.assertEqual(self.gdb.mem_read("0x40020010",4)["hex"], "01000000")
            self.assertEqual(self.gdb.mem_read("0x40020010",4)["hex"], "02000000")
            proc = self.bridge.proc
            with self.assertRaisesRegex(RuntimeError, "先结束"):
                self.bridge.connect(self.gdb, str(exe), self.req)
            self.assertIsNone(proc.poll())
            self.assertIn(proc, probe.lifecycle._tracked)
            self.gdb.stop_session()
            self.bridge.stop()
            self.assertIsNotNone(proc.poll())
            self.assertNotIn(proc, probe.lifecycle._tracked)
            self.assertTrue(probe._port_free(self.req.port))


if __name__ == "__main__":
    if "--serve" in sys.argv:
        serve(int(sys.argv[-1]))
    else:
        unittest.main()
