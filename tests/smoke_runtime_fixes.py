"""Regression coverage for static worker responsiveness and debugger isolation."""
import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from takeapart import gdb_engine, lifecycle, runtime_paths
from takeapart.static_engine import StaticEngine


class WorkerTests(unittest.TestCase):
    def test_windows_local_elf_run_is_rejected_before_gdb_error_193(self):
        if os.name != "nt":
            self.skipTest("Windows-only local inferior guard")
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "linux-elf"
            target.write_bytes(b"\x7fELF" + bytes(128))
            session = gdb_engine.GdbSession()
            session.active = True
            session.remote = ""
            session.exited = False
            session.stopped = True
            session.running = False
            session._ascii_path = str(target)
            session.proc = types.SimpleNamespace(poll=lambda: None)
            try:
                with self.assertRaisesRegex(RuntimeError, "Windows 无法直接运行 ELF"):
                    session.run(stop_at_main=False)
            finally:
                session.proc = None

    def test_configured_job_memory_limit_is_bounded(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(lifecycle.configured_job_memory_limit(), 0)
        with patch.dict(os.environ, {"TAKEAPART_JOB_MEMORY_LIMIT_MB": "512"}, clear=True):
            self.assertEqual(lifecycle.configured_job_memory_limit(), 512 * 1024 * 1024)
        for value in ("bad", "0", "255", "65537", "-1", "1e3"):
            with self.subTest(value=value), patch.dict(
                    os.environ, {"TAKEAPART_JOB_MEMORY_LIMIT_MB": value}, clear=True):
                self.assertEqual(lifecycle.configured_job_memory_limit(), 0)

    def test_stale_temp_cleanup_accepts_underscore_random_suffix(self):
        # tempfile's random-name alphabet includes ``_``.  This filename shape
        # used to evade the cleanup regex and survive a force-killed session.
        with tempfile.TemporaryDirectory() as folder:
            stale = Path(folder) / "takeapart_out_999999_deadbeef_abc_.txt"
            stale.write_bytes(b"")
            with patch("takeapart.lifecycle.tempfile.gettempdir", return_value=folder), \
                    patch("takeapart.lifecycle.is_pid_alive", return_value=False):
                lifecycle.cleanup_stale_temp()
            self.assertFalse(stale.exists())

    def test_cleanup_only_dead_aliases(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(
                runtime_paths, "runtime_dir", return_value=Path(folder)):
            target = Path(folder) / ".临时"
            target.mkdir()
            ordinary = Path(folder) / ("dir-" + "a" * 24)
            ordinary.mkdir()
            alias = runtime_paths.directory_alias(target)
            self.assertEqual(runtime_paths.cleanup_dead_aliases(), 0)
            self.assertTrue(alias.samefile(target))
            target.rmdir()
            self.assertEqual(runtime_paths.cleanup_dead_aliases(), 1)
            self.assertFalse(os.path.lexists(alias))
            self.assertTrue(ordinary.is_dir())

    def test_progress_and_timeout(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = StaticEngine(Path(folder))
            engine.job = dict(state="running", started=time.time())
            engine._conn, peer = socket.socketpair()
            engine._file = engine._conn.makefile("rwb")
            with peer, patch.object(engine, "_ensure"), concurrent.futures.ThreadPoolExecutor(2) as pool:
                peer.settimeout(2)
                pending = pool.submit(engine.request, "ping", timeout=0.8)
                self.assertIn(b"ping", peer.recv(1024))
                start = time.monotonic()
                result = pool.submit(engine.job_status).result(timeout=0.4)
                print(f"status latency {(time.monotonic()-start)*1000:.2f} ms")
                self.assertEqual(result["state"], "running")
                self.assertFalse(pending.done())
                with self.assertRaisesRegex(RuntimeError, "超时"):
                    pending.result(timeout=2)
                self.assertIsNone(engine._conn)
                self.assertIsNone(engine._file)

    def test_late_reply_within_one_windows_clock_tick(self):
        # Older Windows Python builds can report the same monotonic() value
        # for 15.6 ms. The reply takes 3 ms, beyond a 1 ms budget.
        with tempfile.TemporaryDirectory() as folder:
            engine = StaticEngine(Path(folder))
            engine._conn, peer = socket.socketpair()
            engine._file = engine._conn.makefile("rwb")
            read = engine._file.read1
            def delayed_read(size):
                reply = read(size)
                time.sleep(.003)
                return reply
            with peer, patch.object(engine, "_ensure"), patch.object(
                    engine._file, "read1", delayed_read), patch(
                    "takeapart.static_engine.time.monotonic", return_value=123.0):
                peer.sendall(json.dumps(dict(id=engine._next_id, ok=True)).encode() + b"\n")
                try:
                    with self.assertRaisesRegex(RuntimeError, "超时"):
                        engine.request("ping", timeout=.001)
                    self.assertIsNone(engine._conn)
                finally:
                    engine._kill()

    def test_partial_reply_deadline_invalidates_loaded_job(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = StaticEngine(Path(folder))
            engine.meta = {"path": "old.exe"}
            engine.file_path = "old.exe"
            engine.job = dict(state="done", meta=engine.meta)
            engine._conn, peer = socket.socketpair()
            engine._file = engine._conn.makefile("rwb")
            def trickle():
                peer.settimeout(2)
                request = json.loads(peer.recv(4096))
                try:
                    for _ in range(8):
                        peer.sendall(b" ")
                        time.sleep(.06)
                    peer.sendall(json.dumps(dict(id=request["id"], ok=True)).encode() + b"\n")
                except OSError:
                    pass
            with peer, patch.object(engine, "_ensure"), concurrent.futures.ThreadPoolExecutor(1) as pool:
                sender = pool.submit(trickle)
                start = time.perf_counter()
                with self.assertRaisesRegex(RuntimeError, "超时"):
                    engine.request("ping", timeout=.15)
                elapsed = time.perf_counter() - start
                print(f"partial reply timeout {elapsed*1000:.1f} ms")
                self.assertLess(elapsed, .4)
                sender.result(timeout=2)
                self.assertIsNone(engine._conn)
                self.assertIsNone(engine.meta)
                self.assertIsNone(engine.file_path)
                job = engine.job_status()
                self.assertEqual(job["state"], "error")
                self.assertIsNone(job["meta"])
                self.assertIn("超时", job["error"])

    def test_open_shares_deadline_with_jvm_init(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = StaticEngine(Path(folder))
            engine._conn, peer = socket.socketpair()
            engine._file = engine._conn.makefile("rwb")
            def reply():
                with peer.makefile("rb") as stream:
                    for cmd in ("init_jvm", "open"):
                        msg = json.loads(stream.readline())
                        self.assertEqual(msg["cmd"], cmd)
                        time.sleep(.18)
                        try:
                            peer.sendall(json.dumps(dict(id=msg["id"], ok=True)).encode() + b"\n")
                        except OSError:
                            return
            peer.settimeout(2)
            with peer, patch.object(engine, "_ensure"), concurrent.futures.ThreadPoolExecutor(1) as pool:
                sender = pool.submit(reply)
                with self.assertRaisesRegex(RuntimeError, "open 超时"):
                    engine.request("open", timeout=.3)
                sender.result(timeout=2)
                self.assertIsNone(engine._conn)

    def test_startup_dead_worker(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = StaticEngine(Path(folder))
            with patch("takeapart.static_engine.engine_ready", return_value=True), patch(
                    "takeapart.static_engine.ascii_root", return_value=Path(folder)), patch(
                    "takeapart.static_engine.WORKER", Path(folder)/"absent.py"):
                start = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, "提前退出"):
                    engine._spawn()
                self.assertLess(time.monotonic()-start, 5)
                self.assertFalse(engine.alive())
                self.assertIsNone(engine._listener)

    @unittest.skipUnless(os.name == "nt", "Windows path handling")
    def test_dotted_install_and_unwritable_profile(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / ".private" / "测试 (a&b)"
            root.mkdir(parents=True)
            bad = root / "not-a-directory"
            bad.touch()
            with patch.dict(os.environ, {"LOCALAPPDATA":str(bad), "APPDATA":str(bad)}):
                alias = runtime_paths.directory_alias(root)
                try:
                    self.assertTrue(runtime_paths.compatible(alias))
                    self.assertTrue(alias.samefile(root))
                    engine = StaticEngine(root)
                    env = engine._env(ROOT)
                    self.assertTrue(runtime_paths.compatible(env["TAKEAPART_DATA_DIR"]))
                    self.assertTrue(Path(env["TAKEAPART_DATA_DIR"]).samefile(root))
                    self.assertNotEqual(env["APPDATA"], str(bad))
                    self.assertEqual(os.environ["APPDATA"], str(bad))
                    self.assertTrue(Path(env["APPDATA"]).is_dir())
                    if (ROOT/"vendor/jdk/bin/java.exe").exists():
                        self.assertEqual(Path(env["PATH"].split(os.pathsep)[0]), ROOT/"vendor/jdk/bin")
                finally:
                    if alias != root:
                        alias.rmdir()


class DebuggerTests(unittest.TestCase):
    def test_stripped_step_retries_only_missing_bounds(self):
        for mode, expected in (("in", "-exec-step-instruction"), ("over", "-exec-next-instruction")):
            session = gdb_engine.GdbSession()
            session.stopped, session.exited = True, False
            with patch.object(session, "_require"), patch.object(session, "send", side_effect=[
                    RuntimeError("Cannot find bounds of current function"), {}]) as send:
                self.assertTrue(session.step(mode)["instruction"])
                self.assertEqual(send.call_args.args[0], expected)
            session.stopped = True
            with patch.object(session, "_require"), patch.object(session, "send", side_effect=RuntimeError("lost")) as send:
                with self.assertRaisesRegex(RuntimeError, "lost"):
                    session.step(mode)
                self.assertEqual(send.call_count, 1)
        # Explicit instruction stepping modes and stripped step-out guidance.
        for mode, expected in (("stepi", "-exec-step-instruction"), ("nexti", "-exec-next-instruction")):
            session = gdb_engine.GdbSession()
            session.stopped, session.exited = True, False
            with patch.object(session, "_require"), patch.object(session, "send", return_value={}) as send:
                res = session.step(mode)
                self.assertTrue(res["instruction"])
                self.assertEqual(send.call_args.args[0], expected)
        session = gdb_engine.GdbSession()
        session.stopped, session.exited = True, False
        with patch.object(session, "_require"), patch.object(
                session, "send", side_effect=RuntimeError('"finish" not meaningful in the outermost frame.')):
            with self.assertRaisesRegex(RuntimeError, "无法跳出函数"):
                session.step("out")

    def test_clear_remote_and_keep_omitted_setting(self):
        from takeapart import server
        path = str(ROOT/"samples/keygenme.exe")
        cfg = dict(remote="127.0.0.1:3333", gdb_cmd="gdb")
        with patch.object(server, "_load_settings", side_effect=cfg.copy), patch.object(
                server, "_save_settings", side_effect=cfg.update), patch.object(
                server, "_gdb_for_target", return_value="gdb") as choose, patch.object(
                server, "gdb") as debugger, patch.object(server, "_reset_delta"):
            debugger.active = False
            server.debug_load(server.LoadReq(path=path, arch="arm"))
            debugger.load.assert_called_with(path, cfg["remote"], "arm")
            server.post_settings(server.SettingsReq(last_path=path))
            self.assertEqual(cfg["remote"], "127.0.0.1:3333")
            for blank in ("", "  "):
                cfg["remote"] = "127.0.0.1:3333"
                server.debug_load(server.LoadReq(path=path, remote=blank, arch="x86"))
                choose.assert_called_with("gdb", "x86", "")
                debugger.load.assert_called_with(path, "", "x86")
                self.assertEqual(cfg["remote"], "")

    @unittest.skipUnless((ROOT/"vendor/gdb/gdb.exe").exists(), "Windows bundled GDB")
    def test_failed_reload_and_debugger_death(self):
        session = gdb_engine.GdbSession()
        cmd = str(ROOT/"vendor/gdb/gdb.exe")
        good = str(ROOT/"samples/keygenme.exe")
        with tempfile.TemporaryDirectory() as folder:
            broken = Path(folder)/"broken.exe"
            broken.write_bytes(b"not a program")
            try:
                session.start(cmd)
                session.load(good)
                old = session.proc
                with self.assertRaises(RuntimeError):
                    session.load(str(broken))
                self.assertIsNotNone(old.poll())
                self.assertFalse(session.snapshot()["active"])
                self.assertFalse(session.file_path or session._ascii_path or session.proc)
                with self.assertRaises(RuntimeError):
                    session.run()
                session.start(cmd)
                session.load(good)
                proc, reader = session.proc, session._reader
                proc.kill()
                proc.wait(timeout=3)
                reader.join(timeout=3)
                self.assertFalse(reader.is_alive())
                self.assertFalse(session.active)
                state = session.snapshot()
                for field in ("active", "running", "stopped", "file", "pid", "breakpoints"):
                    self.assertFalse(state[field], field)
                self.assertTrue(proc.stdout.closed)
                session.start(cmd)
                session.load(good)
                self.assertTrue(session.snapshot()["active"])
            finally:
                session.stop_session()

    def test_remote_pid_is_never_local(self):
        session = gdb_engine.GdbSession()
        event = '=thread-group-started,id="i1",pid="12345"'
        session.remote = "127.0.0.1:3333"
        session._ingest(event)
        self.assertIsNone(session.pid)
        with patch.object(lifecycle, "kill_pid_tree") as kill, patch.object(
                lifecycle, "is_pid_alive", return_value=True), patch.object(
                gdb_engine, "_win", side_effect=AssertionError("local API used")), patch.object(
                session, "_require"), patch.object(session, "send") as send:
            session.pid = 12345  # stale state must still never reach host operations
            session.running = True
            send.side_effect = lambda *a, **kw: session._ingest('*stopped,reason="signal-received"')
            session.interrupt()
            send.assert_called_once_with("-exec-interrupt", timeout=5)
            with self.assertRaisesRegex(RuntimeError, "远程"):
                session.attach_pid(12345)
            session.stop_session()
            session.pid = 12345
            session.force_shutdown()
            kill.assert_not_called()
        session.remote = ""
        session._ingest(event)
        self.assertEqual(session.pid, 12345)
        session.pid = None

    @unittest.skipUnless((ROOT/"vendor/gdb/multiarch/gdb-multiarch.exe").exists(), "bundled multiarch")
    def test_ordinary_remote_with_real_gdb(self):
        from smoke_probe import arm_elf, free_port
        session = gdb_engine.GdbSession()
        port = free_port()
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder)/"board.elf"
            target.write_bytes(arm_elf(0x08000100))
            peer = subprocess.Popen([sys.executable, str(ROOT/"tests/smoke_probe.py"), "--serve", str(port)],
                                    stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
            try:
                self.assertEqual(peer.stdout.readline().strip(), "listening")
                session.start(str(ROOT/"vendor/gdb/multiarch/gdb-multiarch.exe"))
                session.load(str(target), f"127.0.0.1:{port}", "arm")
                self.assertFalse(session._probe)
                self.assertEqual(session.snapshot(True)["pc"], 0x08000200)
                session._ingest('=thread-group-started,id="i1",pid="12345"')
                self.assertIsNone(session.pid)
                previous = session.proc
                session.load(str(target), arch="arm")
                self.assertIsNotNone(previous.poll())
                self.assertFalse(session.remote)
            finally:
                session.stop_session()
                if peer.poll() is None:
                    peer.terminate()
                peer.wait(timeout=5)
                peer.stdout.close()

    @unittest.skipUnless(os.name == "nt" and (ROOT/"vendor/gdb/gdb.exe").exists(), "Windows bundled GDB")
    def test_unicode_copy_switch_and_cleanup(self):
        session = gdb_engine.GdbSession()
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder) / "中文目录 & 空格"
            base.mkdir()
            files = [base/"程序一.exe", base/"程序二.exe"]
            for src, dst in zip(["keygenme.exe","sleepy.exe"], files):
                shutil.copyfile(ROOT/"samples"/src, dst)
            session.start(str(ROOT/"vendor/gdb/gdb.exe"))
            try:
                with patch.object(gdb_engine, "_win_short_path", side_effect=lambda p:p):
                    session.load(str(files[0]))
                    first = Path(session._ascii_temp)
                    self.assertEqual(first.read_bytes(), files[0].read_bytes())
                    session.load(str(files[1]))
                    second = Path(session._ascii_temp)
                    self.assertNotEqual(first, second)
                    self.assertFalse(first.exists())
                    self.assertEqual(second.read_bytes(), files[1].read_bytes())
                    session.run(stop_at_main=False)
                    time.sleep(0.7)
                    session.interrupt()
                    self.assertTrue(session.stopped)
            finally:
                session.stop_session()
            self.assertFalse(second.exists())
            self.assertTrue(all(f.exists() for f in files))

    def test_hwmap_peer_retention_and_correlate_route(self):
        from fastapi import HTTPException
        from takeapart import server
        dtsi_text = """
        / {
            soc {
                usb: usb@40005c00 { reg = <0x40005c00 0x400>; status = "disabled"; };
                can1: can@40006400 { reg = <0x40006400 0x400>; status = "okay"; };
            };
        };
        """
        svd_a = """<?xml version="1.0" encoding="utf-8"?>
        <device><name>TEST_A</name><peripherals>
          <peripheral><name>USB</name><baseAddress>0x40005C00</baseAddress></peripheral>
          <peripheral><name>CAN</name><baseAddress>0x40006400</baseAddress></peripheral>
        </peripherals></device>"""
        svd_b = """<?xml version="1.0" encoding="utf-8"?>
        <device><name>TEST_B</name><peripherals>
          <peripheral><name>USB</name><baseAddress>0x40005C00</baseAddress></peripheral>
        </peripherals></device>"""
        with tempfile.TemporaryDirectory(prefix="ta_hwmap_corr_") as td:
            p_dt = Path(td) / "chip.dtsi"
            p_sa = Path(td) / "a.svd"
            p_sb = Path(td) / "b.svd"
            p_dt.write_text(dtsi_text, encoding="utf-8")
            p_sa.write_text(svd_a, encoding="utf-8")
            p_sb.write_text(svd_b, encoding="utf-8")
            server.hwmap_close()
            try:
                # 1. Explicit read-only /api/hwmap/correlate does not mutate active state
                r0 = server.hwmap_correlate(server.HwMapCorrelateReq(path_a=str(p_dt), path_b=str(p_sa)))
                self.assertEqual(r0["matched"], 2)
                self.assertFalse(server.hwmap_state()["open"])

                # 2. Sequential load: dtsi -> svd_a -> svd_b retains dt_peer so second SVD still correlates
                r1 = server.hwmap_load(server.HwMapLoadReq(path=str(p_dt), apply_static=False))
                self.assertIsNone(r1["svd_dt"])
                r2 = server.hwmap_load(server.HwMapLoadReq(path=str(p_sa), apply_static=False))
                self.assertEqual(r2["svd_dt"]["matched"], 2)
                r3 = server.hwmap_load(server.HwMapLoadReq(path=str(p_sb), apply_static=False))
                self.assertEqual(r3["svd_dt"]["matched"], 1)
                self.assertEqual(len(r3["svd_dt"]["unmatched_dt"]), 1)

                # 3. Active-state /api/hwmap/correlate without paths uses retained peers
                r4 = server.hwmap_correlate(server.HwMapCorrelateReq())
                self.assertEqual(r4["matched"], 1)

                # 4. Close clears both data and lightweight peers
                server.hwmap_close()
                with self.assertRaises(HTTPException) as ctx:
                    server.hwmap_correlate(server.HwMapCorrelateReq())
                self.assertEqual(ctx.exception.status_code, 400)
            finally:
                server.hwmap_close()

    def test_gdb_shutdown_removes_attach_temp_after_gdb_exits(self):
        """Regression: Windows holds debuggee stdout handle until GDB exits."""
        with tempfile.TemporaryDirectory(prefix="ta_gdb_out_") as td:
            out_file = Path(td) / "takeapart_out_12345_test.txt"
            out_file.write_text("hello", encoding="utf-8")
            holder = {"fh": open(out_file, "rb")}
            released = {"done": False}

            class _FakeStdin:
                def write(self, _s): pass
                def flush(self): pass
                def close(self): pass

            class _FakeGdbProc:
                stdin = _FakeStdin()
                stdout = None
                stderr = None
                pid = 999999

                def poll(self):
                    return 0 if released["done"] else None

                def wait(self, timeout=None):
                    # Simulate Windows releasing the debuggee file handle only when GDB exits.
                    fh = holder.pop("fh", None)
                    if fh is not None:
                        fh.close()
                    released["done"] = True
                    return 0

            session = gdb_engine.GdbSession()
            session.proc = _FakeGdbProc()
            session.active = True
            session._attach = {
                "popen": None, "f_in": _FakeStdin(), "f_out": _FakeStdin(),
                "out": str(out_file), "tail_stop": False, "pos": 0, "buf": b"",
            }
            try:
                session._shutdown_locked()
            finally:
                fh = holder.pop("fh", None)
                if fh is not None:
                    fh.close()
            self.assertTrue(released["done"])
            self.assertFalse(out_file.exists(), "attach temp output file survived shutdown")
            self.assertEqual(session._pending_out_files, set())


if __name__ == "__main__":
    unittest.main()
