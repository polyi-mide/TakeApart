"""Offline red-team regression checks for input, process and output boundaries."""

import asyncio
import io
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi import HTTPException
from takeapart import agent, evidence_graph, gdb_engine, local_llm, modelfmt, server, svd_dtb


def main():
    print("[1] GDB MI injection and scalar grammar")
    for bad in ("0x10\n-exec-run", "1;2", "0x10\r"):
        try:
            gdb_engine._strict_address(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(bad)
    try:
        gdb_engine._mi_cstr('x\n-exec-run')
    except ValueError:
        pass
    else:
        raise AssertionError("MI newline was accepted")
    assert gdb_engine._strict_address("0x401000") == "0x401000"
    nested = "a=" + ("{a=" * 70) + "1" + ("}" * 70)
    assert gdb_engine._safe_parse_results(nested) == {}

    print("[2] external GDB attach never kills the attached process")
    class _Stdin:
        def write(self, value):
            return len(value)
        def flush(self):
            return None
        def close(self):
            return None
    class _Proc:
        stdin = _Stdin()
        stdout = None
        stderr = None
        def poll(self):
            return None
        def wait(self, timeout=None):
            return 0
    sess = gdb_engine.GdbSession()
    sess.proc, sess.pid, sess.active, sess.exited = _Proc(), 99123, True, False
    sess._owns_inferior = False
    sent = []
    sess.send = lambda cmd, timeout=0: sent.append(cmd) or {}
    killed = []
    old_kill = gdb_engine.lifecycle.kill_pid_tree
    gdb_engine.lifecycle.kill_pid_tree = lambda pid, timeout=0: killed.append(pid)
    try:
        sess.stop_session()
    finally:
        gdb_engine.lifecycle.kill_pid_tree = old_kill
    assert "-target-detach" in sent and not killed, (sent, killed)

    print("[3] MCP HTTP route rejects unapproved write tools")
    old_mcp = server.mcp
    class _Mcp:
        def __init__(self, read_only, trusted=False):
            self.read_only = read_only
            self.trusted = trusted
            self.called = False
        def tool_info(self, _server, _tool):
            return {"read_only": self.read_only, "trusted_read_only": self.trusted}
        def call(self, *_args):
            self.called = True
            return {"ok": True}
    try:
        fake = _Mcp(False)
        server.mcp = fake
        try:
            server.mcp_call(server.McpCallReq(server="x", tool="write"))
        except HTTPException as exc:
            assert exc.status_code == 400 and not fake.called
        else:
            raise AssertionError("write MCP call bypassed gate")
        fake = _Mcp(True, trusted=False)
        server.mcp = fake
        try:
            server.mcp_call(server.McpCallReq(server="x", tool="read"))
        except HTTPException as exc:
            assert exc.status_code == 400 and not fake.called
        else:
            raise AssertionError("remote readOnlyHint bypassed gate")
        fake = _Mcp(True, trusted=True)
        server.mcp = fake
        assert server.mcp_call(server.McpCallReq(server="x", tool="read")) == {"ok": True}
        assert fake.called
    finally:
        server.mcp = old_mcp

    print("[4] ZIP central-directory and model output bounds")
    with tempfile.TemporaryDirectory() as td:
        zpath = Path(td) / "many.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            for i in range(3):
                z.writestr(f"{i}.bin", b"x")
        try:
            local_llm._preflight_zip(zpath, 2)
        except RuntimeError:
            pass
        else:
            raise AssertionError("ZIP member cap was bypassed")
        pkl = Path(td) / "events.pkl"
        # Repeated NEWOBJ operations exercise the event-list cap without executing pickle.
        pkl.write_bytes(b"cfoo\nBar\nq\x00)\x81" * 700)
        with pkl.open("rb") as fp:
            audit = modelfmt._audit_pickle(fp, max_ops=10000)
        assert len(audit["events"]) <= modelfmt.MAX_EVENTS
        src = Path(td) / "model.bin"
        dst = Path(td) / "patched.bin"
        src.write_bytes(b"\x00" * 32)
        try:
            modelfmt.byte_patch(src, dst, [{"offset": 0, "hex": "00"}] * (modelfmt.MAX_BYTE_PATCHES + 1))
        except ValueError as exc:
            assert "条目" in str(exc)
        else:
            raise AssertionError("model patch item cap was bypassed")
        guarded = b"\x80\x05\x8e" + (17 * 1024 * 1024).to_bytes(8, "little")
        audit = modelfmt._audit_pickle(io.BytesIO(guarded))
        assert "16 MiB" in (audit.get("error") or ""), audit

    print("[5] patch, export and assistant request limits")
    assert server.MAX_STATIC_PATCH_BYTES == 1024 * 1024
    assert server.MAX_EXPORT_TEXT_BYTES == 16 * 1024 * 1024
    assert server.MAX_AGENT_BODY_BYTES <= 1024 * 1024
    for expr in ('$_shell("whoami")', 'python-interactive', 'system("whoami")',
                 'popen("whoami", "r")', 'execve("cmd.exe", 0, 0)',
                 '((int(*)(void))0x401000)()'):
        try:
            server.debug_eval(server.EvalReq(expr=expr))
        except HTTPException as exc:
            assert exc.status_code == 403
        else:
            raise AssertionError("host-side GDB command was accepted")
    try:
        server.debug_eval(server.EvalReq(expr="x" * 8193))
    except HTTPException as exc:
        assert exc.status_code == 413
    else:
        raise AssertionError("oversized debug expression was accepted")
    try:
        server.debug_mem_write(server.MemWriteReq(addr="0x0", data="00" * (server.MAX_MEM_WRITE_BYTES + 1)))
    except HTTPException as exc:
        assert exc.status_code == 413, exc.status_code
    else:
        raise AssertionError("oversized debug memory write was accepted")
    print("[5c] concurrent request body memory budget")
    class _Req:
        def __init__(self, body):
            self.url = SimpleNamespace(path="/api/test")
            self.method = "POST"
            self.headers = {"x-takeapart-token": "ok"}
            self._body = None
            self._stream_consumed = False
            self._messages = iter([{"type": "http.request", "body": body, "more_body": False}])
            async def receive():
                try:
                    return next(self._messages)
                except StopIteration:
                    return {"type": "http.disconnect"}
            self._receive = receive
    async def _body_budget_smoke():
        old_check = server.session_auth.check_token
        old_budget = server.MAX_API_INFLIGHT_BODY_BYTES
        server.session_auth.check_token = lambda _value: True
        server.MAX_API_INFLIGHT_BODY_BYTES = 20
        gate = asyncio.Event()
        async def hold(_request):
            await gate.wait()
            return SimpleNamespace(headers={})
        try:
            first = asyncio.create_task(server._no_store(_Req(b"123456"), hold))
            await asyncio.sleep(0)
            second = asyncio.create_task(server._no_store(_Req(b"abcdef"), hold))
            await asyncio.sleep(0.02)
            assert not first.done()
            assert second.done() and second.result().status_code == 429
            gate.set()
            await first
            assert server._BODY_BUDGET_USED == 0
        finally:
            server.session_auth.check_token = old_check
            server.MAX_API_INFLIGHT_BODY_BYTES = old_budget
    asyncio.run(_body_budget_smoke())
    print("[5b] debug target and attach error boundaries")
    with tempfile.TemporaryDirectory() as td:
        try:
            server._debug_load(server.LoadReq(path=td))
        except HTTPException as exc:
            assert exc.status_code == 404
        else:
            raise AssertionError("debug loader accepted a directory")
    try:
        server.debug_attach(server.AttachReq(pid=-1))
    except HTTPException as exc:
        assert exc.status_code in (400, 404)
    else:
        raise AssertionError("invalid attach PID was accepted")
    for fn, args in (
            (server.static_open, (server.OpenReq(path="\x00"),)),
            (server._debug_load, (server.LoadReq(path="\x00"),)),
            (server._require_file, ("\x00",)),
            (server._static_save_path, ("\x00",)),
            (server.fs_list, ("\x00",)),
    ):
        try:
            fn(*args)
        except HTTPException as exc:
            assert exc.status_code in (400, 404), (fn.__name__, exc.status_code)
        except Exception as exc:
            raise AssertionError((fn.__name__, type(exc).__name__)) from exc
        else:
            raise AssertionError(f"NUL path was accepted by {fn.__name__}")
    print("[5d] static open uses the validated canonical path")
    with tempfile.TemporaryDirectory() as td:
        sample = Path(td) / "quoted.bin"
        sample.write_bytes(b"TAKEAPART")
        try:
            server.static_open(server.OpenReq(path=str(sample)))
        except HTTPException as exc:
            assert exc.status_code == 400
        else:
            raise AssertionError("raw static target without architecture/base was accepted")
        seen = []
        old_start_open = server.static.start_open
        server.static.start_open = lambda path, *args: seen.append(path) or {"state": "running"}
        try:
            server.static_open(server.OpenReq(path=f'"{sample}"', proc="aarch64", base="0"))
        finally:
            server.static.start_open = old_start_open
        assert seen == [str(sample.resolve())], seen
        for route in (server.static_open, server.static_native_header):
            try:
                route(server.OpenReq(path=str(sample), proc="aarch64", base="0xZZ"))
            except HTTPException as exc:
                assert exc.status_code == 400, (route.__name__, exc.status_code)
            else:
                raise AssertionError(f"invalid base reached {route.__name__}")
        fw_seen = []
        old_scan = server.scan_firmware
        server.scan_firmware = lambda path: fw_seen.append(path) or {"ok": True}
        try:
            server.fw_scan(server.FwScanReq(path=f'"{sample}"'))
        finally:
            server.scan_firmware = old_scan
        assert fw_seen == [str(sample.resolve())], fw_seen
    try:
        server.static_xrefs(0x1000, dir="sideways")
    except HTTPException as exc:
        assert exc.status_code == 400
    else:
        raise AssertionError("invalid xrefs direction was accepted")
    for route, args in (
            (server.static_disasm, (-1,)),
            (server.static_decompile, (-1,)),
            (server.static_pseudo, (-1,)),
            (server.static_xrefs, (-1,)),
            (server.static_hex, (-1,)),
            (server.static_rel, (-1,)),
            (server.static_rename, (server.RenameReq(ea=-1, name="x"),)),
            (server.static_comment, (server.CommentReq(ea=2**64, text="x"),)),
    ):
        try:
            route(*args)
        except HTTPException as exc:
            assert exc.status_code == 400, (route.__name__, exc.status_code)
        else:
            raise AssertionError(f"invalid static EA reached {route.__name__}")
    for malformed in ("0x1000garbage", "123xyz"):
        try:
            server._parse_addr(malformed)
        except ValueError:
            pass
        else:
            raise AssertionError(f"malformed address accepted: {malformed}")

    print("[6] padded SVD DTD is rejected")
    with tempfile.TemporaryDirectory() as td:
        svd = Path(td) / "padded.svd"
        svd.write_bytes(b" " * 70000 + b"<!DOCTYPE device [<!ENTITY x 'x'>]><device/>")
        try:
            svd_dtb._parse_svd(svd)
        except ValueError as exc:
            assert "DTD/ENTITY" in str(exc)
        else:
            raise AssertionError("padded SVD entity declaration bypassed guard")
    print("[7] assistant stdin path is subject to authorization")
    paths = list(agent.AgentManager._path_params(
        {"params": {"stdin": {"type": "string"}}}, {"stdin": "C:/outside/input.bin"}))
    assert paths == ["C:/outside/input.bin"], paths
    print("[7b] assistant CFG target address boundary")
    class _StaticLookup:
        meta = {"path": "sample.bin"}
        @staticmethod
        def call(_command, _args=None):
            return {"ea": 0x1000}
    manager = object.__new__(agent.AgentManager)
    manager.static = _StaticLookup()
    assert manager._target_ea({"target": "0xFFFFFFFFFFFFFFFF"}) == (1 << 64) - 1
    for malformed in ("-1", "0x10000000000000000", "0xZZ"):
        try:
            manager._target_ea({"target": malformed})
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"malformed assistant address accepted: {malformed}")
    class _StaticCfg:
        meta = {"path": "board.bin", "proc": "ARM", "bits": 64}
        @staticmethod
        def call(command, _args=None):
            if command == "disasm":
                return {"start": 0x1000, "name": "entry", "end": 0x1007}
            if command == "hex":
                return {"hex": "0000001400035fd6"}
            raise AssertionError(command)
    manager.static = _StaticCfg()
    cfg = manager.tool_cfg({"target": "0x1000", "max_bytes": 64})
    assert cfg["arch"] == "arm64" and cfg["instructions"][0]["mnemonic"] == "b", cfg
    print("[8] evidence IDs distinguish same-named sources")
    left = evidence_graph._node_id("firmware", r"C:\a\rootfs.img", "rootfs")
    right = evidence_graph._node_id("firmware", r"C:\b\rootfs.img", "rootfs")
    assert left != right, (left, right)
    assert left == evidence_graph._node_id("firmware", r"C:\a\.\rootfs.img", "rootfs")
    hostile_confidence = evidence_graph.build({
        "chains": [{"id": "nan", "hops": [{
            "layer": "firmware", "label": "sample", "confidence": float("nan")
        }]}],
        "findings": [],
    })
    assert all(0 <= node["confidence"] <= 1 for node in hostile_confidence["nodes"])
    assert json.dumps(hostile_confidence, allow_nan=False)
    hostile_extra = evidence_graph.build({
        "chains": [{"id": "extra", "hops": [{
            "layer": "firmware", "label": "sample",
            "size": "x" * 100_000, "offset": 1 << 200,
        }]}],
        "findings": [],
    })
    extra_node = hostile_extra["nodes"][0]
    assert len(extra_node.get("size") or "") <= 1024
    assert -(1 << 64) <= extra_node.get("offset", 0) <= (1 << 64) - 1
    assert json.dumps(hostile_extra, allow_nan=False)
    print("[9] evidence graph indexes hardware -> DT -> MMIO -> function anchors")
    synthetic = {
        "stages": {
            "hardware": {"present": True, "path": r"C:\board\main.kicad_pcb",
                         "pin_map": [{"peripheral": "UART2", "nets": ["UART2_TX"]}]},
            "hwmap": {"present": True, "path": r"C:\board\rk3588.dts",
                      "peripherals": [{"name": "UART2", "node": "/serial@feb50000",
                                       "base": "0xfeb50000"}],
                      "correlation_items": [{"components": ["J8"], "nets": ["UART2_TX"],
                                             "dt_side": "UART2 @ 0xfeb50000", "board_side": "J8"}]},
            "firmware": {"present": True, "static_path": r"C:\fw\edge.elf",
                         "mmio_items": [{"register": "UART2_THR", "mmio_hex": "0xfeb50000",
                                         "functions": [{"name": "uart_putc", "ea": 0x200000}]}]},
            "models": {"present": False, "items": []},
        },
        "chains": [], "findings": [],
    }
    graph = evidence_graph.build(synthetic)
    labels = {n.get("label") for n in graph["nodes"]}
    assert any("UART2" in str(x) for x in labels), labels
    assert any("uart_putc" in str(x) for x in labels), labels
    relations = {e.get("relation") for e in graph["edges"]}
    assert {"maps_to", "mmio_xref"}.issubset(relations), relations
    again = evidence_graph.build(synthetic)
    assert [n["evidence_id"] for n in graph["nodes"]] == [n["evidence_id"] for n in again["nodes"]]
    print("[10] static reverse route reuses bounded dossier builder")
    old_static = server.static
    class _Static:
        meta = {"path": r"C:\fw\edge.elf", "entry": 0x1000}
        def call(self, cmd, args=None):
            if cmd == "functions":
                return {"functions": [
                    {"ea": 0x1000, "end": 0x1010, "name": "main"},
                    {"ea": 0x1100, "end": 0x1110, "name": "uart_putc"},
                ]}
            if cmd == "func_rel":
                return {"func": {"ea": int(args["ea"]), "name": "main" if int(args["ea"]) == 0x1000 else "uart_putc"},
                        "callees": ([0x1100]
                                    if int(args["ea"]) == 0x1000 else []), "callers": []}
            raise AssertionError(cmd)
    server.static = _Static()
    try:
        routed = server.static_reverse(ea=0x1000, depth=2, max_nodes=8, max_edges=16)
    finally:
        server.static = old_static
    assert routed["stats"]["edges"] == 1, routed
    assert routed["query"]["root_ea"] == "0x1000", routed["query"]
    class _MalformedFunctions:
        meta = {"path": r"C:\fw\edge.elf", "entry": 0x1000}
        @staticmethod
        def call(cmd, args=None):
            if cmd == "functions":
                return []
            return {"callees": []}
    server.static = _MalformedFunctions()
    try:
        server.static_reverse(ea=0x1000, depth=1, max_nodes=8, max_edges=16)
    except HTTPException as exc:
        assert exc.status_code == 502
    else:
        raise AssertionError("malformed static function response was accepted")
    class _MalformedProvider:
        meta = {"path": r"C:\fw\edge.elf", "entry": 0x1000}
        @staticmethod
        def busy():
            return False
        @staticmethod
        def call(cmd, args=None):
            if cmd == "functions":
                return {"functions": [{"ea": 0x1000, "name": "main"}]}
            if cmd == "func_rel":
                return {"callees": 17}
            if cmd == "decompile_all":
                return {"items": [{"ea": "bad", "name": "x", "text": "ok"}]}
            raise AssertionError(cmd)
    server.static = _MalformedProvider()
    try:
        assert server.static_reverse(ea=0x1000, depth=1, max_nodes=4, max_edges=4)["stats"]["nodes"] >= 1
        exported = server.static_export_c(max=8)
        assert exported["count"] == 1 and exported["size"] > 0, exported
    finally:
        server.static = old_static
    server.static = old_static
    try:
        server.static_reverse(ea=1 << 80, depth=1, max_nodes=8, max_edges=16)
    except HTTPException as exc:
        assert exc.status_code == 400
    else:
        raise AssertionError("invalid static reverse root fell back to entry")
    print("REDTEAM BOUNDARY SMOKE: PASS")


if __name__ == "__main__":
    main()

