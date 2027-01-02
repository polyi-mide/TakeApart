"""内存/资源回归冒烟：

1) 进程内对象上限：会话消息、工具结果缓存、事件流、GDB 迟到响应、关闭目标后的缓存；
2) 自起服务做 HTTP 轮询浸泡，确认长时间使用后 RSS 不会持续增长。

服务浸泡只在本机 Windows 上测 RSS（其它平台自动跳过）；接口全部选不依赖 Ghidra/GDB 的路径。
"""

import ctypes
import ctypes.wintypes as wintypes
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import types
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from takeapart.agent import (MAX_HISTORY_MSGS, TOOL_CACHE_CHARS, TOOL_CACHE_ENTRY_CHARS,
                             TOOL_CACHE_MAX, AgentManager)
from takeapart.gdb_engine import GdbSession

ROOT = BASE
PY = ROOT / "vendor" / "python" / "python.exe"
if not PY.exists():
    PY = Path(sys.executable)  # CI 没有 vendor/，用当前 Python
TOKEN_FILE = ROOT / "data" / "session.token"
SAMPLE = ROOT / "samples" / "keygenme.exe"


# ----------------------------- 1. 进程内上限 -----------------------------
def _agent(td):
    static = types.SimpleNamespace(meta=None, rev=0)
    gdb = types.SimpleNamespace(active=False)
    return AgentManager(td, Path(td) / "settings.json", static, gdb, {"value": None})


def test_agent_history(td):
    agent = _agent(td)
    for i in range(200):
        agent.msgs.append({"role": "user", "content": f"问题 {i}"})
        agent.msgs.append({"role": "assistant", "content": "",
                           "tool_calls": [{"id": f"c{i}", "type": "function",
                                           "function": {"name": "recon", "arguments": "{}"}}]})
        agent.msgs.append({"role": "tool", "tool_call_id": f"c{i}", "name": "recon",
                           "content": "x" * 100})
        agent.msgs.append({"role": "assistant", "content": "完成"})
    agent._trim_msgs_locked()
    assert len(agent.msgs) <= MAX_HISTORY_MSGS, len(agent.msgs)
    assert agent.msgs[0]["role"] == "user", agent.msgs[0]["role"]
    # 不能留下没有对应 assistant(tool_calls) 的孤立工具结果
    calls = set()
    for msg in agent.msgs:
        if msg["role"] == "assistant":
            calls.update(tc["id"] for tc in msg.get("tool_calls") or [])
        elif msg["role"] == "tool":
            assert msg["tool_call_id"] in calls, msg["tool_call_id"]
    print(f"[1] history trimmed to {len(agent.msgs)} msgs, tool pairs intact")


def test_tool_cache(td):
    agent = _agent(td)
    for i in range(40):
        agent._cache_put("fw_scan", {"path": f"Z:/nope/{i}"}, "a" * 1024 * 1024)
    assert len(agent._tool_cache) <= TOOL_CACHE_MAX, len(agent._tool_cache)
    assert agent._tool_cache_chars <= TOOL_CACHE_CHARS, agent._tool_cache_chars
    assert len(agent._tool_cache) == TOOL_CACHE_CHARS // (1024 * 1024), len(agent._tool_cache)
    cached = len(agent._tool_cache)
    agent._cache_put("fw_scan", {"path": "Z:/too-big"}, "b" * (TOOL_CACHE_ENTRY_CHARS + 1))
    assert all(len(v) <= TOOL_CACHE_ENTRY_CHARS for v in agent._tool_cache.values())
    agent.forget_static()
    assert not agent._tool_cache and agent._tool_cache_chars == 0 and not agent._cache
    agent._model_data = {"path": "x", "tensors": [1] * 10}
    agent._cache_put("model_info", {}, "cached")
    agent.forget_model()
    assert agent._model_data is None and not agent._tool_cache
    print(f"[2] tool cache bounded: {cached} entries / "
          f"{TOOL_CACHE_CHARS // (1024 * 1024)} MiB budget; huge results skipped; model data released")


def test_events(td):
    agent = _agent(td)
    for i in range(600):
        agent._event("note", text=f"e{i}")
    assert len(agent.events) == 400, len(agent.events)
    print("[3] event ring capped at", len(agent.events))


def test_gdb_stale_results():
    session = GdbSession()
    session._awaiting = 3
    session._ingest("2^done")
    assert not session._results, session._results
    session._ingest('3^done,value="1"')
    assert 3 in session._results, session._results
    session._results.clear()
    session._awaiting = None
    session._ingest('4^done,value="2"')
    assert not session._results
    print("[4] late/unknown gdb responses dropped; matching token kept")


def test_jvm_heap_policy(td):
    """JVM 堆按物理内存/文件大小选择，避免小样本触发整机大堆。"""
    from takeapart.static_engine import (StaticEngine, pick_heap, parse_heap, fmt_heap,
                                         MAX_OOM_RETRIES)
    g = 1024 ** 3
    assert parse_heap("2g") == 2 * g and parse_heap("4096m") == 4 * g and parse_heap("bad") == 0
    assert fmt_heap(4 * g) == "4g"
    assert pick_heap(0, 0, ram=16 * g) == "2304m"
    assert pick_heap(64 * 1024 ** 2, 0, ram=16 * g) == "3g"
    assert pick_heap(0, 0, ram=32 * g) == "2560m"
    assert pick_heap(64 * 1024 ** 2, 0, ram=32 * g) == "3g"
    assert pick_heap(0, 5, ram=16 * g) == "4g"
    assert pick_heap(0, 0, ram=16 * g, env_value="3g") == "3g"    # 环境变量覆盖
    assert pick_heap(0, 1, ram=16 * g, env_value="3g") == "4g"

    class Fake(StaticEngine):
        def __init__(self, script):
            super().__init__(Path(td))
            self.script, self.calls, self.kills = list(script), [], 0

        def _heap_for(self, path, boost=None):
            b = self._heap_boost if boost is None else boost
            return pick_heap(0, b, ram=16 * g)

        def request(self, cmd, args=None, timeout=None):
            self.calls.append(dict(args or {}))
            nxt = self.script.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        def _kill(self):
            self.kills += 1

    oom = RuntimeError("Ghidra 自动分析失败（内存不足）: java.lang.OutOfMemoryError: Java heap space")
    notes = []
    ok = Fake([oom, {"ok": True}])
    res = ok._open_with_retry("x.bin", on_retry=lambda a, o, n: notes.append((a, o, n)))
    assert res == {"ok": True} and ok.kills == 1, (res, ok.kills)
    assert [c["xmx"] for c in ok.calls] == ["2304m", "3584m"], ok.calls
    assert notes == [(1, "2304m", "3584m")], notes

    bad = Fake([oom, oom, oom])
    try:
        bad._open_with_retry("x.bin")
    except RuntimeError as e:
        assert "内存不足" in str(e) and "TAKEAPART_JVM_XMX" in str(e), str(e)
    else:
        raise AssertionError("OOM retry should eventually fail with a hint")
    assert MAX_OOM_RETRIES == 2
    assert bad.kills == 2 and [c["xmx"] for c in bad.calls] == ["2304m", "3584m", "4g"], bad.calls

    other = Fake([RuntimeError("Ghidra 无法识别该文件格式")])
    try:
        other._open_with_retry("x.bin")
    except RuntimeError:
        assert other.kills == 0
    print("[4b] JVM heap policy + OOM retry: bounded baseline -> 4g cap, hint on exhaustion")

    class Alive:
        def poll(self):
            return None

    class SwitchEngine(StaticEngine):
        def __init__(self):
            super().__init__(Path(td))

    sw = SwitchEngine()
    assert sw._should_reset_worker("a.bin") is False  # 尚无 worker
    sw._proc = Alive()
    sw.meta = {"path": "a.bin"}
    assert sw._should_reset_worker("a.bin") is False  # 同一路径复用热 JVM
    assert sw._should_reset_worker("b.bin") is True   # 切换目标必须结束旧 worker
    sw.meta = None
    sw.file_path = "a.bin"
    assert sw._should_reset_worker("b.bin") is True

    # 收尾或主动取消期间，遇到 OOM 绝不能误拉起新的 JVM
    abort_eng = Fake([oom, {"ok": True}])
    abort_eng._shutting_down = True
    try:
        abort_eng._open_with_retry("x.bin")
    except RuntimeError as e:
        assert "取消" in str(e), str(e)
    else:
        raise AssertionError("shutting_down engine must not spawn or retry")
    assert len(abort_eng.calls) == 0 and abort_eng.kills == 0
    print("[4c] static target switch resets Ghidra worker; shutdown blocks OOM respawn")


def test_cache_and_heap_trim(td):
    """固件扫描缓存清空、硬件多视图缓存上限与进程堆修剪正常运作。"""
    from takeapart import firmware, lifecycle
    from takeapart.hardware import HardwareEngine
    p = Path(td) / "tiny_fw.bin"
    p.write_bytes(b"PK\x03\x04" + b"\x00" * 128)
    firmware.scan_firmware(str(p))
    assert len(firmware._SCAN_CACHE) >= 1
    firmware.clear_caches()
    assert len(firmware._SCAN_CACHE) == 0 and len(firmware._DEEP_CACHE) == 0
    hw_eng = HardwareEngine(Path(td))
    hw_eng._pcb_cache["a"] = ({"tracks": [1, 2]}, "<svg/>")
    hw_eng._sheet_svg_cache["s1"] = ("<svg/>", None, {}, 10, 10)
    hw_eng.reset()
    assert not hw_eng._pcb_cache and not hw_eng._sheet_svg_cache
    lifecycle.trim_process_memory()
    print("[4d] firmware/hardware caches cleared and working set trimmed")


def test_chunked_firmware_scan(td):
    """固件快速扫描按 8MB 分块读取：跨块边界的签名也能命中，峰值内存不再随窗口线性增长。"""
    import io
    import zipfile
    from takeapart import firmware
    p = Path(td) / "chunked.bin"
    pos = firmware._SCAN_CHUNK - 4
    # Real ZIP local header (name_len>0) so F-22 structural validation accepts it.
    # A bare PK\\x03\\x04 + zeros is correctly rejected as a non-archive.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("boundary.txt", b"x" * 48)
    blob = buf.getvalue()
    with open(p, "wb") as f:
        f.truncate(pos + len(blob))
        f.seek(pos)
        f.write(blob)
    res = firmware.scan_firmware(str(p))
    assert any(h["kind"] == "zip" and h["offset"] == pos for h in res["hits"]), res["hits"]
    assert res["scanned"] == pos + len(blob) and not res["truncated"], (res["scanned"], res["truncated"])
    print(f"[4c] chunked firmware scan: boundary hit @ {hex(pos)}, entropy {res['entropy']}")


# ----------------------------- 2. 服务浸泡 -----------------------------
class _PMC(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _rss_mb(pid):
    if os.name != "nt":
        return -1
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi")
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC), wintypes.DWORD]
    handle = k32.OpenProcess(0x1000 | 0x0400, False, pid)
    if not handle:
        return -1
    try:
        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            return -1
        return pmc.WorkingSetSize // (1024 * 1024)
    finally:
        k32.CloseHandle(handle)


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def _read_token():
    try:
        return TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _post(base, token, path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode("utf-8"),
                                 method="POST", headers={
                                     "X-TakeApart-Token": token,
                                     "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def _get(base, token, path):
    req = urllib.request.Request(base + path, headers={"X-TakeApart-Token": token})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def test_server_soak():
    if os.name != "nt":
        print("[5] server soak skipped (RSS check is Windows-only)")
        return
    if not PY.exists():
        raise SystemExit(f"missing python: {PY}")
    old_token = _read_token()
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    env = dict(os.environ, TAKEAPART_TEST="1")
    srv = subprocess.Popen([str(PY), "run.py", "--no-browser", "--port", str(port)],
                           cwd=str(ROOT), env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        token = ""
        deadline = time.time() + 120
        while time.time() < deadline:
            cur = _read_token()
            if cur and cur != old_token:
                token = cur
                break
            if srv.poll() is not None:
                raise SystemExit("测试服务启动失败")
            time.sleep(0.2)
        if not token:
            raise SystemExit("没有拿到测试服务的 session token")
        while True:
            try:
                _get(base, token, "/api/health")
                break
            except Exception:
                if srv.poll() is not None or time.time() > deadline:
                    raise SystemExit("测试服务没有就绪")
                time.sleep(0.3)

        light = ["/api/agent/state?since=0", "/api/projects", "/api/hw/state",
                 "/api/emu/status", "/api/static/status", "/api/debug/state",
                 "/api/mcp/status", "/api/settings", "/api/proc/list"]
        for _ in range(40):
            for path in light:
                _get(base, token, path)
        base_rss = _rss_mb(srv.pid)
        marks = []
        for i in range(1, 121):
            for path in light:
                _get(base, token, path)
            if i % 20 == 0:
                _post(base, token, "/api/fw/scan", {"path": str(SAMPLE)})
            if i % 40 == 0:
                marks.append(_rss_mb(srv.pid))
        grown = marks[-1] - base_rss
        print(f"[5] server soak: rss {base_rss} -> {marks[-1]} MB ({grown:+d}) "
              f"after 120 rounds x {len(light)} requests")
        # 允许分配器抖动，但拒绝持续增长
        assert grown <= 25, f"RSS 增长 {grown} MB，疑似内存泄漏：{marks}"
        for _ in range(10):
            _post(base, token, "/api/fw/scan", {"path": str(SAMPLE)})
        after_fw = _rss_mb(srv.pid)
        assert after_fw - marks[-1] <= 20, f"反复固件扫描后 RSS 增长 {after_fw - marks[-1]} MB"
        print(f"[6] repeated fw scans: {marks[-1]} -> {after_fw} MB")

        # 反复打开并关闭硬件板图与模型文件：验证 /api/hw/close 与 /api/model/close 能释放大对象并修剪工作集
        hw_sample = ROOT / "samples" / "hw" / "via2.PcbDoc"
        with tempfile.TemporaryDirectory() as mtd:
            gguf = Path(mtd) / "mini.gguf"
            # 合法最小 GGUF v3（0 tensor, 0 kv）
            import struct
            gguf.write_bytes(b"GGUF" + struct.pack("<IQQ", 3, 0, 0) + b"\x00" * 32)
            if hw_sample.is_file():
                _post(base, token, "/api/hw/open", {"path": str(hw_sample)})
                _post(base, token, "/api/hw/close", {})
            _post(base, token, "/api/model/open", {"path": str(gguf)})
            _post(base, token, "/api/model/close", {})
            warm_rss = _rss_mb(srv.pid)
            for _ in range(15):
                if hw_sample.is_file():
                    _post(base, token, "/api/hw/open", {"path": str(hw_sample)})
                    _get(base, token, "/api/hw/svg")
                    _post(base, token, "/api/hw/close", {})
                _post(base, token, "/api/model/open", {"path": str(gguf)})
                _post(base, token, "/api/model/close", {})
            end_rss = _rss_mb(srv.pid)
            drift = end_rss - warm_rss
            print(f"[7] 15x hw+model open/close cycles: rss {warm_rss} -> {end_rss} MB ({drift:+d})")
            assert drift <= 20, f"反复打开/关闭板图与模型后 RSS 异常增长 {drift} MB"
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=15)
        except subprocess.TimeoutExpired:
            srv.kill()
        try:
            if old_token:
                TOKEN_FILE.write_text(old_token, encoding="utf-8")
            elif TOKEN_FILE.exists():
                TOKEN_FILE.unlink()
        except OSError:
            pass


def main():
    with tempfile.TemporaryDirectory() as td:
        test_agent_history(td)
        test_tool_cache(td)
        test_events(td)
        test_gdb_stale_results()
        test_jvm_heap_policy(td)
        test_cache_and_heap_trim(td)
        test_chunked_firmware_scan(td)
    test_server_soak()
    print("MEMORY SMOKE: PASS")


if __name__ == "__main__":
    main()
