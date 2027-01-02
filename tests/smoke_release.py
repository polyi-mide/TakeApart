"""退出后自动释放资源回归测试。

场景 1（强杀/崩溃）：主进程拉起 Ghidra worker/JVM、gdb、被调试程序后直接
TerminateProcess —— Job Object 的 kill-on-close 应让整棵子进程树一起消失。

场景 2（正常退出，走 desktop.py 同款路径）：主进程发出退出信号 → uvicorn
lifespan 的 shutdown_all 收尾 → worker/gdb/被调试程序全部退出，
stdin 输出临时文件与 Ghidra 工程目录被删除，并顺带清掉场景 1 留下的残留。
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart import lifecycle

SAMPLE = ROOT / "samples" / "keygenme.exe"
PY = ROOT / "vendor" / "python" / "python.exe"
if not PY.exists():
    PY = Path(sys.executable)

WRAPPER = r'''
import os, sys, threading, time
root, port, stop_file = sys.argv[1], int(sys.argv[2]), sys.argv[3]
sys.path.insert(0, root)
os.chdir(root)
import uvicorn
from takeapart import lifecycle
lifecycle.install_job_object()
from takeapart.server import app
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port,
                                       log_level="warning", access_log=False))
th = threading.Thread(target=server.run, name="takeapart-http", daemon=True)
th.start()
while not os.path.exists(stop_file):
    time.sleep(0.1)
server.should_exit = True
th.join(timeout=15)
'''


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def api(port, token, method, path, body=None, timeout=180):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    req.add_header("X-TakeApart-Token", token)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def list_procs():
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]

    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return []
    procs = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        ok = k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            procs.append({"pid": int(entry.th32ProcessID), "ppid": int(entry.th32ParentProcessID),
                          "name": entry.szExeFile})
            ok = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return procs


def descendants(root_pid):
    children = {}
    for p in list_procs():
        children.setdefault(p["ppid"], []).append(p)
    # Guard against Windows PID reuse: a real descendant cannot have been
    # created before its parent. Fail closed on protected OS processes (such
    # as wininit/lsass whose boot-time smss.exe PPID may be recycled).
    created_cache = {}

    def created_of(pid):
        if pid not in created_cache:
            created_cache[pid] = lifecycle.process_creation_token(pid)
        return created_cache[pid]

    root_created = created_of(root_pid)
    out, seen = [], {root_pid}
    stack = [(root_pid, root_created, p) for p in children.get(root_pid, [])]
    while stack:
        _ppid, p_created, p = stack.pop()
        pid = p["pid"]
        if pid in seen:
            continue
        c_created = created_of(pid)
        if p_created is not None and (c_created is None or c_created < p_created):
            continue
        seen.add(pid)
        out.append(p)
        stack.extend((pid, c_created, ch) for ch in children.get(pid, []))
    return out


def wait_dead(pids, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not any(lifecycle.is_pid_alive(p) for p in pids):
            return True
        time.sleep(0.1)
    return not any(lifecycle.is_pid_alive(p) for p in pids)


def start_wrapper(tmpdir, token, tag):
    port = free_port()
    stop_file = tmpdir / f"stop_{tag}.txt"
    script = tmpdir / "wrapper.py"
    if not script.exists():
        script.write_text(WRAPPER, encoding="utf-8")
    env = os.environ.copy()
    env["TAKEAPART_TOKEN"] = token
    env["TAKEAPART_DATA_DIR"] = str(tmpdir / "data")
    log = open(tmpdir / f"wrapper_{tag}.log", "wb")
    proc = subprocess.Popen([str(PY), str(script), str(ROOT), str(port), str(stop_file)],
                            cwd=str(ROOT), env=env, stdout=log, stderr=subprocess.STDOUT)
    proc._logf = log
    deadline = time.time() + 40
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"wrapper exited early rc={proc.returncode}: "
                               + (tmpdir / f"wrapper_{tag}.log").read_text(encoding="utf-8", errors="replace")[-800:])
        try:
            h = api(port, token, "GET", "/api/health", timeout=2)
            if h.get("ok"):
                return proc, port, stop_file
        except Exception:
            time.sleep(0.2)
    proc.kill()
    raise TimeoutError("wrapper server did not become healthy")


def wait_static(port, token, timeout=180):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = api(port, token, "GET", "/api/static/status")
        state = st["job"]["state"]
        if state == "done":
            return st
        if state == "error":
            raise RuntimeError("static open failed: " + str(st["job"].get("error")))
        time.sleep(0.4)
    raise TimeoutError("static job timeout")


def wait_debug(port, token, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = api(port, token, "GET", "/api/debug/state")
        if s.get("stopped") and ((s.get("frames") or [{}])[0].get("func") == "main"):
            return s
        time.sleep(0.25)
    raise TimeoutError("debug state timeout")


def prepare_session(tmpdir, port, token, tag):
    # The debug API intentionally accepts stdin only from the project/data or
    # current target directory. Keep this lifecycle fixture inside data/ too.
    stdin_file = tmpdir / "data" / f"smoke_release_stdin_{os.getpid()}_{tag}.txt"
    stdin_file.parent.mkdir(parents=True, exist_ok=True)
    stdin_file.write_text("takeapart\n", encoding="utf-8")
    api(port, token, "POST", "/api/static/open", {"path": str(SAMPLE)})
    wait_static(port, token)
    api(port, token, "POST", "/api/debug/load", {"path": str(SAMPLE)})
    rr = api(port, token, "POST", "/api/debug/run", {"stdin": str(stdin_file)})
    try:
        stdin_file.unlink()
    except OSError:
        pass
    assert rr.get("mode") == "attach-stdin", rr
    snap = wait_debug(port, token)
    return int(snap["pid"])


def describe_children(proc_pid, debuggee_pid):
    kids = descendants(proc_pid)
    names = [k["name"].lower() for k in kids]
    gdb = next((k for k in kids if k["name"].lower() in ("gdb.exe", "gdb")), None)
    dbg = next((k for k in kids if k["pid"] == debuggee_pid), None)
    py_kids = [k for k in kids if k["name"].lower().startswith("python") and k["pid"] != os.getpid()]
    worker = next((k for k in py_kids if k["ppid"] == proc_pid), py_kids[0] if py_kids else None)
    assert gdb is not None, f"gdb child not found among {names}"
    assert dbg is not None, f"debuggee pid {debuggee_pid} not among {names}"
    assert worker is not None, f"Ghidra worker child not found among {names}"
    return kids, gdb, dbg, worker


def case_hard_kill(tmpdir, token):
    proc, port, _stop = start_wrapper(tmpdir, token, "hard")
    try:
        debuggee = prepare_session(tmpdir, port, token, "hard")
        kids, gdb, dbg, worker = describe_children(proc.pid, debuggee)
        print("    children:", ", ".join(f"{k['name']}#{k['pid']}" for k in kids))
        outs = list(Path(tempfile.gettempdir()).glob(f"takeapart_out_{proc.pid}_*.txt"))
        projs = list((tmpdir / "data" / "db" / "projects").glob(f"p{worker['pid']}_*"))
        assert outs, "stdin output temp file was not created"
        assert projs, "Ghidra project dir was not created"
        print("    force-killing main process pid", proc.pid)
        proc.kill()
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
        try:
            proc._logf.close()
        except Exception:
            pass
    pids = [gdb["pid"], dbg["pid"], worker["pid"]]
    assert wait_dead(pids, timeout=10), "children survived a force-killed main process"
    print("    Job Object released worker/gdb/debuggee after TerminateProcess")
    return {"procs": pids, "outs": outs, "projs": projs}


def case_graceful(tmpdir, token, stale):
    proc, port, stop_file = start_wrapper(tmpdir, token, "soft")
    try:
        # 上次强杀遗留的 takeapart_out_* 应在启动时被清掉
        assert not any(p.exists() for p in stale["outs"]), "stale stdin temp files not cleaned at startup"
        debuggee = prepare_session(tmpdir, port, token, "soft")
        # 新 worker 开工时应清掉上次强杀遗留的 Ghidra 工程目录
        assert not any(p.exists() for p in stale["projs"]), "stale Ghidra project dirs not cleaned on spawn"
        kids, gdb, dbg, worker = describe_children(proc.pid, debuggee)
        print("    children:", ", ".join(f"{k['name']}#{k['pid']}" for k in kids))
        outs = list(Path(tempfile.gettempdir()).glob(f"takeapart_out_{proc.pid}_*.txt"))
        projs = list((tmpdir / "data" / "db" / "projects").glob(f"p{worker['pid']}_*"))
        assert outs and projs, "temp output / project dir missing while session active"
        t0 = time.time()
        stop_file.write_text("stop", encoding="utf-8")
        rc = proc.wait(timeout=30)
        elapsed = time.time() - t0
        assert rc == 0, f"wrapper exit code {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
        try:
            proc._logf.close()
        except Exception:
            pass
    pids = [gdb["pid"], dbg["pid"], worker["pid"]]
    assert wait_dead(pids, timeout=5), "children still alive after graceful exit"
    assert not any(p.exists() for p in outs), "stdin output temp file not removed on exit"
    assert not any(p.exists() for p in projs), "Ghidra project dir not removed on exit"
    print(f"    graceful exit in {elapsed:.1f}s: worker/gdb/debuggee gone, temp file + project dir removed")


def case_worker_parent_watchdog(tmpdir):
    """即使没有 Job Object 且 TCP 连接未断开，只要父进程 PID 已消亡，Ghidra worker 必须在数秒内自毁退出。"""
    dummy_parent = subprocess.Popen(
        [str(PY), "-c", "import time; time.sleep(30)"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(30)
    port = listener.getsockname()[1]
    log_path = tmpdir / "watchdog_worker.log"
    worker_py = ROOT / "takeapart" / "ghidra_worker.py"
    worker = subprocess.Popen(
        [str(PY), str(worker_py), str(port), "wd-tok", str(log_path), str(dummy_parent.pid)],
        cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    conn = None
    try:
        conn, _ = listener.accept()
        f = conn.makefile("rwb")
        hello = json.loads(f.readline().decode("utf-8"))
        assert hello.get("token") == "wd-tok", hello
        # 故意保持 conn 不关闭（模拟半开套接字），仅杀死父进程 dummy_parent
        dummy_parent.kill()
        dummy_parent.wait(timeout=5)
        assert wait_dead([worker.pid], timeout=6.0), "ghidra_worker survived dead parent PID"
        print("    worker self-terminated within watchdog window after parent PID died")
    finally:
        listener.close()
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if dummy_parent.poll() is None:
            dummy_parent.kill()
        if worker.poll() is None:
            worker.kill()


def case_abort_during_analysis(tmpdir, token):
    """在 Ghidra 刚开始自动分析（busy）期间立即调用 /api/static/close 与退出服务：
    必须能立刻中断并杀掉 worker/JVM，不报 409、不挂死、不误拉起新 worker。"""
    proc, port, stop_file = start_wrapper(tmpdir, token, "abort")
    try:
        api(port, token, "POST", "/api/static/open", {"path": str(SAMPLE)})
        # 等待 worker 子进程出现或进入 running
        worker_pids = []
        deadline = time.time() + 20
        while time.time() < deadline:
            kids = descendants(proc.pid)
            py_kids = [k["pid"] for k in kids if k["name"].lower().startswith("python")]
            if py_kids:
                worker_pids = py_kids
                break
            st = api(port, token, "GET", "/api/static/status")
            if st["job"]["state"] == "done":
                break
            time.sleep(0.1)
        res = api(port, token, "POST", "/api/static/close")
        assert res.get("closed") is True, res
        if worker_pids:
            assert wait_dead(worker_pids, timeout=5.0), "worker survived /api/static/close mid-analysis"
        # 紧接着再发起一次打开并立刻触发服务退出，验证关机竞态不残留任何子进程
        api(port, token, "POST", "/api/static/open", {"path": str(SAMPLE)})
        time.sleep(0.25)
        all_kids_before = [k["pid"] for k in descendants(proc.pid)]
        stop_file.write_text("stop", encoding="utf-8")
        rc = proc.wait(timeout=20)
        assert rc == 0, f"wrapper exit code {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
        try:
            proc._logf.close()
        except Exception:
            pass
    if all_kids_before:
        assert wait_dead(all_kids_before, timeout=6.0), "descendants survived mid-analysis shutdown"
    print("    mid-analysis /api/static/close + immediate shutdown released all children cleanly")


def main():
    if os.name != "nt":
        print("RELEASE SMOKE: SKIP (windows-only Job Object assertions)")
        return
    tmpdir = Path(tempfile.mkdtemp(prefix="takeapart_release_"))
    token = "release-smoke-token"
    try:
        print("[0] parent-death watchdog -> worker self-exits even with open socket and no Job Object")
        case_worker_parent_watchdog(tmpdir)

        print("[1] force-kill main process -> children must die via Job Object")
        stale = case_hard_kill(tmpdir, token)

        print("[2] graceful exit -> cleanup_all releases everything and removes temp artifacts")
        case_graceful(tmpdir, token, stale)

        print("[3] mid-analysis cancel & shutdown race -> zero surviving JVM/MCP children")
        case_abort_during_analysis(tmpdir, token)

        print("RELEASE SMOKE: PASS")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
