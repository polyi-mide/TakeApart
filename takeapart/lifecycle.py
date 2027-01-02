"""进程与临时资源生命周期：退出时自动释放占用，不靠手动清理。

- Windows 上给主进程挂一个 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 的 Job Object，
  之后派生的所有子进程（Ghidra worker/JVM、gdb 与被调试程序、受控模型 CLI、
  MCP 服务树、WebView2/Edge 窗口等）默认都归这个 Job 管。主进程正常退出、
  崩溃或被任务管理器强杀时，系统都会把整棵进程树结束掉。
- 提供统一的进程树终止、临时文件清理与有超时上限的收尾执行器。
"""

import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import weakref

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_STILL_ACTIVE = 259

_job_handle = None
_job_lock = threading.Lock()
# Weak references avoid retaining a completed Popen forever when a caller
# exits through an unexpected path. Active owners still keep their process
# object alive, and kill_tracked() snapshots the live entries before cleanup.
_tracked = weakref.WeakSet()


def configured_job_memory_limit():
    """Return an optional Job Object memory cap from the environment.

    The default is zero, preserving the existing deployment behavior.  When a
    deployment sets ``TAKEAPART_JOB_MEMORY_LIMIT_MB``, reject malformed or
    unsafe values before they reach the Windows API.  The lower bound avoids a
    cap that kills the launcher during ordinary startup, while the upper bound
    keeps a typo from becoming a multi-terabyte limit.
    """
    raw = os.environ.get("TAKEAPART_JOB_MEMORY_LIMIT_MB", "")
    if not str(raw).strip():
        return 0
    try:
        megabytes = int(str(raw).strip(), 10)
    except (TypeError, ValueError, OverflowError):
        return 0
    if not 256 <= megabytes <= 65536:
        return 0
    return megabytes * 1024 * 1024
_tracked_lock = threading.Lock()
_last_cleanup = {
    "attempted": 0, "alive_before": 0, "killed": 0, "failed": 0,
    "at": 0.0,
}
_cleanup_lock = threading.Lock()
_k32 = None
_k32_lock = threading.Lock()
_stale_temp_cleaned = False
_stale_temp_lock = threading.Lock()

# A small process-local task registry gives the UI one bounded view of work
# owned by the static analyser, debugger, probe bridge, MCP providers and
# other optional workers. It deliberately stores labels and counters only. Paths,
# commands, prompts and provider payloads never enter this registry.
MAX_TASK_RECORDS = 256
MAX_TASK_TEXT = 256
_TASK_STATES = frozenset(("queued", "running", "succeeded", "failed", "cancelled", "timeout", "idle"))
_tasks_lock = threading.RLock()
_tasks = {}
_external_task_ids = {}


def _task_text(value, limit=MAX_TASK_TEXT):
    if type(value) is not str:
        return ""
    return value[:max(0, min(int(limit), MAX_TASK_TEXT))]


def _task_state(value, default="idle"):
    text = _task_text(value, 32).lower()
    return text if text in _TASK_STATES else default


def task_start(kind, label="", *, task_id="", metadata=None):
    """Register a bounded task and return its opaque identifier."""
    kind = _task_text(kind, 48) or "task"
    label = _task_text(label)
    ident = _task_text(task_id, 80) or f"{kind}-{uuid.uuid4().hex[:16]}"
    now = time.time()
    row = {"task_id": ident, "kind": kind, "label": label,
           "state": "running", "started": now, "updated": now,
           "finished": 0.0, "error": "", "progress": 0}
    if isinstance(metadata, dict):
        # Metadata is intentionally restricted to a handful of numeric flags.
        for key in ("pid", "total", "current"):
            value = metadata.get(key)
            if type(value) is int and 0 <= value <= 2_000_000_000:
                row[key] = value
    with _tasks_lock:
        _tasks[ident] = row
        if len(_tasks) > MAX_TASK_RECORDS:
            terminal = [key for key, item in _tasks.items()
                        if item.get("state") not in ("running", "queued")]
            for key in terminal[:max(1, len(_tasks) - MAX_TASK_RECORDS)]:
                _tasks.pop(key, None)
            while len(_tasks) > MAX_TASK_RECORDS:
                _tasks.pop(next(iter(_tasks)), None)
    return ident


def task_update(task_id, state=None, *, label=None, error=None, progress=None, **fields):
    """Update a task without allowing unbounded or sensitive fields."""
    ident = _task_text(task_id, 80)
    with _tasks_lock:
        row = _tasks.get(ident)
        if row is None:
            return False
        if state is not None:
            row["state"] = _task_state(state, row.get("state", "running"))
        if label is not None:
            row["label"] = _task_text(label)
        if error is not None:
            row["error"] = _task_text(error)
        if progress is not None:
            try:
                row["progress"] = max(0, min(100, int(progress)))
            except (TypeError, ValueError, OverflowError):
                pass
        for key in ("pid", "total", "current"):
            value = fields.get(key)
            if type(value) is int and 0 <= value <= 2_000_000_000:
                row[key] = value
        row["updated"] = time.time()
        if row.get("state") in ("succeeded", "failed", "cancelled", "timeout"):
            row["finished"] = row["updated"]
        return True


def task_finish(task_id, state="succeeded", *, error="", progress=None):
    return task_update(task_id, state, error=error, progress=100 if progress is None and state == "succeeded" else progress)


def sync_external_task(key, kind, state="idle", *, label="", error="", progress=None, **fields):
    """Upsert a status owned by an existing subsystem using a stable opaque key."""
    raw_key = _task_text(key, 96) or "external"
    with _tasks_lock:
        ident = _external_task_ids.get(raw_key)
        if not ident:
            ident = task_start(kind, label, task_id=f"external-{uuid.uuid5(uuid.NAMESPACE_URL, raw_key).hex[:16]}")
            _external_task_ids[raw_key] = ident
            # External providers may rotate arbitrary keys. Keep the lookup
            # table bounded independently of task rows so repeated provider
            # reconnects cannot create an unbounded memory leak.
            while len(_external_task_ids) > MAX_TASK_RECORDS:
                _external_task_ids.pop(next(iter(_external_task_ids)), None)
        task_update(ident, state, label=label, error=error, progress=progress, **fields)
        return ident


def task_snapshot(include_terminal=True):
    """Return a bounded, copy-on-read task list for local status APIs."""
    with _tasks_lock:
        rows = [dict(row) for row in _tasks.values()]
    if not include_terminal:
        rows = [row for row in rows if row.get("state") in ("queued", "running")]
    rows.sort(key=lambda row: (float(row.get("updated") or 0.0), str(row.get("task_id") or "")), reverse=True)
    return {"tasks": rows[:MAX_TASK_RECORDS], "truncated": len(rows) > MAX_TASK_RECORDS}

# Keep both the parent PID and a per-process marker.  PID reuse can otherwise
# make an old file look live when the recycled PID belongs to another process.
_PROCESS_MARKER = f"{time.time_ns():x}"
# ``tempfile``'s random-name alphabet includes ``_``.  Keep the marker itself
# strict, while allowing underscores in the random suffix so startup cleanup
# cannot miss a valid output file such as ``..._7malf1u_.txt``.
_OUT_RE = re.compile(r"^takeapart_out_(\d+)_([A-Za-z0-9]+)(?:_([A-Za-z0-9_]+))?\.txt$")


def temp_output_prefix(pid=None):
    """Return the private prefix used by stdin-redirected debug output files."""
    owner = os.getpid() if pid is None else int(pid)
    return f"takeapart_out_{owner}_{_PROCESS_MARKER}_"


def _kernel32():
    """模块级单次绑定 kernel32，避免高频调用重复 WinDLL 导致句柄/内存累积。"""
    global _k32
    if os.name != "nt":
        return None
    if _k32 is not None:
        return _k32
    with _k32_lock:
        if _k32 is None:
            import ctypes
            from ctypes import wintypes
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k.OpenProcess.restype = wintypes.HANDLE
            k.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            k.GetExitCodeProcess.restype = wintypes.BOOL
            k.CloseHandle.argtypes = [wintypes.HANDLE]
            k.CloseHandle.restype = wintypes.BOOL
            k.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
            k.TerminateProcess.restype = wintypes.BOOL
            _k32 = k
    return _k32


def install_job_object(*, process_memory_limit=0):
    """把当前进程放进 kill-on-close 的 Job；幂等，任何失败都静默忽略。"""
    global _job_handle, _stale_temp_cleaned
    # Every process entry point uses this initializer.  Run stale stdin-output
    # cleanup here as a once-per-process operation so service/test wrappers and
    # worker launches get the same cleanup guarantee as desktop.py.
    if not _stale_temp_cleaned:
        with _stale_temp_lock:
            if not _stale_temp_cleaned:
                try:
                    cleanup_stale_temp()
                finally:
                    _stale_temp_cleaned = True
    if os.name != "nt" or _job_handle:
        return bool(_job_handle)
    with _job_lock:
        if _job_handle:
            return True
        try:
            import ctypes
            from ctypes import wintypes

            class IO_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("ReadOperationCount", ctypes.c_ulonglong),
                    ("WriteOperationCount", ctypes.c_ulonglong),
                    ("OtherOperationCount", ctypes.c_ulonglong),
                    ("ReadTransferCount", ctypes.c_ulonglong),
                    ("WriteTransferCount", ctypes.c_ulonglong),
                    ("OtherTransferCount", ctypes.c_ulonglong),
                ]

            class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_longlong),
                    ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            k32.SetInformationJobObject.restype = wintypes.BOOL
            k32.SetInformationJobObject.argtypes = [
                wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
            k32.AssignProcessToJobObject.restype = wintypes.BOOL
            k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            k32.GetCurrentProcess.argtypes = []
            k32.CloseHandle.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]

            job = k32.CreateJobObjectW(None, None)
            if not job:
                return False
            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if process_memory_limit:
                info.BasicLimitInformation.LimitFlags |= 0x100  # JOB_OBJECT_LIMIT_PROCESS_MEMORY
                info.ProcessMemoryLimit = process_memory_limit
            ok = k32.SetInformationJobObject(
                job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info), ctypes.sizeof(info))
            if not ok or not k32.AssignProcessToJobObject(job, k32.GetCurrentProcess()):
                k32.CloseHandle(job)
                return False
            _job_handle = job
            return True
        except Exception:
            return False


def is_pid_alive(pid):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            k32 = _kernel32()
            if k32 is None:
                return False
            h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return False
            try:
                code = wintypes.DWORD()
                if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                    return False
                return code.value == _STILL_ACTIVE
            finally:
                k32.CloseHandle(h)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def process_creation_token(pid):
    """Return a process creation token suitable for PID-reuse checks.

    Windows recycles numeric PIDs.  Callers that remember a PID for later
    cleanup should capture this token at discovery time and compare it again
    immediately before terminating the process.  The token deliberately has
    no path or command-line data.  ``None`` means the operating system denied
    the query and callers must fail closed when identity matters.
    """
    try:
        target = int(pid)
    except (TypeError, ValueError, OverflowError):
        return None
    if target <= 0:
        return None
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            k32 = _kernel32()
            if k32 is None:
                return None
            handle = k32.OpenProcess(0x1000, False, target)
            if not handle:
                return None
            try:
                class FILETIME(ctypes.Structure):
                    _fields_ = [("dwLowDateTime", wintypes.DWORD),
                                ("dwHighDateTime", wintypes.DWORD)]
                created = FILETIME()
                exited = FILETIME()
                kernel = FILETIME()
                user = FILETIME()
                k32.GetProcessTimes.argtypes = [
                    wintypes.HANDLE, ctypes.POINTER(FILETIME),
                    ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
                    ctypes.POINTER(FILETIME)]
                k32.GetProcessTimes.restype = wintypes.BOOL
                if not k32.GetProcessTimes(handle, ctypes.byref(created),
                                          ctypes.byref(exited), ctypes.byref(kernel),
                                          ctypes.byref(user)):
                    return None
                return (int(created.dwHighDateTime) << 32) | int(created.dwLowDateTime)
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return None
    try:
        with open(f"/proc/{target}/stat", "r", encoding="ascii", errors="ignore") as fh:
            fields = fh.read().rsplit(")", 1)[-1].split()
        # The post-comm fields start at Linux stat field 3.  Field 22
        # (starttime) therefore has zero-based index 19 in this suffix.
        return fields[19] if len(fields) > 19 else None
    except Exception:
        return None


def kill_pid_tree(pid, timeout=4.0):
    """按 pid 结束整棵进程树（gdb 这类非 Popen 管理的已知 pid 也用这个）。"""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0 or pid == os.getpid() or not is_pid_alive(pid):
        return False
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass
        if is_pid_alive(pid):
            try:
                k32 = _kernel32()
                if k32 is not None:
                    h = k32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
                    if h:
                        k32.TerminateProcess(h, 1)
                        k32.CloseHandle(h)
            except Exception:
                pass
        deadline = time.monotonic() + min(2.0, timeout)
        while time.monotonic() < deadline:
            if not is_pid_alive(pid):
                return True
            time.sleep(0.05)
        return not is_pid_alive(pid)
    try:
        os.kill(pid, 9)
    except OSError:
        pass
    return True


def kill_tree(proc, timeout=4.0, wait=1.5):
    """结束一个 Popen 及其派生的整棵进程树，并等待退出。"""
    if proc is None:
        return
    pid = getattr(proc, "pid", None)
    try:
        alive = proc.poll() is None
    except Exception:
        alive = False
    if alive:
        if os.name == "nt" and pid:
            # npx/.cmd 包装器、node 子进程、gdb 拉起的被调试进程都要连带结束
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    capture_output=True, timeout=timeout,
                    creationflags=CREATE_NO_WINDOW)
            except Exception:
                pass
        elif pid:
            try:
                # Runners started with start_new_session=True own a separate
                # process group. Terminate the group so grandchildren cannot
                # survive after the Popen wrapper exits.
                pgid = os.getpgid(pid)
                if pgid > 1 and pgid != os.getpgrp():
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    proc.terminate()
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
        try:
            proc.wait(timeout=wait)
        except Exception:
            pass
    try:
        still = proc.poll() is None
    except Exception:
        still = False
    if still:
        try:
            if os.name != "nt" and pid:
                try:
                    pgid = os.getpgid(pid)
                except OSError:
                    pgid = 0
                if pgid > 1 and pgid != os.getpgrp():
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    proc.kill()
            else:
                proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass


def track(proc):
    with _tracked_lock:
        _tracked.add(proc)


def untrack(proc):
    with _tracked_lock:
        _tracked.discard(proc)


def kill_tracked(max_seconds=None):
    """结束登记在案的临时子进程（例如模型试跑运行器）。

    ``max_seconds`` is a total budget for the whole registry sweep.  Shutdown
    is often invoked from an application exit deadline, so allowing every
    tracked process to consume its own kill timeout could otherwise turn a
    nominally bounded shutdown into an unbounded wait when a worker is hung.
    Processes not reached before the budget expires remain tracked for a later
    retry and are counted as failed cleanup attempts.
    """
    deadline = None
    if max_seconds is not None:
        try:
            budget = max(0.0, float(max_seconds))
        except (TypeError, ValueError, OverflowError):
            budget = 0.0
        deadline = time.monotonic() + budget
    with _tracked_lock:
        procs = list(_tracked)
        _tracked.clear()
    attempted = alive_before = killed = failed = 0
    failed_procs = []
    for index, p in enumerate(procs):
        if deadline is not None and time.monotonic() >= deadline:
            # Keep the unvisited entries registered.  They may still be alive
            # and the next shutdown/status sweep must not lose ownership.
            failed_procs.extend(procs[index:])
            failed += len(procs) - index
            break
        attempted += 1
        try:
            was_alive = p.poll() is None
            alive_before += int(was_alive)
            if was_alive:
                if deadline is None:
                    kill_timeout = wait_timeout = 3.0
                else:
                    remaining = max(0.0, deadline - time.monotonic())
                    if remaining <= 0.0:
                        failed += 1
                        failed_procs.append(p)
                        continue
                    kill_timeout = min(3.0, remaining)
                    wait_timeout = min(1.0, remaining)
                kill_tree(p, timeout=kill_timeout, wait=wait_timeout)
                if p.poll() is None:
                    failed += 1
                    failed_procs.append(p)
                else:
                    killed += 1
        except Exception:
            failed += 1
            try:
                if p.poll() is None:
                    failed_procs.append(p)
            except Exception:
                pass
    # Preserve only processes that are still alive, so a failed cleanup stays
    # visible to the next resource snapshot and can be retried by the caller.
    if failed_procs:
        with _tracked_lock:
            for proc in failed_procs:
                _tracked.add(proc)
    with _cleanup_lock:
        _last_cleanup.update({
            "attempted": attempted, "alive_before": alive_before,
            "killed": killed, "failed": failed, "at": time.time(),
        })
    return {"attempted": attempted, "alive_before": alive_before,
            "killed": killed, "failed": failed}


def tracked_process_snapshot():
    """Return bounded lifecycle telemetry for explicitly tracked Popen objects.

    A dead weak-reference entry is reported as stale instead of being retained.
    The function never returns command lines or paths.
    """
    with _tracked_lock:
        procs = list(_tracked)
    rows = []
    for proc in procs[:128]:
        try:
            pid = int(getattr(proc, "pid", 0) or 0)
            alive = proc.poll() is None
        except Exception:
            pid, alive = 0, False
        rows.append({"pid": pid, "alive": bool(alive),
                     "rss": process_memory_bytes(pid) if alive and pid > 0 else 0})
    with _cleanup_lock:
        cleanup = dict(_last_cleanup)
    return {
        "count": len(rows),
        "truncated": len(procs) > len(rows),
        "alive": sum(1 for row in rows if row["alive"]),
        "stale": sum(1 for row in rows if not row["alive"]),
        "rows": rows,
        "last_cleanup": cleanup,
    }


def run_bounded(fn, timeout, name="cleanup"):
    """在后台线程里执行 fn 并最多等 timeout 秒；不向外抛异常。"""
    done = threading.Event()

    def run():
        try:
            fn()
        except Exception:
            pass
        finally:
            done.set()

    t = threading.Thread(target=run, name=name, daemon=True)
    t.start()
    return done.wait(max(0.0, timeout))


def child_pids(parent_pid=None, names=None):
    """枚举指定父进程（默认当前进程）的直接子进程 PID；可选按进程名过滤（不区分大小写）。"""
    if os.name != "nt":
        try:
            target_ppid = int(parent_pid if parent_pid is not None else os.getpid())
        except (TypeError, ValueError):
            return []
        want = {str(n).lower() for n in names} if names else None
        out = []
        # Keep this discovery bounded.  The resource endpoint only needs a
        # small process tree and must remain safe on hosts with a large /proc.
        try:
            with os.scandir("/proc") as entries:
                for entry in entries:
                    if len(out) >= 4096:
                        break
                    if not entry.name.isdigit():
                        continue
                    pid = int(entry.name)
                    if pid == os.getpid() or pid <= 0:
                        continue
                    try:
                        with open(f"/proc/{pid}/stat", "r", encoding="ascii", errors="ignore") as fh:
                            fields = fh.read().rsplit(")", 1)[-1].split()
                        if len(fields) < 2 or int(fields[1]) != target_ppid:
                            continue
                    except (OSError, ValueError, IndexError):
                        continue
                    if want is not None and process_name(pid).lower() not in want:
                        continue
                    out.append(pid)
        except OSError:
            return []
        return out
    target_ppid = int(parent_pid if parent_pid is not None else os.getpid())
    want = {n.lower() for n in names} if names else None
    try:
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
        parent_created = process_creation_token(target_ppid)
        out = []
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        try:
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                pid = int(entry.th32ProcessID)
                ppid = int(entry.th32ParentProcessID)
                if ppid == target_ppid and pid != os.getpid():
                    if want is None or str(entry.szExeFile or "").lower() in want:
                        # Guard against Windows PID reuse: a real child cannot
                        # predate its parent. Fail closed when protected OS
                        # processes deny creation-time queries (e.g. wininit).
                        if parent_created is not None:
                            child_created = process_creation_token(pid)
                            if child_created is None or child_created < parent_created:
                                ok = k32.Process32NextW(snap, ctypes.byref(entry))
                                continue
                        out.append(pid)
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            k32.CloseHandle(snap)
        return out
    except Exception:
        return []


def process_name(pid):
    """Return a short executable name for a PID when the OS permits it.

    Process telemetry is best effort.  A protected process can deny the query,
    so callers must keep handling an empty string.  The full executable path is
    deliberately not returned here to avoid leaking command-line locations in
    the status API.
    """
    try:
        target = int(pid)
    except (TypeError, ValueError):
        return ""
    if target <= 0:
        return ""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            k32 = _kernel32()
            if k32 is None:
                return ""
            h = k32.OpenProcess(0x1000, False, target)
            if not h:
                return ""
            try:
                query = getattr(k32, "QueryFullProcessImageNameW", None)
                if query is None:
                    return ""
                query.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                  wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
                query.restype = wintypes.BOOL
                buf = ctypes.create_unicode_buffer(32768)
                size = wintypes.DWORD(len(buf))
                if not query(h, 0, buf, ctypes.byref(size)):
                    return ""
                return os.path.basename(buf.value[:size.value])[:128]
            finally:
                k32.CloseHandle(h)
        except Exception:
            return ""
    try:
        link = os.readlink(f"/proc/{target}/exe")
        return os.path.basename(link)[:128]
    except Exception:
        return ""


def kill_children(parent_pid=None, names=None, timeout=2.5):
    """结束指定父进程下的全部（或指定名称的）直接子进程树。"""
    killed = 0
    for pid in child_pids(parent_pid=parent_pid, names=names):
        if kill_pid_tree(pid, timeout=timeout):
            killed += 1
    return killed


def cleanup_stale_temp(*, include_self=False):
    """删除已退出进程遗留的 stdin 重定向输出文件（按 pid 判断是否仍存活）。

    正常关机收尾时传 ``include_self=True``，在全部子进程已结束后一并清理
    当前进程自己创建的 ``takeapart_out_<pid>_*``，避免关机预算耗尽时漏删。
    """
    from .runtime_paths import cleanup_dead_aliases
    removed = cleanup_dead_aliases()
    # A force-killed Windows process can release its file handles a few
    # milliseconds after the process wait completes.  Retry only failed
    # removals, with a small fixed budget, so startup never turns into an
    # unbounded directory scan or sleep.
    attempts = 10 if include_self else 3
    retry_delay = 0.05 if include_self else 0.02
    for attempt in range(attempts):
        failed = []
        try:
            tmp = tempfile.gettempdir()
            with os.scandir(tmp) as it:
                for entry in it:
                    m = _OUT_RE.match(entry.name)
                    if not m:
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    pid = int(m.group(1))
                    # Files created before the marker was introduced retain
                    # the two-component form.  They are kept while the PID is
                    # live.  New files can be removed safely after PID reuse
                    # because the marker differs from the current marker.
                    marker = m.group(2) if m.group(3) else ""
                    is_own = pid == os.getpid() and (not marker or marker == _PROCESS_MARKER)
                    if is_own and not include_self:
                        continue
                    if not is_own:
                        alive = is_pid_alive(pid)
                        if alive and (not marker or marker == _PROCESS_MARKER):
                            continue
                    try:
                        os.remove(entry.path)
                        removed += 1
                    except OSError:
                        failed.append(entry.path)
        except OSError:
            break
        if not failed:
            break
        if attempt + 1 < attempts:
            time.sleep(retry_delay)
    return removed


def trim_process_memory():
    """触发 Python GC，并在 Windows 上收缩 CRT 堆与进程工作集空闲页，使已释放的大对象尽快归还系统。"""
    import gc
    gc.collect()
    if os.name != "nt":
        return
    try:
        import ctypes
        ctypes.cdll.msvcrt._heapmin()
    except Exception:
        pass
    try:
        import ctypes
        from ctypes import wintypes
        k32 = _kernel32()
        if k32 is not None:
            if not hasattr(k32, "_empty_ws_bound"):
                k32.GetCurrentProcess.restype = wintypes.HANDLE
                k32.GetCurrentProcess.argtypes = []
                psapi = ctypes.WinDLL("psapi", use_last_error=True)
                psapi.EmptyWorkingSet.argtypes = [wintypes.HANDLE]
                psapi.EmptyWorkingSet.restype = wintypes.BOOL
                k32._psapi = psapi
                k32._empty_ws_bound = True
            k32._psapi.EmptyWorkingSet(k32.GetCurrentProcess())
    except Exception:
        pass


def process_memory_bytes(pid=None):
    """Return the current working-set size for a process without adding a dependency.

    The Windows implementation closes the query handle on every call.  On other
    platforms ``resource`` is used as a best-effort fallback so the resource
    endpoint remains useful during development and CI.
    """
    try:
        target = int(pid if pid is not None else os.getpid())
    except (TypeError, ValueError):
        return 0
    if target <= 0:
        return 0
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            k32 = _kernel32()
            if k32 is None:
                return 0
            # PROCESS_QUERY_INFORMATION + PROCESS_VM_READ is required by
            # GetProcessMemoryInfo on older Windows builds.  Fall back to the
            # limited query right on locked-down hosts.
            h = k32.OpenProcess(0x0400 | 0x0010, False, target)
            if not h:
                h = k32.OpenProcess(0x1000, False, target)
            if not h:
                return 0
            try:
                psapi = getattr(k32, "_psapi_memory", None)
                if psapi is None:
                    psapi = ctypes.WinDLL("psapi", use_last_error=True)
                    k32._psapi_memory = psapi
                # The structure is local to keep this helper self-contained.
                # Rebind argtypes on every call because ctypes caches the
                # function object while the structure class is recreated.
                psapi.GetProcessMemoryInfo.argtypes = [
                    wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
                psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
                counters = PROCESS_MEMORY_COUNTERS()
                counters.cb = ctypes.sizeof(counters)
                if psapi.GetProcessMemoryInfo(h, ctypes.byref(counters), counters.cb):
                    return int(counters.WorkingSetSize)
            finally:
                k32.CloseHandle(h)
            return 0
        except Exception:
            return 0
    # Linux exposes a per-process current working set in /proc.  Reading it
    # first avoids returning the service's own RSS when a child PID is passed.
    try:
        with open(f"/proc/{target}/status", "r", encoding="ascii", errors="ignore") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    return int(parts[1]) * 1024 if len(parts) > 1 else 0
    except Exception:
        pass
    if target != os.getpid():
        return 0
    try:
        import resource
        value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        # ru_maxrss is bytes on macOS and KiB on Linux/BSD.
        return value if sys.platform == "darwin" else value * 1024
    except Exception:
        return 0


def process_peak_memory_bytes(pid=None):
    """Return the best-effort peak working set for a process in bytes."""
    try:
        target = int(pid if pid is not None else os.getpid())
    except (TypeError, ValueError):
        return 0
    if target <= 0:
        return 0
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ]
            k32 = _kernel32()
            if k32 is None:
                return 0
            h = k32.OpenProcess(0x0400 | 0x0010, False, target)
            if not h:
                h = k32.OpenProcess(0x1000, False, target)
            if not h:
                return 0
            try:
                psapi = getattr(k32, "_psapi_peak", None)
                if psapi is None:
                    psapi = ctypes.WinDLL("psapi", use_last_error=True)
                    k32._psapi_peak = psapi
                psapi.GetProcessMemoryInfo.argtypes = [
                    wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
                psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
                counters = PROCESS_MEMORY_COUNTERS()
                counters.cb = ctypes.sizeof(counters)
                if psapi.GetProcessMemoryInfo(h, ctypes.byref(counters), counters.cb):
                    return int(counters.PeakWorkingSetSize)
            finally:
                k32.CloseHandle(h)
        except Exception:
            return 0
        return 0
    try:
        with open(f"/proc/{target}/status", "r", encoding="ascii", errors="ignore") as fh:
            for line in fh:
                if line.startswith("VmHWM:"):
                    parts = line.split()
                    return int(parts[1]) * 1024 if len(parts) > 1 else 0
    except Exception:
        pass
    if target == os.getpid():
        try:
            import resource
            value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            return value if sys.platform == "darwin" else value * 1024
        except Exception:
            pass
    return 0


def process_cpu_seconds(pid=None):
    """Return user+kernel CPU seconds for a process, best effort and bounded."""
    try:
        target = int(pid if pid is not None else os.getpid())
    except (TypeError, ValueError):
        return 0.0
    if target <= 0:
        return 0.0
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            k32 = _kernel32()
            if k32 is None:
                return 0.0
            h = k32.OpenProcess(0x0400, False, target)
            if not h:
                h = k32.OpenProcess(0x1000, False, target)
            if not h:
                return 0.0
            try:
                creation = wintypes.FILETIME()
                exit_time = wintypes.FILETIME()
                kernel = wintypes.FILETIME()
                user = wintypes.FILETIME()
                query = getattr(k32, "GetProcessTimes", None)
                if query is None:
                    return 0.0
                query.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME),
                                  ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
                                  ctypes.POINTER(wintypes.FILETIME)]
                query.restype = wintypes.BOOL
                if not query(h, ctypes.byref(creation), ctypes.byref(exit_time),
                             ctypes.byref(kernel), ctypes.byref(user)):
                    return 0.0
                def ticks(ft):
                    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)
                return round((ticks(kernel) + ticks(user)) / 10_000_000.0, 6)
            finally:
                k32.CloseHandle(h)
        except Exception:
            return 0.0
    try:
        if target == os.getpid():
            import resource
            usage = resource.getrusage(resource.RUSAGE_SELF)
            return round(float(usage.ru_utime) + float(usage.ru_stime), 6)
        with open(f"/proc/{target}/stat", "r", encoding="ascii", errors="ignore") as fh:
            fields = fh.read().rsplit(")", 1)[-1].split()
            ticks = int(os.sysconf("SC_CLK_TCK") or 100)
            return round((int(fields[11]) + int(fields[12])) / max(1, ticks), 6)
    except Exception:
        return 0.0


def process_snapshot(pid=None):
    """Return current/peak RSS and CPU time without exposing process paths."""
    try:
        target = int(pid if pid is not None else os.getpid())
    except (TypeError, ValueError):
        target = 0
    if target <= 0:
        return {"pid": target, "rss": 0, "peak_rss": 0, "cpu_seconds": 0.0}
    return {
        "pid": target,
        "rss": process_memory_bytes(target),
        "peak_rss": process_peak_memory_bytes(target),
        "cpu_seconds": process_cpu_seconds(target),
    }


def process_tree_memory(parent_pid=None, limit=128):
    """Return a bounded snapshot of the process tree and its working sets."""
    root = int(parent_pid if parent_pid is not None else os.getpid())
    queue = [root]
    seen = {root}
    rows = []
    max_rows = max(1, int(limit or 128))
    truncated = False
    while queue and len(rows) < max_rows:
        parent = queue.pop(0)
        children = child_pids(parent_pid=parent)
        for pid in children:
            if pid in seen:
                continue
            seen.add(pid)
            info = process_snapshot(pid)
            rows.append({"pid": pid, "ppid": parent, "name": process_name(pid),
                         "rss": info["rss"], "peak_rss": info["peak_rss"],
                         "cpu_seconds": info["cpu_seconds"]})
            queue.append(pid)
            if len(rows) >= max_rows:
                truncated = True
                break
    main_info = process_snapshot(root)
    return {"pid": root, "rss": main_info["rss"], "peak_rss": main_info["peak_rss"],
            "cpu_seconds": main_info["cpu_seconds"], "children": rows,
            "children_truncated": truncated,
            "total_rss": main_info["rss"] + sum(int(r.get("rss") or 0) for r in rows),
            "total_peak_rss": main_info["peak_rss"] + sum(int(r.get("peak_rss") or 0) for r in rows),
            "total_cpu_seconds": round(main_info["cpu_seconds"] +
                                        sum(float(r.get("cpu_seconds") or 0) for r in rows), 6)}


def start_exit_watchdog(timeout_sec=12.0, exit_code=0):
    """启动不可逆的硬退出看门狗：一旦进入关窗收尾流程，超时仍卡在 CLR/线程终结器中则强制 os._exit。"""
    def _boom():
        time.sleep(max(1.0, float(timeout_sec)))
        os._exit(int(exit_code))

    t = threading.Thread(target=_boom, name="takeapart-exit-watchdog", daemon=True)
    t.start()
    return t
