"""进程与临时资源生命周期：退出时自动释放占用，不靠手动清理。

- Windows 上给主进程挂一个 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 的 Job Object，
  之后派生的所有子进程（Ghidra worker/JVM、gdb 与被调试程序、llama-server、
  MCP 服务树、WebView2/Edge 窗口等）默认都归这个 Job 管。主进程正常退出、
  崩溃或被任务管理器强杀时，系统都会把整棵进程树结束掉。
- 提供统一的进程树终止、临时文件清理与有超时上限的收尾执行器。
"""

import os
import re
import signal
import subprocess
import tempfile
import threading
import time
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
_tracked_lock = threading.Lock()
_k32 = None
_k32_lock = threading.Lock()
_stale_temp_cleaned = False
_stale_temp_lock = threading.Lock()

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
        deadline = time.time() + min(2.0, timeout)
        while time.time() < deadline:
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


def kill_tracked():
    """结束登记在案的临时子进程（例如模型试跑运行器）。"""
    with _tracked_lock:
        procs = list(_tracked)
        _tracked.clear()
    for p in procs:
        try:
            kill_tree(p, timeout=3.0, wait=1.0)
        except Exception:
            pass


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
        return []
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
                    query = k32.QueryFullProcessImageNameW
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


def cleanup_stale_temp():
    """删除已退出进程遗留的 stdin 重定向输出文件（按 pid 判断是否仍存活）。"""
    removed = 0
    # A force-killed Windows process can release its file handles a few
    # milliseconds after the process wait completes.  Retry only failed
    # removals, with a small fixed budget, so startup never turns into an
    # unbounded directory scan or sleep.
    for attempt in range(3):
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
                    if pid == os.getpid() and (not marker or marker == _PROCESS_MARKER):
                        continue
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
        if attempt < 2:
            time.sleep(0.02)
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
    try:
        import resource
        value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        return value * (1024 if value < 1024 * 1024 else 1)
    except Exception:
        return 0


def process_tree_memory(parent_pid=None, limit=128):
    """Return a bounded snapshot of the process tree and its working sets."""
    root = int(parent_pid if parent_pid is not None else os.getpid())
    queue = [root]
    seen = {root}
    rows = []
    while queue and len(rows) < max(1, int(limit or 128)):
        parent = queue.pop(0)
        children = child_pids(parent_pid=parent)
        for pid in children:
            if pid in seen:
                continue
            seen.add(pid)
            rows.append({"pid": pid, "ppid": parent, "name": process_name(pid),
                         "rss": process_memory_bytes(pid)})
            queue.append(pid)
            if len(rows) >= max(1, int(limit or 128)):
                break
    main = process_memory_bytes(root)
    return {"pid": root, "rss": main, "children": rows,
            "total_rss": main + sum(int(r.get("rss") or 0) for r in rows)}


def start_exit_watchdog(timeout_sec=12.0, exit_code=0):
    """启动不可逆的硬退出看门狗：一旦进入关窗收尾流程，超时仍卡在 CLR/线程终结器中则强制 os._exit。"""
    def _boom():
        time.sleep(max(1.0, float(timeout_sec)))
        os._exit(int(exit_code))

    t = threading.Thread(target=_boom, name="takeapart-exit-watchdog", daemon=True)
    t.start()
    return t
