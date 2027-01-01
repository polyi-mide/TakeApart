"""Parent-side manager for the Ghidra static-analysis worker process."""

import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid

from pathlib import Path

from . import lifecycle
from .runtime_paths import directory_alias, runtime_dir

BASE_DIR = Path(__file__).resolve().parent.parent
WORKER = Path(__file__).resolve().parent / "ghidra_worker.py"


def engine_ready() -> bool:
    """Ghidra 内核 + PyGhidra 绑定是否已就位。"""
    root = BASE_DIR / "vendor"
    return (root / "ghidra" / "support" / "analyzeHeadless.bat").exists()


def engine_hint() -> str:
    return ("缺少 Ghidra 内核。请先执行一次 scripts\\fetch-ghidra.ps1"
            "（自动下载 Ghidra 与 JDK 到 vendor\\ghidra、vendor\\jdk，约 600 MB）")


# ---------------- JVM 堆策略 ----------------
# 按物理内存与文件大小自动选 -Xmx，避免一个小样本突然申请整机大半内存；
# 自动分析仍 OOM 时由父进程重启 worker、放大堆后重试。
MIN_HEAP_BYTES = 1536 * 1024 ** 2
MAX_HEAP_BYTES = 4 * 1024 ** 3
MAX_OOM_RETRIES = 2
MAX_IPC_RESPONSE_BYTES = 128 * 1024 * 1024
# Bound a hostile or malformed sample's reservation of the sole Ghidra
# worker.  The UI can still cancel an active job through lifecycle controls.
MAX_OPEN_SECONDS = 300
MAX_DECOMPILE_SECONDS = 180
_HEAP_ALIGN = 256 * 1024 ** 2


_RAM_TOTAL = 0


def total_ram_bytes():
    global _RAM_TOTAL
    if _RAM_TOTAL:
        return _RAM_TOTAL
    try:
        if os.name == "nt":
            import ctypes

            class _MemStatus(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            st = _MemStatus()
            st.dwLength = ctypes.sizeof(_MemStatus)
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MemStatus)]
            k32.GlobalMemoryStatusEx.restype = ctypes.c_int
            if k32.GlobalMemoryStatusEx(ctypes.byref(st)):
                _RAM_TOTAL = int(st.ullTotalPhys)
                return _RAM_TOTAL
        else:
            _RAM_TOTAL = int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"))
            return _RAM_TOTAL
    except Exception:
        pass
    _RAM_TOTAL = 8 * 1024 ** 3
    return _RAM_TOTAL


def parse_heap(text):
    """把 2g / 4096m / 1.5g 解析成字节数；非法返回 0。"""
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*([kmgt]?)b?\s*$", str(text or ""), re.I)
    if not m:
        return 0
    unit = (m.group(2) or "").lower()
    mult = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}[unit]
    try:
        value = float(m.group(1)) * mult
        if not math.isfinite(value) or value <= 0:
            return 0
        return int(value)
    except (OverflowError, ValueError):
        return 0


def _ram_value(value):
    """Coerce optional RAM overrides without letting NaN/Inf poison heap math."""
    if value is None:
        return total_ram_bytes()
    try:
        number = float(value)
        if not math.isfinite(number) or number <= 0:
            return total_ram_bytes()
        return min(int(number), 1 << 60)
    except (TypeError, ValueError, OverflowError):
        return total_ram_bytes()


def fmt_heap(n):
    n = int(n)
    if n >= 1024 ** 3 and n % (1024 ** 3) == 0:
        return "%dg" % (n // (1024 ** 3))
    if n % (1024 ** 2) == 0:
        return "%dm" % (n // (1024 ** 2))
    return "%dg" % max(1, n // (1024 ** 3))


def heap_cap(ram=None):
    ram = _ram_value(ram)
    return max(1024 ** 3, min(int(ram * 0.30), MAX_HEAP_BYTES))


def pick_heap(file_size=0, boost=0, ram=None, env_value=None):
    """选 JVM 最大堆：按物理内存给出 1.5–2.5 GB 的基线。
    大于 16 MiB 的样本只提高到最多 3 GB，OOM 重试仍受 30% RAM / 4 GB 上限约束。"""
    ram = _ram_value(ram)
    cap = heap_cap(ram)
    start = parse_heap(env_value) if env_value else 0
    try:
        sample_size = max(0, int(file_size or 0))
    except (TypeError, ValueError, OverflowError):
        sample_size = 0
    if start <= 0:
        if sample_size > 16 * 1024 ** 2:
            start = min(3 * 1024 ** 3, max(2 * 1024 ** 3, int(ram * 0.20)))
        else:
            start = min(max(MIN_HEAP_BYTES, int(ram * 0.15)), 2560 * 1024 ** 2)
    heap = min(start, cap)
    try:
        retry_count = max(0, min(int(boost), 32))
    except (TypeError, ValueError, OverflowError):
        retry_count = 0
    for _ in range(retry_count):
        heap = min(cap, int(heap * 1.5))
    heap = max(1024 ** 2, (heap // _HEAP_ALIGN) * _HEAP_ALIGN)
    return fmt_heap(heap)


def _is_oom_error(message):
    text = str(message or "")
    return ("OutOfMemoryError" in text or "Java heap space" in text
            or "GC overhead limit exceeded" in text)


def ascii_root() -> Path:
    # A leading dot in any project path component is rejected by Ghidra.
    return directory_alias(BASE_DIR)


class StaticBusy(RuntimeError):
    pass


class NoStaticProgram(RuntimeError):
    pass


class StaticEngine:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.data_dir / "static_worker.log"
        self._lock = threading.RLock()
        self._transition = threading.Lock()
        self._exporting = False
        self._proc = None
        self._listener = None
        self._conn = None
        self._file = None
        self._token = None
        self._next_id = 1
        self.meta = None
        self.file_path = None
        self.job = {"state": "idle"}
        self._job_thread = None
        self._heap_boost = 0  # 自动分析 OOM 后的放大堆次数
        self._shutting_down = False
        self._abort_open = False
        self.hwmap_overlay = None  # 可选的设备树 (.dtb/.dts) / SVD 外设映射载荷，打开新目标时自动挂载
        self.rev = 0  # 改名/注释/补丁/存库后自增，供上层缓存判断数据是否已变化

    # ---------------- worker lifecycle ----------------
    def _env(self, root: Path):
        env = os.environ.copy()
        env["PYTHONNOUSERSITE"] = "1"
        vendor = root / "vendor"
        if (vendor / "ghidra" / "support" / "analyzeHeadless.bat").exists():
            env["GHIDRA_INSTALL_DIR"] = str(vendor / "ghidra")
        if (vendor / "jdk" / "bin" / "java.exe").exists():
            env["JAVA_HOME"] = str(vendor / "jdk")
            # LaunchSupport invokes java by name even with JAVA_HOME configured.
            env["PATH"] = str(vendor / "jdk" / "bin") + os.pathsep + env.get("PATH", "")
        if os.name == "nt":
            profile = runtime_dir() / "ghidra-profile"
            profile.mkdir(exist_ok=True)
            env["APPDATA"] = env["LOCALAPPDATA"] = str(profile)
            env["TEMP"] = env["TMP"] = str(profile)
        env["TAKEAPART_ROOT"] = str(root)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env["TAKEAPART_DATA_DIR"] = str(directory_alias(self.data_dir))
        return env

    def _cleanup_stale_projects(self):
        # 上次被强杀/崩溃的 worker 来不及删自己的工程目录，按 pid 清理遗留
        root = self.data_dir / "db" / "projects"
        try:
            entries = list(root.iterdir())
        except OSError:
            return
        for p in entries:
            m = re.match(r"^p(\d+)_\d+$", p.name)
            if not m or not p.is_dir():
                continue
            pid = int(m.group(1))
            if pid == os.getpid() or lifecycle.is_pid_alive(pid):
                continue
            shutil.rmtree(p, ignore_errors=True)

    def _spawn(self):
        if self._shutting_down or self._abort_open:
            raise RuntimeError("静态分析已取消")
        if not engine_ready():
            raise RuntimeError(engine_hint())
        self._cleanup_stale_projects()
        root = ascii_root()
        python = root / "vendor" / "python" / "python.exe"
        if not python.exists():
            python = Path(sys.executable)
        worker = root / "takeapart" / "ghidra_worker.py"
        if not worker.exists():
            worker = WORKER
        if self.log_path.exists() and self.log_path.stat().st_size > 8 * 1024 * 1024:
            try:
                self.log_path.unlink()
            except OSError:
                pass
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.25)
        port = listener.getsockname()[1]
        token = uuid.uuid4().hex
        self._listener = listener
        try:
            proc = subprocess.Popen(
                [str(python), str(worker), str(port), token, str(self.log_path), str(os.getpid())],
                # RPC uses the loopback socket. Inheriting a busy Windows stdin
                # pipe can stall Python startup before the worker sends hello.
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd=str(root), env=self._env(root),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                # On POSIX this gives the worker its own process group so a
                # forced close cannot leave Ghidra/JVM descendants behind.
                # Windows uses the existing lifecycle tree-kill path.
                start_new_session=(os.name != "nt"),
            )
        except Exception:
            listener.close()
            self._listener = None
            raise
        # 立即登记 self._proc：若在握手期间用户点了“关闭”或退出程序，force_kill 能直接杀掉刚派生的子进程并打断 accept
        self._proc = proc
        # Keep the worker in the process lifecycle registry as well.  This is
        # the last-resort owner when an open/handshake path loses its engine
        # reference during shutdown.
        lifecycle.track(proc)
        if self._shutting_down or self._abort_open:
            try:
                listener.close()
            except Exception:
                pass
            self._listener = None
            self.force_kill()
            raise RuntimeError("静态分析已取消")
        try:
            deadline = time.perf_counter() + 30
            while True:
                try:
                    conn, _ = listener.accept()
                    break
                except socket.timeout:
                    if proc.poll() is not None or time.perf_counter() >= deadline:
                        raise
        except (socket.timeout, OSError):
            rc = proc.poll()
            if self._proc is proc:
                self._proc = None
            if proc.poll() is None:
                lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
            self._sync_proc_tracking(proc)
            if self._shutting_down or self._abort_open:
                raise RuntimeError("静态分析已取消")
            if rc is not None:
                raise RuntimeError(f"静态分析 worker 提前退出 (rc={rc})，日志: {self.log_path}")
            raise RuntimeError(
                "静态分析 worker 启动超时（30 秒）。请检查 vendor\\ghidra 与 "
                "vendor\\jdk 是否完整，日志: " + str(self.log_path))
        finally:
            self._listener = None
            try:
                listener.close()
            except Exception:
                pass
        conn.settimeout(10.0)
        f = conn  # No buffered file lock or makefile reference during cancellation.
        self._conn = conn
        self._file = f
        if self._shutting_down or self._abort_open:
            self.force_kill()
            raise RuntimeError("静态分析已取消")
        try:
            hello = self._read_reply(f, conn, time.perf_counter() + 10, limit=8192)
            info = json.loads(hello.decode("utf-8"))
            if not isinstance(info, dict):
                raise ValueError("invalid worker greeting")
        except Exception:
            self.force_kill()
            if self._shutting_down or self._abort_open:
                raise RuntimeError("静态分析已取消")
            raise RuntimeError("静态分析 worker 握手失败，日志: " + str(self.log_path))
        if info.get("token") != token:
            self.force_kill()
            raise RuntimeError("静态分析 worker 握手校验失败")
        if self._shutting_down or self._abort_open:
            self.force_kill()
            raise RuntimeError("静态分析已取消")
        self._token = token
        return info

    def _ensure(self):
        if self._shutting_down or self._abort_open:
            raise RuntimeError("静态分析已取消")
        if self.alive() and self._file is not None:
            return
        self._kill()
        self._spawn()

    @staticmethod
    def _close_ipc(f, conn):
        if conn is not None:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
        # Never close a buffered reader here. The receiving thread owns it
        # until read1 returns. Production RPC uses the socket directly.
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def worker_pid(self):
        proc = self._proc
        return proc.pid if proc is not None and proc.poll() is None else None

    def _invalidate_target(self, error=None):
        self.meta = None
        self.file_path = None
        # Active opens own their final state, including OOM retries and cancellation.
        if self.job.get("state") == "done":
            self.job = ({**self.job, "state": "error", "meta": None,
                         "finished": time.time(), "error": error}
                        if error else {"state": "idle"})

    def _kill(self, error=None):
        self._invalidate_target(error)
        lst, f, conn, proc = self._listener, self._file, self._conn, self._proc
        self._listener = None
        self._file = None
        self._conn = None
        self._proc = None
        if lst is not None:
            try:
                lst.close()
            except Exception:
                pass
        self._close_ipc(f, conn)
        if proc is not None:
            lifecycle.kill_tree(proc, timeout=4.0, wait=1.5)
            self._sync_proc_tracking(proc)

    @staticmethod
    def _sync_proc_tracking(proc):
        """Retain a worker only when a kill attempt could not end it."""
        if proc is None:
            return
        try:
            if proc.poll() is None:
                lifecycle.track(proc)
            else:
                lifecycle.untrack(proc)
        except Exception:
            # A process object that cannot be queried must remain owned so a
            # later lifecycle sweep gets another chance to terminate it.
            lifecycle.track(proc)

    def alive(self):
        proc = self._proc
        if proc is None:
            return False
        try:
            running = proc.poll() is None
        except Exception:
            running = True
        if not running:
            lifecycle.untrack(proc)
        return running

    # ---------------- request ----------------
    def request(self, cmd, args=None, timeout=None):
        with self._lock:
            self._ensure()
            if timeout is None:
                if cmd == "open":
                    timeout = MAX_OPEN_SECONDS
                elif cmd == "decompile_all":
                    timeout = MAX_DECOMPILE_SECONDS
                else:
                    timeout = 120
            # Use one high-resolution clock throughout. On Windows before Python
            # 3.13 monotonic() can miss a late reply within a 15.6 ms tick.
            deadline = time.perf_counter() + timeout
            if cmd == "open":
                # Java discovery and JVM boot must not inherit the much longer
                # analysis timeout. A failed launcher cannot be reused safely.
                try:
                    self._exchange("init_jvm", {"xmx": (args or {}).get("xmx", "")},
                                   min(90, timeout), deadline)
                except Exception:
                    self._kill()
                    raise
            return self._exchange(cmd, args, timeout, deadline)

    @staticmethod
    def _read_reply(stream, conn, deadline, limit=None):
        # One JSON line per request. Partial reads never renew the deadline.
        data = bytearray()
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise socket.timeout()
            size = min(65536, limit - len(data)) if limit is not None else 65536
            if stream is conn:
                # A Windows recv already in flight may outlive shutdown().
                conn.settimeout(min(remaining, .2))
                try:
                    chunk = conn.recv(size)
                except socket.timeout:
                    continue
            else:
                conn.settimeout(remaining)
                chunk = stream.read1(size)
            if time.perf_counter() >= deadline:
                raise socket.timeout()
            if not chunk:
                return b""
            data.extend(chunk)
            if b"\n" in chunk:
                return data
            if limit is not None and len(data) >= limit:
                raise ValueError("worker greeting too long")

    def _exchange(self, cmd, args, timeout, deadline=None):
        stream, conn = self._file, self._conn
        if not stream or not conn:
            raise RuntimeError("静态分析已取消")
        end = time.perf_counter() + timeout
        deadline = end if deadline is None else min(end, deadline)
        rid = self._next_id
        self._next_id += 1
        msg = {"id": rid, "cmd": cmd, "args": args or {}}
        try:
            payload = (json.dumps(msg) + "\n").encode("utf-8")
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise socket.timeout()
            conn.settimeout(remaining)
            conn.sendall(payload)
            line = self._read_reply(stream, conn, deadline, limit=MAX_IPC_RESPONSE_BYTES)
        except socket.timeout as exc:
            error = f"静态分析 {cmd} 超时（{timeout:g} 秒），已停止 worker，请重新打开目标"
            self._kill(error)
            raise RuntimeError(error) from exc
        except Exception as e:
            if self._abort_open or self._shutting_down:
                raise StaticBusy("静态分析已取消") from e
            self._kill()
            raise RuntimeError(f"与静态分析 worker 通信中断: {e}。日志: {self.log_path}") from e
        if self._abort_open or self._shutting_down:
            raise StaticBusy("静态分析已取消")
        if not line:
            proc = self._proc
            rc = proc.poll() if proc else None
            self._kill()
            raise RuntimeError(
                f"静态分析 worker 已退出 (rc={rc})。日志: {self.log_path}")
        try:
            resp = json.loads(line.decode("utf-8"))
        except Exception as e:
            self._kill()
            raise RuntimeError(f"静态分析 worker 返回非法数据: {e}")
        if not isinstance(resp, dict) or resp.get("id") != rid:
            self._kill()
            raise RuntimeError("静态分析 worker 响应错乱")
        if not resp.get("ok"):
            if resp.get("error") == "尚未打开文件":
                raise NoStaticProgram(resp["error"])
            raise RuntimeError(resp.get("error") or "未知错误")
        if cmd in ("rename", "comment", "patch", "save", "apply_hwmap"):
            self.rev += 1
        return resp.get("data")

    # ---------------- open job ----------------
    def _heap_for(self, path, boost=None):
        size = 0
        try:
            size = os.path.getsize(path)
        except OSError:
            pass
        env_value = os.environ.get("TAKEAPART_JVM_XMX") or ""
        b = self._heap_boost if boost is None else boost
        return pick_heap(size, b, env_value=env_value)

    def _open_with_retry(self, path, proc="", base=0, entry=0, on_retry=None):
        """打开并自动分析；遇到 Java 堆 OOM 时重启 worker、放大 -Xmx 后重试。"""
        if not proc and Path(path).is_file():
            with open(path, "rb") as fh:
                head = fh.read(20)
            if len(head) == 20 and head[:4] == b"\x7fELF" and head[5] in (1, 2):
                machine = int.from_bytes(head[18:20], "little" if head[5] == 1 else "big")
                name = {22: "S390", 189: "MicroBlaze"}.get(machine)
                processors = BASE_DIR / "vendor/ghidra/Ghidra/Processors"
                if name and not (processors / name).is_dir():
                    raise RuntimeError(f"当前 Ghidra 未安装 {name} 处理器模块，请使用原生分析（部分架构仅支持头部识别）")
        while True:
            if self._shutting_down or self._abort_open:
                raise RuntimeError("静态分析已取消")
            heap = self._heap_for(path)
            open_args = {"path": path, "proc": proc, "base": base,
                         "entry": entry, "xmx": heap}
            if isinstance(self.hwmap_overlay, dict) and self.hwmap_overlay.get("peripherals"):
                open_args["hwmap"] = self.hwmap_overlay
            try:
                res = self.request("open", open_args, timeout=None)
                self._heap_boost = 0  # 本次成功后恢复默认堆，避免一次 OOM 让后续所有文件都吃大堆
                return res
            except RuntimeError as e:
                if self._shutting_down or self._abort_open:
                    raise RuntimeError("静态分析已取消")
                if not _is_oom_error(e):
                    raise
                nxt = self._heap_for(path, self._heap_boost + 1)
                if (parse_heap(nxt) <= parse_heap(heap)
                        or self._heap_boost >= MAX_OOM_RETRIES):
                    raise RuntimeError(
                        "Ghidra 自动分析内存不足（%s）。JVM 堆上限已为 %s；"
                        "请关闭占用内存的程序后重试，或设置环境变量 TAKEAPART_JVM_XMX（如 8g）再启动 TakeApart。"
                        % (e, heap))
                self._heap_boost += 1
                # 结束当前 worker（释放堆与半成品工程），下一次请求会用更大的堆重启
                self._kill()
                if on_retry:
                    try:
                        on_retry(self._heap_boost, heap, nxt)
                    except Exception:
                        pass

    def _should_reset_worker(self, path):
        """切换到不同目标（或旧 worker 状态不明）时结束旧 worker，立即归还 JVM 堆与原生内存。"""
        if not self.alive():
            return False
        prev = ""
        if isinstance(self.meta, dict):
            prev = str(self.meta.get("path") or "")
        prev = prev or str(self.file_path or "") or str((self.job or {}).get("path") or "")
        if not prev:
            return True
        try:
            return os.path.normcase(os.path.abspath(prev)) != os.path.normcase(os.path.abspath(path))
        except OSError:
            return prev != path

    def start_open(self, path: str, proc: str = "", base: int = 0, entry: int = 0):
        if not self._transition.acquire(False):
            raise StaticBusy("静态引擎正在切换目标")
        try:
            jt = self._job_thread
            if jt is not None and jt.is_alive() and self._abort_open:
                jt.join(timeout=3.0)
            if not self._lock.acquire(False):
                raise StaticBusy("静态分析正在进行，请稍候")
            try:
                if self._job_thread and self._job_thread.is_alive():
                    raise StaticBusy("上一任务正在结束，请稍候")
                return self._start_open(path, proc, base, entry)
            finally:
                self._lock.release()
        finally:
            self._transition.release()

    def _start_open(self, path, proc, base, entry):
        path = os.path.abspath(path)
        if not os.path.exists(path):
            raise RuntimeError(f"文件不存在: {path}")
        if not engine_ready():
            raise RuntimeError(engine_hint())
        if self.busy():
            raise StaticBusy("已有一个打开/分析任务在进行")
        self._shutting_down = False
        self._abort_open = False
        reset_worker = self._should_reset_worker(path)
        self.job = {"state": "running", "path": path,
                    "started": time.time(), "meta": None, "error": None}

        def work():
            def note_retry(attempt, old, new):
                with self._lock:
                    if self.job.get("state") == "running":
                        note = "内存不足，已放大堆到 %s 重试（%d/%d）" % (new, attempt, MAX_OOM_RETRIES)
                        self.job = {**self.job, "note": note}
            try:
                if reset_worker:
                    # 不同目标不复用旧 JVM：Ghidra 的原生内存/元空间不会随对象回收而下降，
                    # 结束整棵 worker 后由新进程重新分析（同一路径重开仍复用热 JVM）。
                    self._kill()
                    self._heap_boost = 0
                meta = self._open_with_retry(path, proc, base, entry, on_retry=note_retry)
                with self._lock:
                    if self._abort_open or self._shutting_down:
                        self.meta = None
                        self.file_path = None
                        self.job = {"state": "idle"}
                    else:
                        self.meta = meta
                        self.file_path = path
                        self.job = {"state": "done", "path": path,
                                    "started": self.job.get("started", time.time()),
                                    "finished": time.time(), "meta": meta, "error": None}
            except Exception as e:
                with self._lock:
                    self._kill()
                    self.meta = None
                    self.file_path = None
                    if self._abort_open or self._shutting_down:
                        self.job = {"state": "idle"}
                    else:
                        self.job = {"state": "error", "path": path,
                                    "started": self.job.get("started", time.time()),
                                    "finished": time.time(), "meta": None,
                                    "error": str(e)}
        t = threading.Thread(target=work, name="static-open", daemon=True)
        self._job_thread = t
        t.start()
        return {"job": "open", "state": "running"}

    def open_sync(self, path: str):
        path = os.path.abspath(path)
        if not os.path.exists(path):
            raise RuntimeError(f"文件不存在: {path}")
        self._shutting_down = False
        self._abort_open = False
        started = time.time()
        try:
            meta = self._open_with_retry(path)
        except Exception:
            self._kill()
            raise
        with self._lock:
            self.meta = meta
            self.file_path = path
            self.job = {"state": "done", "path": path, "started": started,
                        "finished": time.time(), "meta": meta, "error": None}
        return meta

    def job_status(self):
        # Writers publish a new dictionary for every transition. Never wait on
        # the IPC lock to poll progress, including while a worker is hung.
        job = self.job.copy()
        if self._exporting:
            job["operation"] = "export_c"
            job["busy"] = True
        if job.get("state") == "running":
            job["elapsed"] = round(time.time() - job.get("started", time.time()), 1)
        return job

    def busy(self):
        return self._exporting or self.job.get("state") == "running"

    def call(self, cmd, args=None):
        if self.busy():
            raise StaticBusy("静态分析正在进行，请稍候")
        if not self.meta and cmd not in ("ping", "open", "close", "quit"):
            raise NoStaticProgram("尚未打开文件")
        if cmd != "decompile_all":
            return self.request(cmd, args or {})
        if not self._lock.acquire(False):
            raise StaticBusy("静态分析正在进行，请稍候")
        try:
            if self.busy() or self._abort_open or not self.meta:
                raise StaticBusy("静态目标已变化，请重试")
            self._exporting = True
            try:
                return self.request(cmd, args or {})
            finally:
                self._exporting = False
        finally:
            self._lock.release()

    def save_db(self, out_path: str = ""):
        if not self.meta:
            raise NoStaticProgram("尚未打开文件")
        if not out_path:
            src = self.meta.get("path") or self.file_path or "program"
            stem = Path(src).stem
            self.data_dir.joinpath("db").mkdir(parents=True, exist_ok=True)
            out_path = str(self.data_dir / "db" / f"{stem}.gzf")
        return self.call("save", {"path": out_path})

    def force_kill(self):
        """不拿锁、不等 worker 回应，直接整棵结束（退出收尾/卡死兜底用）。"""
        lst, f, conn, proc = self._listener, self._file, self._conn, self._proc
        self._listener = None
        self._file = None
        self._conn = None
        self._proc = None
        self._invalidate_target()
        if lst is not None:
            try:
                lst.close()
            except Exception:
                pass
        self._close_ipc(f, conn)
        if proc is not None:
            lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
            self._sync_proc_tracking(proc)
        self._cleanup_stale_projects()

    def cancel_and_close(self, timeout=1.5):
        """用户主动关闭静态目标（即使正在自动分析中也能立即中断并释放数 GB JVM 内存）。"""
        with self._transition:
            self._cancel_and_close(timeout)

    def _cancel_and_close(self, timeout):
        self._abort_open = True
        wait = max(0.2, float(timeout))
        join_wait = max(wait, 4.5)
        if self.busy():
            self.force_kill()
            jt = self._job_thread
            if jt is not None and jt.is_alive():
                jt.join(timeout=join_wait)
            # Wait briefly for an interrupted RPC thread (e.g. export_c) to unwind
            # and clear _exporting/_lock so an immediate reopen does not race with 409.
            if self._lock.acquire(timeout=join_wait):
                self._lock.release()
        else:
            self.shutdown(timeout=timeout, permanent=False)
            jt = self._job_thread
            if jt is not None and jt.is_alive():
                jt.join(timeout=join_wait)
            if self._lock.acquire(timeout=join_wait):
                self._lock.release()
        self.meta = None
        self.file_path = None
        self.job = {"state": "idle"}

    def shutdown(self, timeout=2.0, permanent=True):
        """退出时释放 Ghidra worker。先短暂尝试优雅退出，拿不到锁或超时就强杀。"""
        if permanent:
            self._shutting_down = True
        self._abort_open = True
        acquired = False
        graceful = False
        wait_timeout = False
        had_proc = self._proc is not None
        try:
            acquired = self._lock.acquire(timeout=0.2)
            if acquired and self.alive() and not self.busy():
                f, proc = self._file, self._proc
                if f is not None:
                    try:
                        # quit 会触发 worker 关闭工程并删除临时工程目录（不保存到磁盘）
                        line = json.dumps({"id": 0, "cmd": "quit", "args": {}}) + "\n"
                        f.settimeout(max(.01, timeout))
                        f.sendall(line.encode("utf-8"))
                    except Exception:
                        pass
                if proc is not None:
                    try:
                        proc.wait(timeout=timeout)
                        graceful = proc.poll() is not None
                    except Exception:
                        wait_timeout = True
        except Exception:
            pass
        finally:
            if acquired:
                try:
                    self._lock.release()
                except Exception:
                    pass
        if not acquired:
            # Lock contention is observable by the caller, while force_kill
            # remains the final bounded cleanup path.
            wait_timeout = False
        self.force_kill()
        return {
            "graceful": bool(graceful),
            "wait_timeout": bool(wait_timeout),
            "lock_timeout": not bool(acquired),
            "force_killed": bool(had_proc and not graceful),
            "cleanup_errors": [],
        }
