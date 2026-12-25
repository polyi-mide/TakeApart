"""Parent-side manager for the Ghidra static-analysis worker process."""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from pathlib import Path

from . import lifecycle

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
# 按物理内存与文件大小自动选 -Xmx（上限 min(物理内存 50%, 8 GB)）；
# 自动分析仍 OOM 时由父进程重启 worker、放大堆后重试。
MIN_HEAP_BYTES = 2 * 1024 ** 3
MAX_HEAP_BYTES = 8 * 1024 ** 3
MAX_OOM_RETRIES = 2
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
    return int(float(m.group(1)) * mult)


def fmt_heap(n):
    n = int(n)
    if n >= 1024 ** 3 and n % (1024 ** 3) == 0:
        return "%dg" % (n // (1024 ** 3))
    if n % (1024 ** 2) == 0:
        return "%dm" % (n // (1024 ** 2))
    return "%dg" % max(1, n // (1024 ** 3))


def heap_cap(ram=None):
    ram = int(ram or total_ram_bytes())
    return max(1024 ** 3, min(int(ram * 0.5), MAX_HEAP_BYTES))


def pick_heap(file_size=0, boost=0, ram=None, env_value=None):
    """选 JVM 最大堆：小文件默认 max(2 GB, 25% 物理内存) 且不超过 4 GB，
    >16 MB 的大文件放宽到 max(4 GB, 40% 物理内存)；上限 min(50% 物理内存, 8 GB)。
    boost 为 OOM 重试次数，每次 ×1.5。"""
    ram = int(ram or total_ram_bytes())
    cap = heap_cap(ram)
    start = parse_heap(env_value) if env_value else 0
    if start <= 0:
        if file_size and int(file_size) > 16 * 1024 ** 2:
            start = max(4 * 1024 ** 3, int(ram * 0.4))
        else:
            start = min(max(MIN_HEAP_BYTES, int(ram * 0.25)), 4 * 1024 ** 3)
    heap = min(start, cap)
    for _ in range(max(0, int(boost))):
        heap = min(cap, int(heap * 1.5))
    heap = max(1024 ** 2, (heap // _HEAP_ALIGN) * _HEAP_ALIGN)
    return fmt_heap(heap)


def _is_oom_error(message):
    text = str(message or "")
    return ("OutOfMemoryError" in text or "Java heap space" in text
            or "GC overhead limit exceeded" in text)


_ASCII_ROOT = None


def ascii_root() -> Path:
    """返回一个纯 ASCII 的项目根路径。

    JVM 的 classpath 不允许出现非 ASCII 字符，Ghidra 的安装目录、JDK、
    site-packages（org.jpype.jar）都在项目内，所以项目路径带中文时
    会建一个目录联接指向项目根，并以联接路径启动 worker。
    联接每次启动都会校验，项目整体搬移后自动重建。
    """
    global _ASCII_ROOT
    if _ASCII_ROOT is not None:
        return _ASCII_ROOT
    base = BASE_DIR
    if str(base).isascii():
        _ASCII_ROOT = base
        return base
    parent = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "TakeApart"
    link = parent / "ascii-root"
    try:
        if link.exists():
            same = False
            try:
                same = os.path.samefile(link, base)
            except OSError:
                same = False
            if not same:
                try:
                    os.rmdir(link)
                except OSError as e:
                    raise RuntimeError(f"ASCII 联接点位置被占用: {link}（{e}）")
        if not link.exists():
            parent.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link), str(base)],
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if proc.returncode != 0 or not link.exists():
                msg = (proc.stderr or proc.stdout or b"").decode("mbcs", "ignore").strip()
                raise RuntimeError(msg or "mklink 失败")
    except RuntimeError:
        raise
    except Exception as e:
        raise RuntimeError(f"无法为中文安装路径创建 ASCII 联接点: {e}")
    _ASCII_ROOT = link
    return link


class StaticEngine:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.data_dir / "static_worker.log"
        self._lock = threading.RLock()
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
        env["TAKEAPART_ROOT"] = str(root)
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
        listener.settimeout(180)
        port = listener.getsockname()[1]
        token = uuid.uuid4().hex
        self._listener = listener
        proc = subprocess.Popen(
            [str(python), str(worker), str(port), token, str(self.log_path), str(os.getpid())],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=str(root), env=self._env(root),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        # 立即登记 self._proc：若在握手期间用户点了“关闭”或退出程序，force_kill 能直接杀掉刚派生的子进程并打断 accept
        self._proc = proc
        if self._shutting_down or self._abort_open:
            try:
                listener.close()
            except Exception:
                pass
            self._listener = None
            self.force_kill()
            raise RuntimeError("静态分析已取消")
        try:
            conn, _ = listener.accept()
        except (socket.timeout, OSError):
            if self._proc is proc:
                self._proc = None
            lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
            if self._shutting_down or self._abort_open:
                raise RuntimeError("静态分析已取消")
            raise RuntimeError(
                "静态分析 worker 启动超时（180 秒）。请检查 vendor\\ghidra 与 "
                "vendor\\jdk 是否完整，日志: " + str(self.log_path))
        finally:
            self._listener = None
            try:
                listener.close()
            except Exception:
                pass
        f = conn.makefile("rwb")
        self._conn = conn
        self._file = f
        if self._shutting_down or self._abort_open:
            self.force_kill()
            raise RuntimeError("静态分析已取消")
        hello = f.readline()
        try:
            info = json.loads(hello.decode("utf-8"))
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
        if self._proc is not None and self._proc.poll() is None and self._file is not None:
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
        if f is not None:
            try:
                f.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _kill(self):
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
        self.meta = None
        self.file_path = None

    def alive(self):
        return self._proc is not None and self._proc.poll() is None

    # ---------------- request ----------------
    def request(self, cmd, args=None, timeout=None):
        with self._lock:
            self._ensure()
            rid = self._next_id
            self._next_id += 1
            msg = {"id": rid, "cmd": cmd, "args": args or {}}
            try:
                self._file.write((json.dumps(msg) + "\n").encode("utf-8"))
                self._file.flush()
            except Exception as e:
                self._kill()
                raise RuntimeError(f"与静态分析 worker 通信失败: {e}")
            try:
                line = self._file.readline()
            except Exception as e:
                self._kill()
                raise RuntimeError(f"与静态分析 worker 通信中断: {e}。日志: {self.log_path}")
            if not line:
                rc = self._proc.poll() if self._proc else None
                self._kill()
                raise RuntimeError(
                    f"静态分析 worker 已退出 (rc={rc})。日志: {self.log_path}")
            try:
                resp = json.loads(line.decode("utf-8"))
            except Exception as e:
                raise RuntimeError(f"静态分析 worker 返回非法数据: {e}")
            if resp.get("id") != rid:
                raise RuntimeError("静态分析 worker 响应错乱")
            if not resp.get("ok"):
                raise RuntimeError(resp.get("error") or "未知错误")
            if cmd in ("rename", "comment", "patch", "save"):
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
        while True:
            if self._shutting_down or self._abort_open:
                raise RuntimeError("静态分析已取消")
            heap = self._heap_for(path)
            try:
                res = self.request("open", {"path": path, "proc": proc, "base": base,
                                            "entry": entry, "xmx": heap}, timeout=None)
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
        path = os.path.abspath(path)
        if not os.path.exists(path):
            raise RuntimeError(f"文件不存在: {path}")
        if not engine_ready():
            raise RuntimeError(engine_hint())
        with self._lock:
            if self.job.get("state") == "running":
                raise RuntimeError("已有一个打开/分析任务在进行")
            self._shutting_down = False
            self._abort_open = False
            reset_worker = self._should_reset_worker(path)
            self.job = {"state": "running", "path": path,
                        "started": time.time(), "meta": None, "error": None}
        def work():
            def note_retry(attempt, old, new):
                with self._lock:
                    if self.job.get("state") == "running":
                        self.job["note"] = "内存不足，已放大堆到 %s 重试（%d/%d）" % (
                            new, attempt, MAX_OOM_RETRIES)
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
        meta = self._open_with_retry(path)
        with self._lock:
            self.meta = meta
            self.file_path = path
            self.job = {"state": "done", "path": path, "started": started,
                        "finished": time.time(), "meta": meta, "error": None}
        return meta

    def job_status(self):
        with self._lock:
            job = dict(self.job)
        if job.get("state") == "running":
            job["elapsed"] = round(time.time() - job.get("started", time.time()), 1)
        return job

    def busy(self):
        return self.job.get("state") == "running"

    def call(self, cmd, args=None):
        if self.busy():
            raise RuntimeError("静态分析正在进行，请稍候")
        return self.request(cmd, args or {})

    def save_db(self, out_path: str = ""):
        if not self.meta:
            raise RuntimeError("尚未打开文件")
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
        self.meta = None
        self.file_path = None
        if lst is not None:
            try:
                lst.close()
            except Exception:
                pass
        self._close_ipc(f, conn)
        if proc is not None:
            lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
        self._cleanup_stale_projects()

    def cancel_and_close(self, timeout=1.5):
        """用户主动关闭静态目标（即使正在自动分析中也能立即中断并释放数 GB JVM 内存）。"""
        self._abort_open = True
        if self.busy():
            self.force_kill()
            jt = self._job_thread
            if jt is not None and jt.is_alive():
                jt.join(timeout=1.5)
        else:
            self.shutdown(timeout=timeout, permanent=False)
        self.meta = None
        self.file_path = None
        self.job = {"state": "idle"}

    def shutdown(self, timeout=2.0, permanent=True):
        """退出时释放 Ghidra worker。先短暂尝试优雅退出，拿不到锁或超时就强杀。"""
        if permanent:
            self._shutting_down = True
        self._abort_open = True
        acquired = False
        try:
            acquired = self._lock.acquire(timeout=0.2)
            if acquired and self.alive() and not self.busy():
                f, proc = self._file, self._proc
                try:
                    # quit 会触发 worker 关闭工程并删除临时工程目录（不保存到磁盘）
                    line = json.dumps({"id": 0, "cmd": "quit", "args": {}}) + "\n"
                    f.write(line.encode("utf-8"))
                    f.flush()
                except Exception:
                    pass
                if proc is not None:
                    try:
                        proc.wait(timeout=timeout)
                    except Exception:
                        pass
        except Exception:
            pass
        finally:
            if acquired:
                try:
                    self._lock.release()
                except Exception:
                    pass
        self.force_kill()
