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
        self._file = None
        self._token = None
        self._next_id = 1
        self.meta = None
        self.file_path = None
        self.job = {"state": "idle"}
        self._job_thread = None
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
        proc = subprocess.Popen(
            [str(python), str(worker), str(port), token, str(self.log_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=str(root), env=self._env(root),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            proc.kill()
            raise RuntimeError(
                "静态分析 worker 启动超时（180 秒）。请检查 vendor\\ghidra 与 "
                "vendor\\jdk 是否完整，日志: " + str(self.log_path))
        finally:
            listener.close()
        f = conn.makefile("rwb")
        hello = f.readline()
        try:
            info = json.loads(hello.decode("utf-8"))
        except Exception:
            proc.kill()
            raise RuntimeError("静态分析 worker 握手失败，日志: " + str(self.log_path))
        if info.get("token") != token:
            proc.kill()
            raise RuntimeError("静态分析 worker 握手校验失败")
        self._proc = proc
        self._file = f
        self._token = token
        return info

    def _ensure(self):
        if self._proc is not None and self._proc.poll() is None and self._file is not None:
            return
        self._kill()
        self._spawn()

    def _kill(self):
        f, proc = self._file, self._proc
        self._file = None
        self._proc = None
        if f is not None:
            try:
                f.close()
            except Exception:
                pass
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
                raise RuntimeError(f"与静态分析 worker 通信中断: {e}")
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
    def start_open(self, path: str, proc: str = "", base: int = 0, entry: int = 0):
        path = os.path.abspath(path)
        if not os.path.exists(path):
            raise RuntimeError(f"文件不存在: {path}")
        if not engine_ready():
            raise RuntimeError(engine_hint())
        with self._lock:
            if self.job.get("state") == "running":
                raise RuntimeError("已有一个打开/分析任务在进行")
            self.job = {"state": "running", "path": path,
                        "started": time.time(), "meta": None, "error": None}
        def work():
            try:
                meta = self.request("open", {"path": path, "proc": proc,
                                             "base": base, "entry": entry}, timeout=None)
                with self._lock:
                    self.meta = meta
                    self.file_path = path
                    self.job = {"state": "done", "path": path,
                                "started": self.job.get("started", time.time()),
                                "finished": time.time(), "meta": meta, "error": None}
            except Exception as e:
                with self._lock:
                    self.meta = None
                    self.file_path = None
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
        started = time.time()
        meta = self.request("open", {"path": path}, timeout=None)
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
        f, proc = self._file, self._proc
        self._file = None
        self._proc = None
        self.meta = None
        self.file_path = None
        if proc is not None:
            lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
        if f is not None:
            try:
                f.close()
            except Exception:
                pass

    def shutdown(self, timeout=2.0):
        """退出时释放 Ghidra worker。先短暂尝试优雅退出，拿不到锁或超时就强杀。"""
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
