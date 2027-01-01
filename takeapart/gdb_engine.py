"""GDB/MI client used as the dynamic-debugging backend.

Talks to a locally launched gdb (MinGW-w64 works for PE on Windows; point the
command at a Linux/WSL gdb or use `target remote` for ELF/pwn work).
"""

import ctypes
import ipaddress
import os
import re
import shlex
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
import threading
import time
from collections import deque

try:
    import capstone
except Exception:  # pragma: no cover
    capstone = None

from . import lifecycle
from .runtime_paths import directory_alias, runtime_dir

_win_helpers = None
_win_helpers_lock = threading.Lock()

MAX_MEM_WRITE_BYTES = 1024 * 1024
MAX_MI_LINE_CHARS = 64 * 1024
MAX_MI_ARG_CHARS = 64 * 1024
MAX_CONSOLE_LINE_CHARS = 8 * 1024
MAX_MI_PARSE_DEPTH = 64
MAX_ATTACH_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_ATTACH_READ_BYTES = 64 * 1024
MAX_ATTACH_LINE_BYTES = 64 * 1024


def validate_remote_target(value):
    """Validate GDB's host:port target syntax before it reaches MI."""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 256 or any(ch.isspace() for ch in text):
        raise ValueError("远程目标必须是 host:port，不能包含空白或过长内容")
    host = ""
    port_text = ""
    if text.startswith("["):
        end = text.find("]")
        if end <= 1 or end + 2 > len(text) or text[end + 1] != ":":
            raise ValueError("远程目标必须是 [IPv6]:端口")
        host, port_text = text[1:end], text[end + 2:]
        try:
            ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError as exc:
            raise ValueError("IPv6 地址非法") from exc
    else:
        if text.count(":") != 1:
            raise ValueError("远程目标必须是 host:port 或 [IPv6]:port")
        host, port_text = text.rsplit(":", 1)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host or ""):
            raise ValueError("远程主机名或 IPv4 地址非法")
        if host.startswith(".") or host.endswith(".") or ".." in host:
            raise ValueError("远程主机名非法")
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValueError("远程端口必须在 1-65535 范围内")
    return text


def _win():
    """模块级单次绑定 kernel32 与结构体（热路径避免重复 WinDLL 造成句柄/内存累积）。"""
    global _win_helpers
    if os.name != "nt":
        return None
    if _win_helpers is not None:
        return _win_helpers
    with _win_helpers_lock:
        if _win_helpers is not None:
            return _win_helpers
        from ctypes import wintypes

        class MODULEENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("GlblcntUsage", wintypes.DWORD),
                ("ProccntUsage", wintypes.DWORD), ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
                ("modBaseSize", wintypes.DWORD), ("hModule", wintypes.HMODULE),
                ("szModule", wintypes.WCHAR * 256), ("szExePath", wintypes.WCHAR * 260),
            ]

        class _TE(ctypes.Structure):
            _fields_ = [("dwSize", ctypes.c_uint32), ("cntUsage", ctypes.c_uint32),
                        ("th32ThreadID", ctypes.c_uint32), ("th32OwnerProcessID", ctypes.c_uint32),
                        ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                        ("dwFlags", ctypes.c_uint32)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_TE)]
        k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_TE)]
        k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenThread.restype = wintypes.HANDLE
        k32.ResumeThread.argtypes = [wintypes.HANDLE]
        k32.ResumeThread.restype = wintypes.DWORD
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.DebugBreakProcess.argtypes = [wintypes.HANDLE]
        k32.DebugBreakProcess.restype = wintypes.BOOL
        k32.GetShortPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        k32.GetShortPathNameW.restype = wintypes.DWORD
        _win_helpers = (k32, MODULEENTRY32W, _TE, wintypes.HANDLE(-1).value)
    return _win_helpers


def _pid_creation_token(pid):
    """Return a process-creation token for PID-reuse protection."""
    if os.name != "nt":
        # Linux exposes a boot-stable start tick in /proc/<pid>/stat.  Keeping
        # the boot id with it prevents a PID reused after reboot from matching.
        try:
            stat_path = f"/proc/{int(pid)}/stat"
            with open(stat_path, "rb") as handle:
                text = handle.read().decode("ascii", "replace")
            _comm, rest = text.rsplit(") ", 1)
            fields = rest.split()
            if len(fields) <= 19:
                return None
            boot = ""
            try:
                with open("/proc/sys/kernel/random/boot_id", "rb") as handle:
                    boot = handle.read().decode("ascii", "replace").strip()
            except OSError:
                pass
            return (boot, fields[19])
        except (OSError, ValueError, UnicodeError):
            return None
    try:
        wh = _win()
        if wh is None:
            return None
        k32 = wh[0]
        from ctypes import wintypes
        if not hasattr(k32, "GetProcessTimes"):
            k32.GetProcessTimes.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME),
                                            ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
                                            ctypes.POINTER(wintypes.FILETIME)]
            k32.GetProcessTimes.restype = wintypes.BOOL
        h = k32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return None
        try:
            created = wintypes.FILETIME()
            if not k32.GetProcessTimes(h, ctypes.byref(created), None, None, None):
                return None
            return (int(created.dwHighDateTime) << 32) | int(created.dwLowDateTime)
        finally:
            k32.CloseHandle(h)
    except Exception:
        return None


# ----------------------------- MI parsing -----------------------------

def _parse_cstr(s, i):
    i += 1
    out = []
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 1
            if i >= len(s):
                break
            e = s[i]
            if e == "n":
                out.append("\n"); i += 1
            elif e == "t":
                out.append("\t"); i += 1
            elif e == "r":
                out.append("\r"); i += 1
            elif e == "e":
                out.append("\x1b"); i += 1
            elif e == '"':
                out.append('"'); i += 1
            elif e == "\\":
                out.append("\\"); i += 1
            elif e in "01234567":
                j = i
                octal = ""
                while j < len(s) and len(octal) < 3 and s[j] in "01234567":
                    octal += s[j]
                    j += 1
                out.append(chr(int(octal, 8) & 0xFF))
                i = j
            else:
                out.append(e); i += 1
        elif c == '"':
            return "".join(out), i + 1
        else:
            out.append(c); i += 1
    return "".join(out), i


def _parse_key(s, i):
    while i < len(s) and s[i] in " ,":
        i += 1
    j = i
    while j < len(s) and s[j] not in "=,}]":
        j += 1
    return s[i:j].strip(), j


def _parse_value(s, i, depth=0):
    if depth > MAX_MI_PARSE_DEPTH:
        raise ValueError("GDB MI 嵌套层数超过上限")
    while i < len(s) and s[i] == " ":
        i += 1
    if i >= len(s):
        return None, i
    c = s[i]
    if c == '"':
        return _parse_cstr(s, i)
    if c == "{":
        i += 1
        d = {}
        while i < len(s) and s[i] != "}":
            while i < len(s) and s[i] in " ,":
                i += 1
            if i >= len(s) or s[i] == "}":
                break
            key, i = _parse_key(s, i)
            if i < len(s) and s[i] == "=":
                i += 1
                val, i = _parse_value(s, i, depth + 1)
                d[key] = val
            else:
                d[key] = True
            if i < len(s) and s[i] == ",":
                i += 1
        return d, min(i + 1, len(s))
    if c == "[":
        i += 1
        arr = []
        while i < len(s) and s[i] != "]":
            while i < len(s) and s[i] in " ,":
                i += 1
            if i >= len(s) or s[i] == "]":
                break
            if s[i] == '"' or s[i] in "{[":
                val, i = _parse_value(s, i, depth + 1)
            else:
                # elements may be bare tokens or name=value (e.g. frame={...})
                j = i
                while j < len(s) and s[j] not in "=,]}":
                    j += 1
                if j < len(s) and s[j] == "=":
                    key = s[i:j].strip()
                    val, i = _parse_value(s, j + 1, depth + 1)
                    val = {key: val}
                else:
                    k = i
                    while k < len(s) and s[k] not in ",]":
                        k += 1
                    val = s[i:k].strip()
                    i = k
            arr.append(val)
            if i < len(s) and s[i] == ",":
                i += 1
        return arr, min(i + 1, len(s))
    j = i
    while j < len(s) and s[j] not in ",}]":
        j += 1
    return s[i:j].strip(), j


def _parse_results(s):
    i = 0
    d = {}
    while i < len(s):
        while i < len(s) and s[i] in ", ":
            i += 1
        if i >= len(s):
            break
        key, i = _parse_key(s, i)
        if not key:
            i += 1
            continue
        if i < len(s) and s[i] == "=":
            val, i = _parse_value(s, i + 1)
            d[key] = val
        else:
            d[key] = True
    return d


def _safe_parse_results(s):
    try:
        return _parse_results(s)
    except (ValueError, RecursionError):
        return {}


def _mi_cstr(s):
    text = str(s or "")
    if len(text) > MAX_MI_ARG_CHARS:
        raise ValueError("GDB 参数过长")
    if any(ord(ch) < 32 and ch not in ("\t",) for ch in text):
        raise ValueError("GDB 参数不能包含换行或控制字符")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _strict_scalar(value, label, pattern, limit=256):
    raw = str(value or "")
    if any(ord(ch) < 32 and ch not in ("\t",) for ch in raw):
        raise ValueError(f"{label}不能包含控制字符")
    text = raw.strip()
    if not text or len(text) > limit or not re.fullmatch(pattern, text):
        raise ValueError(f"{label}格式非法")
    return text


def _strict_address(value):
    return _strict_scalar(value, "地址", r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", 64)


def _hexdump_text(data, base):
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        asci = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + off:016x}  {hexpart}  {asci}")

    return lines


def _split_command(cmd):
    cmd = (cmd or "").strip()
    if not cmd:
        return []
    if os.path.exists(cmd):
        return [cmd]
    try:
        toks = shlex.split(cmd, posix=False)
    except ValueError:
        toks = cmd.split()
    out = []
    for t in toks:
        if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'":
            t = t[1:-1]
        out.append(t)
    return out


def _win_short_path(path):
    """MinGW gdb uses the ANSI codepage for filenames; feed it an 8.3 path
    so non-ASCII directories still resolve."""
    if os.name != "nt":
        return path
    try:
        wh = _win()
        if wh is None:
            return path
        k32 = wh[0]
        buf = ctypes.create_unicode_buffer(4096)
        n = k32.GetShortPathNameW(os.path.abspath(path), buf, 4096)
        if n and buf.value:
            return buf.value
    except Exception:
        pass
    return path


def _is_ascii(s):
    return all(ord(c) < 128 for c in s)


def _gdb_path(path, *, copy=False):
    """Return the usable path and ownership of any copy made for this load."""
    path = os.path.abspath(path)
    if os.name != "nt" or _is_ascii(path):
        return path, False
    if not copy:
        short = _win_short_path(path)
        if _is_ascii(short) and os.path.isfile(short) and os.path.samefile(short, path):
            return short, False
        parent, name = os.path.split(path)
        if _is_ascii(name):
            try:
                alias = directory_alias(parent) / name
                if alias.samefile(path):
                    return str(alias), False
            except (OSError, RuntimeError):
                pass
    ext = os.path.splitext(path)[1]
    if not re.fullmatch(r"\.[a-zA-Z0-9]{1,12}", ext):
        ext = ".bin"
    fd, dst = tempfile.mkstemp(prefix="gdb-", suffix=ext, dir=runtime_dir())
    os.close(fd)
    try:
        shutil.copyfile(path, dst)
    except Exception:
        os.unlink(dst)
        raise
    return dst, True


# ----------------------------- gdb session -----------------------------

class GdbSession:
    def __init__(self):
        self._lock = threading.RLock()          # 会话状态锁（可重入）
        # MI 命令必须严格串行：同一时刻只允许一条命令在途。等待响应时会释放 _lock，
        # 若不额外加 _send_lock，并发请求（如断点 + 观察点同时提交、轮询与操作重叠）
        # 会覆盖 _awaiting 并把先发命令的响应当迟到响应丢弃，导致 15s 超时。
        self._send_lock = threading.Lock()
        self._io_cv = threading.Condition(threading.Lock())  # 保护 _results / _awaiting，独立于状态锁
        self.proc = None
        self._reader = None
        self._tok = 1
        self._results = {}
        self._awaiting = None  # 当前 send() 正在等待的 token；迟到的旧响应直接丢弃
        self.console = deque(maxlen=1200)
        self.console_seq = 0
        self.running = False
        self.stopped = False
        self.exited = False
        self.active = False
        self.pid = None
        self._owns_inferior = False
        self._inferior_token = None
        self.stop_reason = ""
        self.stop_detail = {}
        self.stop_seq = 0
        self.file_path = ""
        self.remote = ""
        self._probe = False
        self.arch = "x86-64"
        self.breakpoints = {}
        self.modules = []
        self._reg_names = None
        self._snap = None
        self._snap_seq = -1
        self._mi_buffer = []
        self._attach = None
        self._attach_skip_loader = False
        self._pending_out_files = set()
        self.entry_stopped = False
        self.thread_id = ""
        self.frame_level = 0
        self._py_dump = False  # 正在丢弃 gdb 内嵌 Python 初始化失败的多行转储

    # ---------- plumbing ----------
    _NOISE = (
        "Could not find platform independent libraries",
        "Could not find platform dependent libraries",
        "Consider setting $PYTHONHOME",
        "Python Exception <class 'ModuleNotFoundError'>: No module named 'gdb'",
        "Could not load the Python gdb module",
        "Limited Python support is available",
        "Suggest passing --data-directory",
    )

    def _log(self, text):
        text = text.rstrip("\n")
        if not text.strip():
            return
        if "_execute_unwinders function is missing" in text:
            return
        # 内置 GDB / gdb-multiarch 的 Python 模块只影响 pretty-printer，本项目不使用；过滤相关噪声
        if any(part in text for part in self._NOISE):
            return
        stripped = text.strip()
        if self._py_dump:
            # Python 初始化失败时的多行转储（"  PYTHONHOME = ..." / "  sys.path = [" … "  ]"）
            if text.startswith("  ") or stripped in ("]", ")"):
                return
            self._py_dump = False
            if stripped.startswith(("Python initialization failed", "Fatal Python error")):
                return
        if stripped.startswith("Python path configuration:"):
            self._py_dump = True
            return
        if stripped.startswith(("Python initialization failed", "Fatal Python error")):
            return
        low = stripped.lower()
        if low.endswith("gdb.exe: warning:") or low.endswith("gdb-multiarch.exe: warning:"):
            return
        self.console.append(text[:MAX_CONSOLE_LINE_CHARS])
        self.console_seq += 1

    def _ingest(self, line):
        if not line:
            return
        m = re.match(r"^(\d+)([\^*=+~@&])(.*)$", line)
        if m:
            token, prefix, rest = m.group(1), m.group(2), m.group(3)
        elif line[0] in "^*=+~@&":
            token, prefix, rest = None, line[0], line[1:]
        else:
            if line.strip() in ("(gdb)",):
                return
            self._log(line)
            return

        if prefix == "^":
            klass, _, tail = rest.partition(",")
            payload = _safe_parse_results(tail) if tail else {}
            if token is not None:
                try:
                    tok = int(token)
                except ValueError:
                    return
                with self._io_cv:
                    # 命令超时后迟到的响应没人接收了，直接丢弃，避免 _results 越积越多
                    if tok != self._awaiting:
                        return
                    self._results[tok] = (klass, payload)
                    self._io_cv.notify_all()
            elif klass == "error":
                self._log(f"[gdb] error: {payload.get('msg', '')}")
            return

        if prefix == "*":
            klass, _, tail = rest.partition(",")
            payload = _safe_parse_results(tail) if tail else {}
            if klass == "running":
                self.running = True
                self.stopped = False
            elif klass == "stopped":
                self.running = False
                self.stopped = True
                self.stop_reason = payload.get("reason", "")
                self.stop_detail = payload
                self.stop_seq += 1
                if payload.get("thread-id"):
                    self.thread_id = str(payload.get("thread-id"))
                self.frame_level = 0
                if self.stop_reason == "exited-normally":
                    self.exited = True
                elif self.stop_reason == "exited":
                    self.exited = True
                fr = payload.get("frame") or {}
                where = ""
                if isinstance(fr, dict) and fr:
                    where = f" at {fr.get('func', '?')}"
                    if fr.get("file"):
                        where += f" ({os.path.basename(str(fr.get('file')))}:{fr.get('line', '?')})"
                self._log(f"[stop] {self.stop_reason}{where}")
                if self._attach_skip_loader:
                    if self.exited:
                        self._attach_skip_loader = False
                    elif (self.stop_reason == "signal-received"
                          and payload.get("signal-name") == "SIGTRAP"
                          and str(fr.get("func") or "??") in ("", "??")):
                        self._attach_skip_loader = False
                        self._log("[takeapart] 跳过 Windows 装载器初始断点，自动继续")
                        threading.Thread(target=self._auto_continue,
                                         name="attach-skip", daemon=True).start()
            return

        if prefix == "=":
            klass, _, tail = rest.partition(",")
            payload = _safe_parse_results(tail) if tail else {}
            if klass in ("breakpoint-created", "breakpoint-modified"):
                self._store_bkpt(payload.get("bkpt"))
            elif klass == "breakpoint-deleted":
                num = str(payload.get("id", ""))
                self.breakpoints.pop(num, None)
            elif klass == "thread-selected":
                if payload.get("id"):
                    self.thread_id = str(payload.get("id"))
            elif klass == "thread-group-started":
                if payload.get("pid") and not self.remote:  # 远端 PID 不属于本机
                    self.pid = int(payload.get("pid"))
                    self._inferior_token = _pid_creation_token(self.pid)
            elif klass == "thread-group-exited":
                self.running = False
                self.stopped = False
            elif klass == "library-loaded":
                name = payload.get("target-name") or payload.get("id") or ""
                ranges = payload.get("ranges") or []
                lo = hi = 0
                if ranges and isinstance(ranges[0], dict):
                    try:
                        lo = int(str(ranges[0].get("from", "0")), 16)
                        hi = int(str(ranges[0].get("to", "0")), 16)
                    except ValueError:
                        pass
                if name and len(self.modules) < 400:
                    self.modules.append({"name": name, "from": lo, "to": hi})
            return

        if prefix in "~&@":
            text, _ = _parse_cstr(rest, 0)
            self._log(text)
            return

    def _reader_loop(self, proc):
        try:
            while True:
                line = proc.stdout.readline(MAX_MI_LINE_CHARS)
                if not line:
                    break
                if len(line) >= MAX_MI_LINE_CHARS and not line.endswith(("\n", "\r")):
                    # 丢弃同一条超长 MI/console 行的剩余片段，避免把恶意输出
                    # 拼成一个巨大字符串或把截断内容误当成 MI 响应。
                    while True:
                        tail = proc.stdout.readline(MAX_MI_LINE_CHARS)
                        if not tail or tail.endswith(("\n", "\r")):
                            break
                    self._log("[gdb] 已丢弃超过 64 KiB 的单行输出")
                    continue
                if self.proc is not proc:
                    return
                self._ingest(line.rstrip("\r\n"))
        except Exception as e:
            self._log(f"[gdb] reader error: {e}")
        finally:
            with self._io_cv:
                self._io_cv.notify_all()
            # Wake send() before taking the session lock. A replacement session
            # may already own the UI by the time this reader gets the lock.
            with self._lock:
                if self.proc is proc:
                    self._log("[gdb] 调试器进程已退出")
                    self._shutdown_locked()

    def _require(self):
        if not self.proc or self.proc.poll() is not None:
            raise RuntimeError("GDB 未运行（请先点“加载”）")

    def send(self, cmd, timeout=15.0):
        # _send_lock 串行化所有 MI 命令；等待响应只释放 _io_cv 的锁，_send_lock 始终持有，
        # 避免并发请求互相覆盖 _awaiting（_lock 只用于保护会话状态，可能在 wait 时被释放）
        with self._send_lock:
            self._require()
            token = self._tok
            self._tok += 1
            cmd_name = cmd[1:] if cmd.startswith("-") else cmd
            with self._io_cv:
                self._awaiting = token
            try:
                self.proc.stdin.write(f"{token}-{cmd_name}\n")
                self.proc.stdin.flush()
            except Exception as e:
                with self._io_cv:
                    self._awaiting = None
                raise RuntimeError(f"向 GDB 发送命令失败: {e}")
            # Wall-clock adjustments must not extend or shorten a command's
            # total budget.  Use the monotonic clock for every wait deadline.
            deadline = time.monotonic() + timeout
            with self._io_cv:
                while token not in self._results:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self._results.pop(token, None)
                        self._awaiting = None
                        raise RuntimeError(f"GDB 命令超时: {cmd}")
                    if not self.proc or self.proc.poll() is not None:
                        self._awaiting = None
                        raise RuntimeError("GDB 进程已退出")
                    self._io_cv.wait(min(remaining, 0.5))
                klass, payload = self._results.pop(token)
                self._awaiting = None
        if klass == "error":
            raise RuntimeError(payload.get("msg") or f"GDB 错误: {cmd}")
        return payload

    def command_output(self, command, timeout=15.0):
        with self._lock:
            self._require()
            start = self.console_seq
            self.send(f"-interpreter-exec console {_mi_cstr(command)}", timeout=timeout)
            count = max(0, self.console_seq - start)
            if count > len(self.console):
                count = len(self.console)
            return list(self.console)[-count:] if count else []

    # ---------- lifecycle ----------
    def start(self, gdb_cmd, *, probe=False):
        with self._lock:
            if self.proc and self.proc.poll() is None and self.active:
                return {"already": True}
            self._shutdown_locked()
            self._probe = False
            self.remote = ""
            self.file_path = ""
            self._gdb_cmd = gdb_cmd
            self._ascii_path = ""
            argv = _split_command(gdb_cmd)
            if not argv:
                raise RuntimeError("GDB 命令为空")
            if probe:
                argv += ["-nx", "-iex", "set auto-load off"]
            argv += ["--interpreter=mi2", "-q"]
            env = None
            bundled = Path(__file__).resolve().parents[1] / "vendor" / "gdb"
            if Path(argv[0]).resolve().is_relative_to(bundled):
                # The bundled MinGW debugger embeds its own Python version.
                # An inherited host search path can abort it before MI starts.
                env = os.environ.copy()
                env.pop("PYTHONHOME", None)
                env.pop("PYTHONPATH", None)
            try:
                self.proc = subprocess.Popen(
                    argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True, bufsize=1,
                    encoding="utf-8", errors="replace",
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    start_new_session=(os.name != "nt"),
                )
            except FileNotFoundError:
                raise RuntimeError(f"找不到 GDB: {argv[0]}（请在设置里指定路径）")
            lifecycle.track(self.proc)
            self.active = True
            self.exited = False
            self.running = False
            self.stopped = False
            self.pid = None
            self.stop_reason = ""
            self.breakpoints = {}
            self.modules = []
            self._reg_names = None
            self._snap = None
            self._snap_seq = -1
            with self._io_cv:
                self._results.clear()
                self._awaiting = None
            self.console.clear()
            self.console_seq = 0
            self._reader = threading.Thread(target=self._reader_loop, args=(self.proc,), name="gdb-reader", daemon=True)
            self._reader.start()
        for cmd in ("-gdb-set confirm off", "-gdb-set pagination off",
                    "-gdb-set mi-async on", "-gdb-set width 0",
                    "-gdb-set height 0", "-gdb-set print pretty off"):
            try:
                self.send(cmd, timeout=8)
            except Exception:
                pass
        return {"already": False}

    def load(self, path, remote="", arch="x86-64", *, probe=False):
        with self._lock:
            self._require()
            # GDB can retain symbols and a live inferior after rejecting a file.
            # Replace a populated session before assigning any new target state.
            if self.remote or self.file_path or self.pid or self._attach:
                self._shutdown_locked()
                self.start(self._gdb_cmd, probe=probe)
            try:
                return self._load_locked(path, remote, arch, probe)
            except Exception:
                self._shutdown_locked()
                raise

    def _load_locked(self, path, remote, arch, probe):
        self._probe = probe
        self.file_path = "" if probe and not path else os.path.abspath(path)
        self.remote = validate_remote_target(remote)
        self.arch = arch or "x86-64"
        self.exited = False
        self.stopped = False
        self.running = False
        self.pid = None
        self._owns_inferior = False
        self._inferior_token = None
        self.stop_reason = ""
        self.breakpoints = {}
        self.modules = []
        self._snap = None
        self._snap_seq = -1
        self._prev_reg_vals = {}
        if probe and not path:
            self.send("-gdb-set architecture arm")
        else:
            self._log(f"[takeapart] 载入 {self.file_path}")
            if not os.path.exists(self.file_path):
                raise RuntimeError(f"文件不存在: {self.file_path}")
            target, owned = _gdb_path(self.file_path)
            try:
                try:
                    self.send(f"-file-exec-and-symbols {_mi_cstr(target)}", timeout=60)
                except RuntimeError as exc:
                    if owned or target == self.file_path or "No such file" not in str(exc):
                        raise
                    # Some MinGW builds resolve the junction to its Unicode path.
                    target, owned = _gdb_path(self.file_path, copy=True)
                    self.send(f"-file-exec-and-symbols {_mi_cstr(target)}", timeout=60)
            except Exception:
                if owned:
                    self._remove_temp(target)
                raise
            self._ascii_path = target
            self._ascii_temp = target if owned else ""
        try:
            self.send("-break-delete", timeout=10)
        except Exception:
            pass
        if self.remote:
            self._log(f"[takeapart] 连接远程目标 {self.remote}")
            self.send(f"-target-select remote {self.remote}", timeout=30)
            self.stopped = True
            self.running = False
            self.stop_seq += 1
            self.stop_reason = "connected"
        self._require()
        return {"file": self.file_path, "remote": self.remote, "arch": self.arch}

    def run(self, args="", cwd="", stop_at_main=True, stdin_file=""):
        with self._lock:
            self._require()
            if self.running:
                raise RuntimeError("程序正在运行，请先暂停")
            # MinGW GDB can load a Linux ELF for symbols, but Windows cannot
            # create that ELF as a local inferior.  Reject it before GDB emits
            # the opaque Win32 error 193, regardless of whether this session
            # happens to be stopped from an earlier run.
            if os.name == "nt" and not self.remote:
                target = getattr(self, "_ascii_path", "")
                if target and os.path.isfile(target):
                    with open(target, "rb") as stream:
                        if stream.read(4) == b"\x7fELF":
                            raise RuntimeError("Windows 无法直接运行 ELF，请连接 Linux GDB Server 或使用兼容的模拟器")
            if stdin_file:
                if self.remote:
                    self._log("[takeapart] 远程调试模式忽略 stdin 文件")
                elif self.exited or not self.stopped:
                    return self._run_attached_locked(stdin_file, args, cwd, stop_at_main)
            self._cleanup_attach()
            if self.remote:
                self.send("-exec-continue", timeout=15)
                self.running = True
                self.stopped = False
                return {"mode": "continue-remote"}
            if self.stopped and not self.exited:
                self.send("-exec-continue", timeout=15)
                self.running = True
                self.stopped = False
                return {"mode": "continue"}
            if not cwd:
                base = os.path.dirname(getattr(self, "_ascii_path", "") or "")
                if base and os.path.isdir(base) and _is_ascii(base):
                    cwd = base
            if cwd:
                if os.name == "nt" and not _is_ascii(str(cwd)) and os.path.isdir(cwd):
                    candidates = []
                    short = _win_short_path(cwd)
                    if _is_ascii(short) and os.path.isdir(short):
                        candidates.append(short)
                    try:
                        alias = str(directory_alias(cwd))
                        if alias not in candidates:
                            candidates.append(alias)
                    except (OSError, RuntimeError):
                        pass
                    if not candidates:
                        candidates.append(cwd)
                    last_exc = None
                    for cand in candidates:
                        try:
                            self.send(f"-environment-cd {_mi_cstr(cand)}", timeout=10)
                            last_exc = None
                            break
                        except RuntimeError as exc:
                            last_exc = exc
                            if "no such file" not in str(exc).lower():
                                raise
                    if last_exc is not None:
                        raise last_exc
                else:
                    self.send(f"-environment-cd {_mi_cstr(cwd)}", timeout=10)
            self.send(f"-exec-arguments {_mi_cstr(args or '')}", timeout=10)
            self._owns_inferior = True
            self.exited = False
            self.entry_stopped = False
            has_main = False
            if stop_at_main:
                try:
                    self.send("-break-insert -t main", timeout=10)
                    has_main = True
                except Exception:
                    self._log("[takeapart] 无 main 符号，改停在程序入口点")
            if stop_at_main and not has_main:
                self._stop_at_entry()
            else:
                self.send("-exec-run", timeout=30)
            self.running = True
            self.stopped = False
            return {"mode": "run"}

    # ---------- stdin-redirected launch (spawn suspended + attach) ----------

    def _run_attached_locked(self, stdin_file, args="", cwd="", stop_at_main=True):
        stdin_file = os.path.abspath(stdin_file)
        if not os.path.isfile(stdin_file):
            raise RuntimeError(f"stdin 文件不存在: {stdin_file}")
        if not getattr(self, "_ascii_path", ""):
            raise RuntimeError("请先载入目标文件")
        self._cleanup_attach()
        if not cwd:
            base = os.path.dirname(self._ascii_path)
            if base and os.path.isdir(base) and _is_ascii(base):
                cwd = base
        # Include a per-process marker so stale cleanup remains safe when the
        # operating system reuses a PID before the next launch.
        out_fd, out_path = tempfile.mkstemp(
            prefix=lifecycle.temp_output_prefix(), suffix=".txt")
        argv = [self.file_path]
        if args:
            try:
                argv += shlex.split(args)
            except ValueError:
                argv += args.split()
        f_in = open(stdin_file, "rb")
        f_out = os.fdopen(out_fd, "wb")
        kw = dict(stdin=f_in, stdout=f_out, stderr=subprocess.STDOUT,
                  creationflags=0x00000004 | getattr(subprocess, "CREATE_NO_WINDOW", 0),
                  start_new_session=(os.name != "nt"))
        if cwd and os.path.isdir(cwd):
            kw["cwd"] = cwd
        try:
            popen = subprocess.Popen(argv, **kw)
        except OSError as e:
            f_in.close()
            f_out.close()
            try:
                os.remove(out_path)
            except OSError:
                pass
            raise RuntimeError(f"启动目标失败: {e}")
        # Child process has inherited its own handles; close parent handles now
        # so the parent never holds an open lock on stdin_file or out_path.
        try:
            f_in.close()
        except OSError:
            pass
        try:
            f_out.close()
        except OSError:
            pass
        # The redirected inferior is owned by this session, but it is still a
        # real child process.  Register it independently so a server shutdown
        # can recover it even if the GDB session is already wedged.
        lifecycle.track(popen)
        self._attach = {"popen": popen, "f_in": None, "f_out": None,
                        "out": out_path, "tail_stop": False, "pos": 0, "buf": b""}
        self._owns_inferior = True
        self._log(f"[takeapart] stdin 重定向启动 pid={popen.pid}: {self.file_path} < {stdin_file}")
        self._log("[takeapart] 程序 stdout 将转发到本控制台（目标为块缓冲，输出可能延迟到退出）")
        try:
            self.send(f"-target-attach {popen.pid}", timeout=30)
            self._resume_all_threads(popen.pid)
            self.stop_reason = ""
            self.stop_detail = {}
            self.entry_stopped = False
            if stop_at_main:
                try:
                    self.send("-break-insert -t main", timeout=10)
                except Exception:
                    base = self._image_base(popen.pid)
                    rva = self._entry_rva()
                    if base is not None and rva is not None:
                        self.entry_stopped = True
                        try:
                            self.send(f"-break-insert -t *{base + rva:#x}", timeout=10)
                            self._log(f"[takeapart] 无 main 符号，断在程序入口 {base + rva:#x}")
                        except Exception:
                            self._log("[takeapart] 入口断点设置失败，可手动设断点")
                    else:
                        self._log("[takeapart] 无 main 符号，可手动设断点")
            self.exited = False
            self._attach_skip_loader = True
            self.send("-exec-continue", timeout=15)
            self.running = True
            self.stopped = False
            tail = threading.Thread(target=self._tail_output, args=(self._attach,),
                                    name="attach-out", daemon=True)
            self._attach["tail_thread"] = tail
            tail.start()
            return {"mode": "attach-stdin", "pid": popen.pid, "stdout": out_path}
        except Exception:
            self._cleanup_attach()
            self._owns_inferior = False
            raise

    def _image_base(self, pid=None):
        if os.name != "nt":
            return None
        if self.remote:
            return None
        pid = pid or self.pid
        if not pid:
            return None
        wh = _win()
        if wh is None:
            return None
        k32, MODULEENTRY32W, _te, invalid = wh
        snap = k32.CreateToolhelp32Snapshot(0x00000008 | 0x00000010, int(pid))
        if not snap or snap == invalid:
            return None
        me = MODULEENTRY32W()
        me.dwSize = ctypes.sizeof(MODULEENTRY32W)
        target = os.path.basename(self.file_path).lower()
        first = None
        try:
            ok = k32.Module32FirstW(snap, ctypes.byref(me))
            while ok:
                addr = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value
                if addr:
                    if first is None:
                        first = addr
                    if me.szModule.lower() == target:
                        return int(addr)
                ok = k32.Module32NextW(snap, ctypes.byref(me))
        finally:
            k32.CloseHandle(snap)
        return first

    def _entry_rva(self):
        try:
            with open(self.file_path, "rb") as f:
                head = f.read(0x400)
            if head[:2] != b"MZ":
                return None
            off = struct.unpack_from("<I", head, 0x3C)[0]
            if head[off:off + 4] != b"PE\0\0":
                return None
            return struct.unpack_from("<I", head, off + 24 + 16)[0]
        except Exception:
            return None

    def _stop_at_entry(self):
        try:
            self.send('-interpreter-exec console "starti"', timeout=30)
        except Exception as e:
            self._log(f"[takeapart] 入口点启动失败，直接运行: {e}")
            self.entry_stopped = False
            self.send("-exec-run", timeout=30)
            return
        base = self._image_base()
        rva = self._entry_rva()
        if base is None or rva is None:
            self._log("[takeapart] 已停在装载器，可手动设断点后继续")
            return
        addr = base + rva
        try:
            self.send(f"-break-insert -t *{addr:#x}", timeout=10)
        except Exception as e:
            self._log(f"[takeapart] 入口断点设置失败: {e}")
            return
        self._log(f"[takeapart] 断在程序入口 {addr:#x}（无 main 符号）")
        self.send("-exec-continue", timeout=15)

    def _auto_continue(self):
        time.sleep(0.05)
        with self._lock:
            if not self.proc or self.proc.poll() is not None or not self.active:
                return
            try:
                self.send("-exec-continue", timeout=10)
                self.running = True
                self.stopped = False
            except Exception as e:
                self._log(f"[takeapart] 自动继续失败: {e}")

    @staticmethod
    def _resume_all_threads(pid):
        try:
            wh = _win()
            if wh is None:
                return
            k32, _mod, _TE, invalid = wh
            TH32CS_SNAPTHREAD = 0x4
            THREAD_SUSPEND_RESUME = 0x2
            snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
            if not snap or snap == invalid:
                return
            te = _TE()
            te.dwSize = ctypes.sizeof(_TE)
            ok = k32.Thread32First(snap, ctypes.byref(te))
            while ok:
                if te.th32OwnerProcessID == pid:
                    h = k32.OpenThread(THREAD_SUSPEND_RESUME, False, te.th32ThreadID)
                    if h:
                        k32.ResumeThread(h)
                        k32.CloseHandle(h)
                ok = k32.Thread32Next(snap, ctypes.byref(te))
            k32.CloseHandle(snap)
        except Exception:
            pass

    def _tail_output(self, at):
        def read_new():
            try:
                with open(at["out"], "rb") as rf:
                    rf.seek(at["pos"])
                    size = os.fstat(rf.fileno()).st_size
                    if size > MAX_ATTACH_OUTPUT_BYTES:
                        at["output_limit"] = True
                        lifecycle.kill_tree(at.get("popen"), timeout=2.0, wait=0.5)
                        self._log("[takeapart] 目标 stdout 超过 32 MiB，已终止目标")
                        return b""
                    data = rf.read(min(MAX_ATTACH_READ_BYTES,
                                       max(0, MAX_ATTACH_OUTPUT_BYTES - at["pos"])))
                    at["pos"] = rf.tell()
            except Exception:
                return b""
            return data

        def emit(data, final=False):
            if not data and not final:
                return
            lines = (at.get("buf", b"") + data).split(b"\n")
            if final:
                at["buf"] = b""
                if lines and lines[-1].strip():
                    lines.append(b"")
            else:
                at["buf"] = lines.pop()
                if len(at["buf"]) > MAX_ATTACH_LINE_BYTES:
                    at["buf"] = b""
                    self._log("[takeapart] 目标 stdout 单行超过 64 KiB，已截断")
            for raw in lines:
                raw = raw.rstrip(b"\r")
                if not raw.strip():
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    text = raw.decode("gbk", errors="replace")
                self._log(f"[out] {text}")

        while not at.get("tail_stop"):
            time.sleep(0.08)
            emit(read_new())
            if at["popen"].poll() is not None:
                emit(read_new(), final=True)
                lifecycle.untrack(at["popen"])
                break

    def _cleanup_attach(self, *, defer_remove=False):
        at = self._attach
        if not at:
            return
        self._attach = None
        at["tail_stop"] = True
        tail = at.get("tail_thread")
        if tail is not None and tail is not threading.current_thread():
            try:
                tail.join(timeout=0.35)
            except Exception:
                pass
        try:
            lifecycle.kill_tree(at.get("popen"), timeout=3.0, wait=1.0)
        except Exception:
            pass
        try:
            attached_proc = at.get("popen")
            if attached_proc is not None and attached_proc.poll() is None:
                lifecycle.track(attached_proc)
            elif attached_proc is not None:
                lifecycle.untrack(attached_proc)
        except Exception:
            pass
        for key in ("f_in", "f_out"):
            try:
                at[key].close()
            except Exception:
                pass
        out = at.get("out")
        if out:
            self._pending_out_files.add(out)
            if not defer_remove:
                # 输出转发用的临时文件随会话一起清掉；若 Windows 上 GDB 尚未退出仍锁住调试对象句柄，
                # 保留在 _pending_out_files 中，待 _shutdown_locked / force_shutdown 结束 GDB 后再次清理。
                if self._remove_temp(out, retries=6, delay=0.05):
                    self._pending_out_files.discard(out)

    def interrupt(self):
        with self._lock:
            self._require()
            if not self.running:
                return {"was_running": False}
            stopped_before = self.stop_seq
            pid = None if self.remote else self.pid
            ok = False
            if pid:
                try:
                    wh = _win()
                    if wh is not None:
                        k32 = wh[0]
                        PROCESS_ALL = 0x1F0FFF
                        h = k32.OpenProcess(PROCESS_ALL, False, pid)
                        if h:
                            ok = bool(k32.DebugBreakProcess(h))
                            k32.CloseHandle(h)
                except Exception:
                    ok = False
            if not ok:
                try:
                    self.send("-exec-interrupt", timeout=5)
                except Exception:
                    pass
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if self.stop_seq != stopped_before and self.stopped:
                    return {"was_running": True}
                time.sleep(0.1)
            raise RuntimeError("暂停失败（目标可能已退出）")

    def step(self, mode):
        with self._lock:
            self._require()
            if not self.stopped or self.exited:
                raise RuntimeError("目标未暂停，无法单步")
            cmd = {
                "in": "-exec-step",
                "over": "-exec-next",
                "out": "-exec-finish",
                "stepi": "-exec-step-instruction",
                "nexti": "-exec-next-instruction",
            }[mode]
            try:
                self.send(cmd, timeout=15)
            except RuntimeError as exc:
                low = str(exc).lower()
                fallback = {"in": "-exec-step-instruction", "over": "-exec-next-instruction"}.get(mode)
                if fallback and ("cannot find bounds of current function" in low or "no line number" in low):
                    self.send(fallback, timeout=15)
                    cmd = fallback
                elif mode == "out" and ("not meaningful in the outermost frame" in low
                                        or "cannot find bounds of current function" in low):
                    raise RuntimeError("当前位于最外层帧或目标缺少函数边界符号，无法跳出函数，请使用单步指令或设断点继续") from exc
                else:
                    raise
            self.running = True
            self.stopped = False
            return {"mode": mode, "instruction": cmd.endswith("-instruction")}

    def cont(self):
        with self._lock:
            self._require()
            if self.running:
                return {"already": True}
            if self.exited:
                raise RuntimeError("程序已退出，请重新运行")
            self.send("-exec-continue", timeout=15)
            self.running = True
            self.stopped = False
            return {"ok": True}

    def stop_session(self):
        if self._lock.acquire(timeout=2.0):
            try:
                self._shutdown_locked()
            finally:
                self._lock.release()
        else:
            self.force_shutdown()
        return {"stopped": True}

    def shutdown(self):
        """退出收尾用：短暂尝试正常结束，锁被占住时直接强杀，不无限等待。"""
        if self._lock.acquire(timeout=0.2):
            try:
                self._shutdown_locked()
            finally:
                self._lock.release()
        else:
            self.force_shutdown()

    @staticmethod
    def _remove_temp(path, retries=10, delay=0.05):
        if not path:
            return True
        for attempt in range(max(1, int(retries))):
            try:
                os.remove(path)
                return True
            except FileNotFoundError:
                return True
            except OSError:
                if attempt + 1 < retries:
                    time.sleep(delay)
        return not os.path.exists(path)

    def _drain_pending_out_files(self, retries=20, delay=0.05):
        for out in list(self._pending_out_files):
            if self._remove_temp(out, retries=retries, delay=delay):
                self._pending_out_files.discard(out)

    @staticmethod
    def _close_proc_pipes(proc):
        if proc is None:
            return
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except Exception:
                    pass

    def _shutdown_locked(self):
        # 在 Windows 上若先删 out 文件而 GDB 仍附加在被调试进程上，OS 会因调试对象尚未释放而报 WinError 32。
        # 因此先延迟删除，待 GDB 与被调试进程全部退出后再统一清理所有 pending temp 文件。
        self._cleanup_attach(defer_remove=True)
        proc = self.proc
        inferior = None
        if proc and proc.poll() is None and not self.remote and not self.exited and self._owns_inferior:
            current_token = _pid_creation_token(self.pid) if self.pid else None
            if self.pid and self._inferior_token is not None and current_token == self._inferior_token:
                inferior = self.pid
            else:
                self._log("[takeapart] 无法确认目标 PID 身份，跳过终止以避免误杀复用进程")
        elif proc and proc.poll() is None and not self.remote and not self.exited and self.pid:
            # 外部附加的目标由 GDB 负责 detach，绝不由 TakeApart 终止。
            try:
                self.send("-target-detach", timeout=8)
            except Exception:
                pass
        if proc and proc.poll() is None:
            try:
                proc.stdin.write("-gdb-exit\n")
                proc.stdin.flush()
            except Exception:
                pass
            try:
                proc.wait(timeout=1.2)
            except Exception:
                lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
        self._close_proc_pipes(proc)
        if proc is not None:
            lifecycle.untrack(proc)
        # gdb 退出时 attach 上的目标会被 detach 继续存活，补一刀确保不残留
        if inferior and lifecycle.is_pid_alive(inferior):
            lifecycle.kill_pid_tree(inferior, timeout=2.0)
        self._drain_pending_out_files(retries=20, delay=0.05)
        tmp = getattr(self, "_ascii_temp", "")
        self._ascii_temp = ""
        self._remove_temp(tmp)
        self._reset_session()

    def _reset_session(self):
        self.proc = None
        self.file_path = ""
        self._ascii_path = ""
        self.remote = ""
        self._probe = False
        self.active = False
        self.running = False
        self.stopped = False
        self.exited = False
        self.pid = None
        self._owns_inferior = False
        self._inferior_token = None
        with self._io_cv:
            self._results.clear()
            self._awaiting = None
        self.breakpoints = {}
        self.modules = []
        self._reg_names = None
        self._prev_reg_vals = {}
        self.thread_id = ""
        self.frame_level = 0
        self.stop_reason = ""
        self.stop_detail = {}
        self.entry_stopped = False
        self._snap = None
        self._snap_seq = -1

    def force_shutdown(self):
        """不拿锁的强杀路径：用于退出时命令线程还卡在锁里的情况。"""
        at = self._attach
        self._attach = None
        if at:
            at["tail_stop"] = True
            tail = at.get("tail_thread")
            if tail is not None and tail is not threading.current_thread():
                try:
                    tail.join(timeout=0.35)
                except Exception:
                    pass
            try:
                lifecycle.kill_tree(at.get("popen"), timeout=2.0, wait=0.5)
            except Exception:
                pass
            try:
                attached_proc = at.get("popen")
                if attached_proc is not None and attached_proc.poll() is None:
                    lifecycle.track(attached_proc)
                elif attached_proc is not None:
                    lifecycle.untrack(attached_proc)
            except Exception:
                pass
            for key in ("f_in", "f_out"):
                try:
                    at[key].close()
                except Exception:
                    pass
            out = at.get("out")
            if out:
                self._pending_out_files.add(out)
        proc = self.proc
        pid = self.pid if proc and proc.poll() is None and not self.remote else None
        if proc is not None:
            lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
            self._close_proc_pipes(proc)
            lifecycle.untrack(proc)
        if pid and not self.exited and self._owns_inferior:
            current_token = _pid_creation_token(pid)
            if self._inferior_token is not None and self._inferior_token == current_token:
                lifecycle.kill_pid_tree(pid, timeout=2.0)
            else:
                self._log("[takeapart] 强杀路径无法确认目标 PID 身份，跳过终止")
        self._drain_pending_out_files(retries=20, delay=0.05)
        tmp = getattr(self, "_ascii_temp", "")
        self._ascii_temp = ""
        self._remove_temp(tmp)
        self._reset_session()

    def _store_bkpt(self, b):
        if not isinstance(b, dict):
            return None
        num = str(b.get("number", ""))
        if not num:
            return None
        typ = str(b.get("type", "")).lower()
        entry = {
            "number": num,
            "addr": b.get("addr", ""),
            "func": b.get("func", ""),
            "file": b.get("file", ""),
            "line": b.get("line", ""),
            "enabled": b.get("enabled", "y") == "y",
            "hits": b.get("times", "0"),
            "temp": b.get("disp", "") == "del",
            "spec": b.get("original-location", "") or b.get("what", ""),
            "cond": b.get("cond", ""),
            "ignore": b.get("ignore", ""),
            "kind": "watch" if "watchpoint" in typ else "break",
        }
        self.breakpoints[num] = entry
        return entry

    def _pull_breakpoints(self):
        payload = self.send("-break-list", timeout=10)
        table = payload.get("BreakpointTable")
        body = table.get("body") if isinstance(table, dict) else None
        for item in body or []:
            if isinstance(item, dict):
                self._store_bkpt(item.get("bkpt"))

    def break_insert(self, spec):
        with self._lock:
            self._require()
            spec = (spec or "").strip()
            if not spec:
                raise RuntimeError("断点表达式为空")
            if len(spec) > 512 or any(ord(ch) < 32 and ch not in ("\t",) for ch in spec):
                raise RuntimeError("断点表达式过长或包含控制字符")
            arg = spec
            if re.match(r"^0x[0-9a-fA-F]+$", spec):
                arg = "*" + spec
            elif spec.startswith("*"):
                arg = spec
            try:
                payload = self.send(f"-break-insert {_mi_cstr(arg)}", timeout=15)
            except RuntimeError as exc:
                if "no symbol table" in str(exc).lower():
                    raise RuntimeError(f"{exc} 目标缺少调试符号，请使用 0x 开头的指令地址设置断点") from exc
                raise
            bp = payload.get("bkpt") or {}
            # MI 不保证为 -break-insert 发 =breakpoint-created 通知，直接把结果记进状态，
            # 否则界面要等到下一次 -break-list 才看得到新断点。
            if isinstance(bp, dict) and bp.get("number"):
                self._store_bkpt(bp)
            return bp

    def break_delete(self, number):
        with self._lock:
            self._require()
            self.send(f"-break-delete {int(number)}", timeout=10)
            self.breakpoints.pop(str(number), None)
            return {"deleted": number}

    def break_condition(self, number, cond):
        with self._lock:
            self._require()
            cond = (cond or "").strip()
            if len(cond) > 512:
                raise RuntimeError("条件表达式过长")
            cmd = f"-break-condition {int(number)}"
            if cond:
                cmd += " " + _mi_cstr(cond)
            self.send(cmd, timeout=10)
            bp = self.breakpoints.get(str(number))
            if bp is not None:
                bp["cond"] = cond
            return {"number": int(number), "cond": cond}

    def break_enable(self, number, enable=True):
        with self._lock:
            self._require()
            cmd = "-break-enable" if enable else "-break-disable"
            self.send(f"{cmd} {int(number)}", timeout=10)
            bp = self.breakpoints.get(str(number))
            if bp is not None:
                bp["enabled"] = bool(enable)
            return {"number": int(number), "enabled": bool(enable)}

    def break_ignore(self, number, count):
        with self._lock:
            self._require()
            count = max(0, int(count))
            self.send(f"-break-after {int(number)} {count}", timeout=10)
            bp = self.breakpoints.get(str(number))
            if bp is not None:
                bp["ignore"] = str(count)
            return {"number": int(number), "ignore": count}

    def break_watch(self, expr, kind="write"):
        with self._lock:
            self._require()
            expr = (expr or "").strip()
            if not expr:
                raise RuntimeError("观察表达式为空")
            if len(expr) > 512:
                raise RuntimeError("观察表达式过长")
            flag = {"write": "", "read": " -r", "access": " -a"}.get(kind, "")
            if re.match(r"^0x[0-9a-fA-F]+$", expr):
                expr = f"*(int*){expr}"
            before = set(self.breakpoints)
            payload = self.send(f"-break-watch{flag} {_mi_cstr(expr)}", timeout=15)
            bp = payload.get("bkpt")
            if not isinstance(bp, dict):
                # -break-watch 的结果字段是 hw-wpt / hw-rwpt / hw-awpt
                for key, val in payload.items():
                    if key.endswith("wpt") and isinstance(val, dict):
                        bp = val
                        break
            if not isinstance(bp, dict) or not bp.get("number"):
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline:
                    new = [v for n, v in self.breakpoints.items() if n not in before]
                    if new:
                        return new[0]
                    time.sleep(0.02)
                return bp if isinstance(bp, dict) else {}
            num = str(bp.get("number"))
            try:
                self._pull_breakpoints()
            except Exception:
                pass
            entry = self.breakpoints.get(num)
            if entry is None:
                entry = self._store_bkpt({
                    "number": num,
                    "type": "watchpoint",
                    "what": expr,
                    "original-location": expr,
                }) or bp
            if isinstance(entry, dict) and not entry.get("addr"):
                try:
                    entry["addr"] = self.evaluate(f"&({expr})")
                except Exception:
                    pass
            return entry

    # ---------- thread / frame / disasm-at ----------
    def thread_select(self, tid):
        with self._lock:
            self._require()
            tid = _strict_scalar(tid, "线程 id", r"[0-9]+(?:\.[0-9]+)?", 32)
            self.send(f"-thread-select {tid}", timeout=10)
            self.thread_id = tid
            self.frame_level = 0
            self._snap = None
            return {"thread": tid}

    def frame_select(self, level):
        with self._lock:
            self._require()
            level = max(0, int(level))
            self.send(f"-stack-select-frame {level}", timeout=10)
            self.frame_level = level
            self._snap = None
            return {"level": level}

    def disasm_at(self, addr, count=48):
        with self._lock:
            self._require()
            count = max(8, min(int(count), 256))
            target = str(addr or "").strip()
            try:
                start = int(target, 0)
            except ValueError:
                val = self.evaluate(target)
                start = int(str(val), 0)
            return {"addr": start, "lines": self._fetch_disasm(start, limit=count)}

    def attach_pid(self, pid):
        with self._lock:
            self._require()
            if self.remote:
                raise RuntimeError("远程会话不能附加本机进程，请先加载本地程序")
            if not getattr(self, "_ascii_path", ""):
                raise RuntimeError("请先“加载”目标程序（用于符号与断点），再附加进程")
            pid = int(pid)
            if pid <= 0 or pid == os.getpid():
                raise RuntimeError("进程 PID 非法")
            if self.stopped and not self.exited and self.pid:
                raise RuntimeError("当前已有被调试进程，请先“结束”再附加")
            before = self.stop_seq
            self._owns_inferior = False
            self._log(f"[takeapart] 附加进程 pid={pid}")
            self.send(f"-target-attach {pid}", timeout=30)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if self.stopped and self.stop_seq != before:
                    break
                time.sleep(0.1)
            self.exited = False
            self._snap = None
            return {"pid": pid, "stopped": bool(self.stopped)}

    # ---------- memory / registers ----------
    def evaluate(self, expr):
        with self._lock:
            self._require()
            if len(str(expr or "")) > 8192:
                raise RuntimeError("表达式过长")
            payload = self.send(f"-data-evaluate-expression {_mi_cstr(expr)}", timeout=10)
            return payload.get("value", "")

    def mem_read(self, addr, length):
        with self._lock:
            self._require()
            length = max(1, min(int(length), 65536))
            start = _strict_address(addr)
            payload = self.send(f"-data-read-memory-bytes {start} {length}", timeout=15)
            blocks = payload.get("memory") or []
            if not blocks:
                raise RuntimeError("读取内存失败")
            parts = []
            base = None
            for b in sorted(blocks, key=lambda x: int(str(x.get("offset", "0")), 16)):
                try:
                    off = int(str(b.get("offset", "0")), 16)
                except ValueError:
                    off = 0
                if base is None:
                    base = int(str(b.get("begin", "0")), 16)
                parts.append((off, bytes.fromhex(b.get("contents", ""))))
            if base is None:
                base = int(str(start), 0) if isinstance(start, str) else int(start)
            buf = bytearray()
            for off, data in parts:
                if len(buf) < off:
                    buf.extend(b"\x00" * (off - len(buf)))
                buf.extend(data)
            data = bytes(buf)
            return {
                "addr": base, "hex": data.hex(), "size": len(data),
                "lines": _hexdump_text(data, base),
            }

    def mem_write(self, addr, hexdata):
        with self._lock:
            self._require()
            start = _strict_address(addr)
            if any(ord(ch) < 32 for ch in str(hexdata or "")):
                raise RuntimeError("写入数据包含控制字符")
            hexclean = re.sub(r"[^0-9a-fA-F]", "", hexdata or "")
            if len(hexclean) < 2 or len(hexclean) % 2:
                raise RuntimeError("写入数据必须是偶数长度的十六进制")
            if len(hexclean) // 2 > MAX_MEM_WRITE_BYTES:
                raise RuntimeError(f"单次内存写入不能超过 {MAX_MEM_WRITE_BYTES // 1024} KiB")
            self.send(f"-data-write-memory-bytes {start} {hexclean}", timeout=10)
            self._snap = None
            return {"addr": start, "bytes": len(hexclean) // 2}

    def reg_write(self, name, value):
        with self._lock:
            self._require()
            reg = _strict_scalar(name, "寄存器名", r"[A-Za-z_][A-Za-z0-9_]*", 64)
            val = _strict_scalar(value, "寄存器值", r"(?:0[xX][0-9a-fA-F]+|[-+]?[0-9]+)", 128)
            self.send(f"-gdb-set ${reg}={val}", timeout=10)
            self._snap = None
            return {"reg": reg, "value": val}

    # ---------- snapshot ----------
    def _fetch_regs(self):
        if self._reg_names is None:
            try:
                payload = self.send("-data-list-register-names", timeout=10)
                names = payload.get("register-names") or []
                self._reg_names = [str(n) for n in names]
            except Exception:
                self._reg_names = []
        try:
            payload = self.send("-data-list-register-values x", timeout=10)
            values = payload.get("register-values") or []
        except Exception:
            return []
        out = []
        skip = re.compile(r"^(xmm|ymm|zmm|st|mm\d|bnd|mxcsr|fs_base|gs_base|k[0-7]|orig_rax)")
        for item in values:
            try:
                idx = int(str(item.get("number", "-1")))
            except ValueError:
                continue
            if idx < 0 or idx >= len(self._reg_names):
                continue
            name = self._reg_names[idx]
            val = str(item.get("value", ""))
            if not name or skip.match(name):
                continue
            if not re.match(r"^(0x[0-9a-fA-F]+|-?\d+)$", val):
                continue
            out.append({"name": name, "value": val})
        return out

    def _fetch_frames(self):
        try:
            payload = self.send("-stack-list-frames 0 30", timeout=10)
            frames = payload.get("stack") or []
        except Exception:
            return []
        out = []
        for fr in frames:
            if isinstance(fr, dict) and isinstance(fr.get("frame"), dict):
                fr = fr["frame"]
            if not isinstance(fr, dict):
                continue
            out.append({
                "level": int(str(fr.get("level", "0"))),
                "addr": fr.get("addr", ""),
                "func": fr.get("func", "??"),
                "file": os.path.basename(str(fr.get("file", "") or "")),
                "line": fr.get("line", ""),
            })
        return out

    def _fetch_threads(self):
        try:
            payload = self.send("-thread-info", timeout=10)
            threads = payload.get("threads") or []
        except Exception:
            return []
        out = []
        for t in threads:
            if not isinstance(t, dict):
                continue
            fr = t.get("frame") or {}
            out.append({
                "id": t.get("id", ""),
                "state": t.get("state", ""),
                "func": fr.get("func", "") if isinstance(fr, dict) else "",
                "addr": fr.get("addr", "") if isinstance(fr, dict) else "",
            })
        return out

    def _fetch_modules(self):
        try:
            payload = self.send("-file-list-shared-libraries", timeout=10)
            libs = payload.get("shared-libraries") or []
        except Exception:
            return self.modules
        out = []
        for lib in libs[:300]:
            if not isinstance(lib, dict):
                continue
            ranges = lib.get("ranges") or []
            lo = hi = 0
            if ranges and isinstance(ranges[0], dict):
                try:
                    lo = int(str(ranges[0].get("from", "0")), 16)
                    hi = int(str(ranges[0].get("to", "0")), 16)
                except ValueError:
                    pass
            out.append({"name": lib.get("target-name") or lib.get("id") or "", "from": lo, "to": hi})
        self.modules = out
        return out

    def _fetch_disasm(self, pc, limit=28):
        if not pc:
            return []
        limit = max(1, min(int(limit), 256))
        try:
            r = self.mem_read(hex(pc), max(64, min(limit * 8, 4096)))
            data = bytes.fromhex(r["hex"])
        except Exception:
            return []
        if not capstone or not data:
            return []
        try:
            mode = capstone.CS_MODE_64
            arch = capstone.CS_ARCH_X86
            if self.arch == "x86-32":
                mode = capstone.CS_MODE_32
            elif self.arch == "arm":
                arch, mode = capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM
            elif self.arch == "thumb":
                arch, mode = capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB
            elif self.arch == "arm64":
                arch, mode = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
            md = capstone.Cs(arch, mode)
            md.detail = False
            out = []
            for insn in md.disasm(data, pc):
                out.append({
                    "ea": insn.address,
                    "bytes": insn.bytes.hex(),
                    "text": f"{insn.mnemonic} {insn.op_str}".strip(),
                })
                if len(out) >= limit:
                    break
            return out
        except Exception:
            return []

    def _decode_flags(self, name, val_int):
        low = (name or "").lower()
        if low in ("eflags", "rflags"):
            bits = ((0, "CF"), (2, "PF"), (4, "AF"), (6, "ZF"), (7, "SF"), (9, "IF"), (10, "DF"), (11, "OF"))
            on = [lbl for bit, lbl in bits if val_int & (1 << bit)]
            return "[" + (" ".join(on) if on else "0") + "]"
        if low in ("cpsr", "xpsr", "psr"):
            bits = ((31, "N"), (30, "Z"), (29, "C"), (28, "V"), (5, "T"))
            on = [lbl for bit, lbl in bits if val_int & (1 << bit)]
            return "[" + (" ".join(on) if on else "0") + "]"
        return ""

    def _enrich_regs(self, regs, modules, frames):
        """为寄存器补充单步变化标记、标志位解码与轻量 Telescope 指针解引用预览。"""
        prev = getattr(self, "_prev_reg_vals", None) or {}
        cur_map = {}
        frame_by_addr = {}
        for fr in frames or []:
            try:
                fa = int(str(fr.get("addr") or "0"), 16)
                if fa and fr.get("func") and fr.get("func") != "??":
                    frame_by_addr[fa] = fr["func"]
            except ValueError:
                pass
        prio = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9",
                "eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp",
                "r0", "r1", "r2", "r3", "r4", "x0", "x1", "x2", "x3", "x4",
                "a0", "a1", "a2", "a3", "sp", "lr", "ra"}
        probed = {}
        probes_left = 0 if self._probe else 8  # 不自动解引用可能指向读清零外设的寄存器
        for r in regs:
            nm = r["name"]
            val_s = r["value"]
            cur_map[nm] = val_s
            r["changed"] = bool(prev and nm in prev and prev[nm] != val_s)
            try:
                v = int(val_s, 16) if str(val_s).startswith(("0x", "0X")) else int(val_s)
            except ValueError:
                continue
            fl = self._decode_flags(nm, v)
            if fl:
                r["hint"] = fl
                continue
            if v < 0x1000:
                continue
            if v in frame_by_addr:
                r["hint"] = f"→ {frame_by_addr[v]}"
                continue
            mod_label = ""
            for m in modules or []:
                lo, hi = int(m.get("from") or 0), int(m.get("to") or 0)
                if lo and hi and lo <= v < hi:
                    mbase = os.path.basename(str(m.get("name") or ""))
                    if mbase:
                        mod_label = f"{mbase}+0x{v - lo:x}"
                    break
            if nm.lower() in prio and probes_left > 0:
                if v not in probed:
                    probes_left -= 1
                    snippet = ""
                    try:
                        payload = self.send(f"-data-read-memory-bytes {hex(v)} 40", timeout=1.2)
                        blks = payload.get("memory") or []
                        if blks and blks[0].get("contents"):
                            raw = bytes.fromhex(blks[0]["contents"])
                            ascii_run = bytearray()
                            for b in raw:
                                if 32 <= b < 127:
                                    ascii_run.append(b)
                                elif b in (9, 10, 13) and len(ascii_run) >= 3:
                                    ascii_run.append(32)
                                else:
                                    break
                            if len(ascii_run) >= 4:
                                txt = ascii_run.decode("ascii", "ignore").strip()
                                if len(txt) >= 3:
                                    snippet = f'"{txt[:28]}"' + ("…" if len(txt) > 28 else "")
                    except Exception:
                        snippet = ""
                    probed[v] = snippet
                if probed.get(v):
                    r["hint"] = "→ " + probed[v]
                    continue
            if mod_label:
                r["hint"] = "→ " + mod_label
        self._prev_reg_vals = cur_map

    def snapshot(self, force=False):
        with self._lock:
            if self.proc and self.proc.poll() is not None:
                self._shutdown_locked()
            base = {
                "active": bool(self.active),
                "running": bool(self.running),
                "stopped": bool(self.stopped),
                "exited": bool(self.exited),
                "pid": self.pid,
                "reason": self.stop_reason,
                "file": self.file_path,
                "remote": self.remote,
                "arch": self.arch,
                "console_seq": self.console_seq,
                "console": list(self.console)[-800:],
                "breakpoints": list(self.breakpoints.values()),
                "stop_seq": self.stop_seq,
                "thread": self.thread_id,
                "frame_level": self.frame_level,
            }
            if not self.active:
                return base
            if not self.stopped or self.exited:
                return base
            if not force and self._snap is not None and self._snap_seq == self.stop_seq:
                snap = dict(self._snap)
                snap.update({
                    "console_seq": self.console_seq,
                    "console": list(self.console)[-800:],
                    "breakpoints": list(self.breakpoints.values()),
                    "running": self.running,
                    "stopped": self.stopped,
                    "exited": self.exited,
                    "reason": self.stop_reason,
                    "pid": self.pid,
                    "thread": self.thread_id,
                    "frame_level": self.frame_level,
                })
                return snap
            regs = self._fetch_regs()
            frames = self._fetch_frames()
            threads = self._fetch_threads()
            modules = self._fetch_modules()
            try:
                self._enrich_regs(regs, modules, frames)
            except Exception:
                pass
            pc = None
            regmap = {r["name"]: r["value"] for r in regs}
            for key in ("rip", "pc", "eip"):
                if key in regmap:
                    try:
                        pc = int(regmap[key], 16)
                    except ValueError:
                        pc = None
                    break
            sp_val = 0
            for key in ("rsp", "sp", "esp"):
                if key in regmap:
                    try:
                        sp_val = int(regmap[key], 16)
                    except ValueError:
                        sp_val = 0
                    break
            stack_hex = []
            if sp_val:
                try:
                    stack_hex = self.mem_read(hex(sp_val), 128)["lines"]
                except Exception:
                    stack_hex = []
            disasm = self._fetch_disasm(pc) if pc else []
            snap = dict(base)
            snap.update({
                "regs": regs,
                "frames": frames,
                "threads": threads,
                "modules": modules,
                "pc": pc,
                "sp": sp_val,
                "disasm": disasm,
                "stack": stack_hex,
                "stop_seq": self.stop_seq,
            })
            self._snap = snap
            self._snap_seq = self.stop_seq
            return snap
