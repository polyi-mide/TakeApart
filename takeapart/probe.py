"""Local SWD bridge. Only fixed server commands and validated device names."""
import os
import re
import shutil
import subprocess
import threading
import time
import itertools
from collections import deque
from pathlib import Path

from . import lifecycle
from . import chipdb
from .safe_text import safe_text
from .emulator import _port_free, elf_info


def _listener_pids_checked(port):
    """Return ``(pids, supported)`` for local TCP listeners without binding the port.

    Polling a newly spawned GDB server with ``socket.bind()`` races with the
    server's own ``bind()`` on Windows and can make OpenOCD/pyOCD/J-Link fail
    with ``WinError 10048``. Querying the OS socket table is strictly passive.
    """
    try:
        import psutil
        out = set()
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port == int(port):
                if conn.pid:
                    out.add(int(conn.pid))
        return out, True
    except Exception:
        pass
    try:
        if os.name == "nt":
            res = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True,
                                 text=True, encoding="ascii", errors="ignore", timeout=2)
            if res.returncode == 0:
                wanted = {f"127.0.0.1:{int(port)}", f"0.0.0.0:{int(port)}", f"[::]:{int(port)}"}
                out = set()
                for line in res.stdout.splitlines():
                    cols = line.split()
                    if len(cols) >= 5 and cols[0].upper() == "TCP" and cols[3].upper() == "LISTENING":
                        if cols[1] in wanted and cols[-1].isdigit():
                            out.add(int(cols[-1]))
                return out, True
    except Exception:
        pass
    return set(), False


def _listener_pids(port):
    """Return local TCP listener PIDs for a port when the platform exposes them."""
    pids, _ = _listener_pids_checked(port)
    return pids


def detect():
    tools = {}
    # Never resolve a server from a board/project folder via an implicit cwd search.
    paths = [Path(d.strip('"')) for d in os.get_exec_path() if os.path.isabs(d.strip('"'))]
    for key, names in {"openocd": ["openocd"], "pyocd": ["pyocd"],
                       "jlink": ["JLinkGDBServerCL", "JLinkGDBServerCLExe"]}.items():
        for name in names:
            binary = name + (".exe" if os.name == "nt" else "")
            path = next((str(d / binary) for d in paths if shutil.which(str(d / binary))), None)
            if path and (os.name != "nt" or path.lower().endswith(".exe")):
                tools[key] = os.path.abspath(path)
                break
    if os.name == "nt" and "jlink" not in tools:
        for env in ("ProgramFiles", "ProgramFiles(x86)"):
            if os.getenv(env):
                found = sorted((Path(os.environ[env]) / "SEGGER").glob("JLink*/JLinkGDBServerCL.exe"))
                if found:
                    tools["jlink"] = str(found[-1])
                    break
    return tools


def suggestions(mcus):
    result = []
    try:
        items = itertools.islice(iter(mcus), 64)
    except Exception:
        return result
    for item in items:
        item_data = item if isinstance(item, dict) else {}
        profile = item_data.get("profile") if isinstance(item_data, dict) else None
        fields = (item_data.get("comment"), item_data.get("pattern"),
                  profile.get("family") if isinstance(profile, dict) else None)
        matched = False
        for field in fields:
            match = re.search(r"STM32([FGHL][0-9])[A-Z0-9]*",
                              safe_text(field, 128, strip=True, clean=True).upper())
            if not match:
                continue
            model, family = match.group(), match[1]
            if family not in ("F2", "F4", "F7", "L4", "G4", "G0", "F0", "F1", "F3", "H7", "L0", "L1"):
                continue
            cfg = "stm32l1" if family == "L1" else "stm32" + family.lower() + "x"
            device = model[:11] if len(model) >= 11 else ""
            result.append(dict(label=safe_text(item_data.get("designator"), 64, strip=True) + " " + model,
                               openocd=cfg, jlink=device, pyocd=device.lower()))
            matched = True
            break
        if matched:
            continue
        # The chip database contains Linux SoCs and non-ST MCU families too.
        # Their OpenOCD target names are not universally portable, so only
        # populate a target when the profile supplies a concrete family and
        # mark OpenOCD for manual review instead of inventing a cfg filename.
        if not isinstance(profile, dict):
            for field in fields:
                profile = chipdb.lookup_mcu(field)
                if profile:
                    break
        if not isinstance(profile, dict):
            continue
        key = safe_text(profile.get("matched_key") or profile.get("family"), 64, strip=True)
        if not key:
            continue
        label = safe_text(item_data.get("designator"), 64, strip=True)
        family = safe_text(profile.get("family") or key, 64, strip=True)
        result.append(dict(label=(label + " " if label else "") + family,
                           openocd="", jlink=key, pyocd=key.lower(),
                           manual_review=True,
                           reason="芯片档案已识别，OpenOCD 目标名需按供应商脚本确认"))
    return result


def arguments(kind, target, adapter, port, speed):
    if not (1024 <= port <= 65533 and 10 <= speed <= 10000):
        raise ValueError("端口范围 1024–65533，SWD 速度范围 10–10000 kHz")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", target):
        raise ValueError("请填写有效的目标名称，仅支持字母、数字、下划线和短横线")
    if kind == "openocd":
        if adapter not in ("stlink", "cmsis-dap"):
            raise ValueError("请选择 ST-Link 或 CMSIS-DAP")
        # Older ST-Link scripts use HLA, newer scripts use the native SWD driver.
        transport = "transport select swd"
        if adapter == "stlink":
            transport = "if {[catch {transport select hla_swd}]} {transport select swd}"
        return ["-c", "bindto 127.0.0.1", "-c", "telnet_port disabled", "-c", "tcl_port disabled",
                "-c", f"gdb_port {port}", "-f", f"interface/{adapter}.cfg",
                "-c", transport, "-f", f"target/{target}.cfg",
                "-c", f"adapter speed {speed}"]
    if kind == "pyocd":
        return ["gdbserver", "--no-config", "-O", "serve_local_only=true", "-O", "dap_protocol=swd",
                "-t", target, "-p", str(port), "-f", str(speed * 1000)]
    if kind == "jlink":
        return ["-device", target, "-if", "SWD", "-speed", str(speed), "-port", str(port),
                "-localhostonly", "1", "-nogui", "-singlerun"]
    raise ValueError("未知探针服务")


class Probe:
    def __init__(self):
        self.lock = threading.RLock()
        self.fault = ""
        self._closed = threading.Event()
        self._pending = None
        self.proc = None
        self.remote = ""
        self.entry = ""
        self.log = deque(maxlen=10)

    def cancel(self):
        pending = self._pending
        if pending is not None:
            pending.set()
            return True
        return False

    def stop(self):
        self.cancel()
        with self.lock:
            self._closed.set()
            if self.proc is not None:
                lifecycle.kill_tree(self.proc)
                lifecycle.untrack(self.proc)
                self.proc = None
            self.remote = ""
            self.entry = ""

    def _read(self, proc, log):
        with proc.stdout:
            for line in iter(lambda: proc.stdout.readline(2048), ""):
                log.append(line.strip()[:300])
        if proc.poll() is not None:
            lifecycle.untrack(proc)

    def _watch(self, done, cancel, proc, gdb):
        # No bridge lock here: a stalled MI command may hold it until timeout.
        deadline = time.monotonic() + 60
        while not done.wait(0.1):
            if cancel.is_set() or time.monotonic() >= deadline:
                cancel.set()
                debugger = gdb.proc
                if debugger and not done.is_set():
                    lifecycle.kill_tree(debugger, timeout=1, wait=0.3)
                if not done.is_set():
                    lifecycle.kill_tree(proc, timeout=1, wait=0.3)
                return

    def _monitor(self, closed, proc, debugger, gdb):
        # The two processes belong to this session only. Recheck after taking
        # the lock so a late exit cannot stop an already reconnected session.
        while not closed.wait(0.3):
            if proc.poll() is None and debugger.poll() is None:
                continue
            with self.lock:
                if closed.is_set() or self.proc is not proc:
                    return
                self.fault = "探针服务异常退出" if proc.poll() is not None else "GDB 异常退出"
                try:
                    if gdb.proc is debugger:
                        gdb.stop_session()
                finally:
                    self.stop()
            return

    def connect(self, gdb, exe, req):
        with self.lock:
            if self.proc or gdb.active:
                raise RuntimeError("请先结束当前调试会话")
            if not exe:
                raise RuntimeError("请先在模拟器面板安装 gdb-multiarch")
            server = detect().get(req.kind)
            if not server:
                raise RuntimeError("未检测到所选 GDB Server，请安装后加入 PATH")
            argv = arguments(req.kind, req.target.strip(), req.adapter, req.port, req.speed)
            path = req.path.strip()
            if path:
                info = elf_info(path)
                if info["machine"] != 40 or info["endian"] != "little" or info["bits"] != 32:
                    raise ValueError("请选择小端 ARM32 ELF，或留空无符号连接")
                path = info["path"]
            if not _port_free(req.port):
                raise RuntimeError("本机 GDB 端口已占用")
            self.log = deque(maxlen=10)
            self.fault = ""
            self._closed = threading.Event()
            self.remote = f"127.0.0.1:{req.port}"
            started = False
            reader = None
            done, cancel = threading.Event(), threading.Event()
            self._pending = cancel
            try:
                self.proc = subprocess.Popen([server, *argv], cwd=str(Path(server).parent),
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace",
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    start_new_session=(os.name != "nt"))
                lifecycle.track(self.proc)
                owned_pids = {int(self.proc.pid)}
                try:
                    import psutil
                    owned_pids.update(int(p.pid) for p in psutil.Process(self.proc.pid).children(recursive=True))
                except Exception:
                    pass
                reader = threading.Thread(target=self._read, args=(self.proc, self.log), daemon=True)
                reader.start()
                threading.Thread(target=self._watch, args=(done, cancel, self.proc, gdb),
                                 name="probe-watch", daemon=True).start()
                # Wait passively for the probe server to listen: never connect()
                # (would consume single-client GDB servers) and avoid bind()
                # polling when passive socket inspection is available so we
                # never steal the port out from under the child on Windows.
                deadline = time.monotonic() + 15
                owners = set()
                while True:
                    if self.proc.poll() is not None:
                        raise RuntimeError("探针服务提前退出，请检查 USB 驱动、板卡供电、SWD 接线和目标名称")
                    owners, passive_ok = _listener_pids_checked(req.port)
                    if passive_ok:
                        if owners:
                            break
                    else:
                        if not _port_free(req.port):
                            break
                    if time.monotonic() >= deadline:
                        raise RuntimeError("探针服务启动超时，请检查接线、供电和目标型号")
                    if cancel.wait(0.1):
                        raise RuntimeError("连接已取消")
                try:
                    import psutil
                    owned_pids.update(int(p.pid) for p in psutil.Process(self.proc.pid).children(recursive=True))
                except Exception:
                    pass
                if not owners:
                    owners = _listener_pids(req.port)
                if owners and not (owners & owned_pids):
                    raise RuntimeError("GDB 端口被其他进程抢占，已拒绝连接以避免接入错误服务")
                if self.proc.poll() is not None:
                    raise RuntimeError("探针服务已退出")
                started = True
                if cancel.is_set():
                    raise RuntimeError("连接已取消")
                gdb.start(exe, probe=True)
                gdb.last_cmd = exe
                gdb.load(path, self.remote, "arm", probe=True)
                if req.kind == "jlink":
                    gdb.command_output("monitor reset")
                    gdb.command_output("monitor halt")
                else:
                    gdb.command_output("monitor reset halt")
                gdb.command_output("maintenance flush register-cache")
                snap = gdb.snapshot(True)
                pc = snap.get("pc")
                if pc is None or not snap.get("stopped") or snap.get("exited"):
                    raise RuntimeError("复位后无法确认停点，请检查目标型号和 SWD 速度")
                self.entry = f"复位后已暂停 · PC 0x{pc:08X}"
                if path:
                    try:
                        value = gdb.evaluate("(unsigned long)&Reset_Handler")
                        reset = int(value.split()[0], 0) & ~1
                    except (RuntimeError, ValueError, IndexError):
                        self.entry += " · 无 Reset_Handler 符号"
                    else:
                        self.entry += (" · 已停在 Reset_Handler" if pc == reset else
                                       f" · 与 Reset_Handler (0x{reset:08X}) 不同，请核对启动映射")
                if cancel.is_set():
                    raise RuntimeError("连接已取消")
                threading.Thread(target=self._monitor, args=(self._closed, self.proc, gdb.proc, gdb),
                                 name="probe-monitor", daemon=True).start()
                snap["probe_entry"] = self.entry
                return snap
            except Exception as exc:
                done.set()
                self._pending = None
                try:
                    if started:
                        gdb.stop_session()
                finally:
                    self.stop()
                if reader and reader.ident:
                    reader.join(timeout=0.3)
                detail = "连接已取消或超时" if cancel.is_set() else str(exc)
                raise RuntimeError("\n".join([detail, *self.log.copy()])) from exc
            finally:
                done.set()
                self._pending = None
