"""外部模拟器接入（qemu-user）：启动 `-g` 等待 GDB，再复用现有远程调试链路。

只负责“拉起用户本机已有的 qemu-*”，不下载、不捆绑任何二进制；找不到时给出
明确提示。所有命令都按 argv 列表执行，不经过 shell。
"""

import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from collections import deque
from pathlib import Path

from . import lifecycle

ROOT = Path(__file__).resolve().parent.parent
VENDOR_QEMU = ROOT / "vendor" / "qemu"

# 常见 qemu-user 可执行文件名（Windows 下带 .exe）
QEMU_NAMES = (
    "qemu-arm", "qemu-armeb", "qemu-aarch64", "qemu-aarch64_be",
    "qemu-mips", "qemu-mipsel", "qemu-mips64", "qemu-mips64el",
    "qemu-i386", "qemu-x86_64", "qemu-riscv32", "qemu-riscv64",
    "qemu-ppc", "qemu-ppc64", "qemu-ppc64le", "qemu-sparc", "qemu-sparc64",
    "qemu-mipsn32", "qemu-mipsn32el", "qemu-loongarch64",
    "qemu-sh4", "qemu-sh4eb",
)
_QEMU_NAME_RE = re.compile(r"^qemu-[A-Za-z0-9_.-]+(?:\.exe)?$", re.I)
MAX_OUTPUT_LINES = 300

_MACHINE_NAMES = {
    2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
    22: "S390", 40: "ARM", 42: "SuperH", 43: "SPARC64", 62: "x86-64", 94: "Xtensa",
    183: "AArch64", 243: "RISC-V", 258: "LoongArch",
}
# machine -> bits -> endian(1=LE,2=BE) -> qemu 名字
_EMU_BY_MACHINE = {
    3: {32: {1: "qemu-i386"}},
    62: {64: {1: "qemu-x86_64"}},
    40: {32: {1: "qemu-arm", 2: "qemu-armeb"}},
    42: {32: {1: "qemu-sh4", 2: "qemu-sh4eb"}},
    183: {64: {1: "qemu-aarch64", 2: "qemu-aarch64_be"}},
    8: {32: {1: "qemu-mipsel", 2: "qemu-mips"},
        64: {1: "qemu-mips64el", 2: "qemu-mips64"}},
    20: {32: {2: "qemu-ppc"}},
    21: {64: {2: "qemu-ppc64", 1: "qemu-ppc64le"}},
    243: {32: {1: "qemu-riscv32", 2: "qemu-riscv32"},
          64: {1: "qemu-riscv64", 2: "qemu-riscv64"}},
    2: {32: {2: "qemu-sparc"}},
    43: {64: {2: "qemu-sparc64"}},
    258: {64: {1: "qemu-loongarch64"}},
}


def elf_info(path):
    """读取 ELF 头，返回位数/端序/机器与可用 qemu 名字。只读，不启动任何东西。"""
    p = Path(str(path or "")).expanduser()
    if not p.is_file():
        raise RuntimeError(f"文件不存在：{p}")
    with p.open("rb") as f:
        head = f.read(64)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        raise RuntimeError("不是 ELF 文件（固件里的裸镜像请先载入静态分析或裁出可执行段）")
    cls, data = head[4], head[5]
    if cls not in (1, 2) or data not in (1, 2):
        raise RuntimeError("ELF 头字段异常（class/data）")
    bits = 32 if cls == 1 else 64
    endian = 1 if data == 1 else 2
    machine = struct.unpack_from("<H" if endian == 1 else ">H", head, 18)[0]
    names = []
    hit = (_EMU_BY_MACHINE.get(machine) or {}).get(bits) or {}
    if hit.get(endian):
        names.append(hit[endian])
    gdb_arch = {40: "arm", 183: "arm64", 3: "x86-32", 62: "x86-64"}.get(machine, "")
    return {
        "path": str(p), "bits": bits,
        "endian": "little" if endian == 1 else "big",
        "machine": machine, "arch": _MACHINE_NAMES.get(machine, f"machine {machine}"),
        "gdb_arch": gdb_arch,
        "qemu": names,
        "note": "" if names else "该架构没有常用的 qemu-user 构建；可改用 OpenOCD / 远程 gdbserver",
    }


def detect():
    """查找本机已有的 qemu-user 与 gdb-multiarch。不下载、不修改 PATH。"""
    found = {}

    def add(path):
        name = Path(path).stem.lower()
        if name not in found:
            found[name] = str(path)

    try:
        for p in sorted(VENDOR_QEMU.iterdir()):
            if p.is_file() and _QEMU_NAME_RE.match(p.name):
                add(p)
    except OSError:
        pass
    for name in QEMU_NAMES:
        path = shutil.which(name)
        if path:
            add(path)
    items = [{"name": k, "path": v} for k, v in sorted(found.items())]
    multi = ""
    for name in ("gdb-multiarch", "gdb-multiarch.exe"):
        multi = shutil.which(name) or ""
        if not multi:
            for cand in (ROOT / "vendor" / "gdb" / "multiarch" / name,
                         ROOT / "vendor" / "gdb" / name):
                if cand.is_file():
                    multi = str(cand)
                    break
        if multi:
            break
    return {
        "qemu": items, "count": len(items),
        "vendor_dir": str(VENDOR_QEMU),
        "gdb_multiarch": multi,
        "gdb_installable": (not multi) and os.name == "nt",
        "hint": "" if items else (
            "未检测到 qemu-user（可选）：Windows 没有官方 qemu-user 构建；"
            "可把第三方 qemu-arm.exe / qemu-mipsel.exe 等放进 vendor/qemu 或加入 PATH，"
            "或在 WSL/Linux 里运行 qemu-*-static -g <端口> 后用「远程目标」接入"),
    }


def _port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _listener_pids(port):
    """Return listener PIDs when psutil can expose the local socket owner."""
    try:
        import psutil
        out = set()
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port == int(port):
                if conn.pid:
                    out.add(int(conn.pid))
        return out
    except Exception:
        pass
    try:
        if os.name == "nt":
            raw = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True,
                                 text=True, encoding="ascii", errors="ignore", timeout=2).stdout
            wanted = {f"127.0.0.1:{int(port)}", f"0.0.0.0:{int(port)}", f"[::]:{int(port)}"}
            out = set()
            for line in raw.splitlines():
                cols = line.split()
                if len(cols) >= 5 and cols[0].upper() == "TCP" and cols[3].upper() == "LISTENING":
                    if cols[1] in wanted and cols[-1].isdigit():
                        out.add(int(cols[-1]))
            return out
    except Exception:
        pass
    return set()


class EmulatorManager:
    MAX_OUTPUT_LINE = 64 * 1024
    def __init__(self):
        self._lock = threading.RLock()
        self.proc = None
        self.elf = ""
        self.arch = ""
        self.gdb_arch = ""
        self.port = 0
        self.qemu = ""
        self.argv = []
        self.started_at = 0.0
        self.output = deque(maxlen=MAX_OUTPUT_LINES)
        self.exit_code = None
        self.error = ""
        self._reader = None

    def status(self):
        with self._lock:
            proc = self.proc
            running = bool(proc and proc.poll() is None)
            if proc and not running and self.exit_code is None:
                self.exit_code = proc.returncode
            return {
                "running": running,
                "pid": proc.pid if running else None,
                "exit_code": self.exit_code,
                "elf": self.elf,
                "arch": self.arch,
                "gdb_arch": self.gdb_arch,
                "port": self.port or None,
                "qemu": self.qemu,
                "argv": list(self.argv),
                "uptime": round(time.time() - self.started_at, 1) if running else 0,
                "output": list(self.output)[-60:],
                "error": self.error,
                "detected": detect(),
            }

    def _read_output(self, proc):
        try:
            for line in iter(lambda: proc.stdout.readline(self.MAX_OUTPUT_LINE), ""):
                text = line.rstrip("\r\n")
                if text:
                    self.output.append(text[:self.MAX_OUTPUT_LINE])
        except Exception:
            pass
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
            with self._lock:
                if self.proc is proc and self.exit_code is None:
                    self.exit_code = proc.poll()
            lifecycle.untrack(proc)

    def _resolve_qemu(self, value, info):
        text = str(value or "").strip().strip('"')
        if text:
            p = Path(text).expanduser()
            if not _QEMU_NAME_RE.match(p.name):
                raise RuntimeError("模拟器必须是 qemu-* 可执行文件（例如 qemu-arm.exe）")
            if "\\" not in text and "/" not in text:
                found = shutil.which(text)
                if not found:
                    raise RuntimeError(f"PATH 中找不到 {text}")
                p = Path(found)
            if not p.is_file():
                raise RuntimeError(f"模拟器不存在：{p}")
            return str(p)
        det = {item["name"]: item["path"] for item in detect()["qemu"]}
        for name in info["qemu"]:
            if name in det:
                return det[name]
        cand = " / ".join(info["qemu"]) or "（无）"
        raise RuntimeError(
            f"未找到可用的 qemu-user（需要 {cand}）。Windows 没有官方 qemu-user 构建："
            "可把第三方 qemu-*.exe 放进 vendor/qemu 或加入 PATH，"
            "或在 WSL/Linux 里运行 qemu-*-static -g <端口> 后用「远程目标」接入")

    def start(self, elf, qemu="", port=1234, sysroot=""):
        with self._lock:
            if self.proc and self.proc.poll() is None:
                raise RuntimeError("已有模拟器在运行，请先停止")
            info = elf_info(elf)
            try:
                port = int(port or 1234)
            except (TypeError, ValueError):
                raise RuntimeError("端口必须是整数")
            if port < 1024 or port > 65535:
                raise RuntimeError("端口范围应为 1024-65535")
            if not _port_free(port):
                raise RuntimeError(f"端口 {port} 已被占用，换一个或先关闭占用程序")
            sysroot = str(sysroot or "").strip().strip('"')
            if sysroot and not Path(sysroot).is_dir():
                raise RuntimeError(f"根目录不存在：{sysroot}")
            exe = self._resolve_qemu(qemu, info)
            argv = [exe, "-g", str(port)]
            if sysroot:
                argv += ["-L", sysroot]
            argv.append(info["path"])
            self.output.clear()
            self.exit_code = None
            self.error = ""
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = subprocess.Popen(
                    argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace",
                    creationflags=flags, cwd=str(Path(info["path"]).parent),
                    start_new_session=(os.name != "nt"))
            except OSError as e:
                raise RuntimeError(f"启动模拟器失败：{e}")
            lifecycle.track(proc)
            self.proc = proc
            self.elf = info["path"]
            self.arch = f"{info['arch']} {info['bits']} 位 {info['endian']}"
            self.gdb_arch = info.get("gdb_arch") or ""
            self.port = port
            self.qemu = exe
            self.argv = argv
            self.started_at = time.time()
            self._reader = threading.Thread(target=self._read_output, args=(proc,),
                                            name="takeapart-qemu", daemon=True)
            self._reader.start()
        # qemu -g 会停在等待 GDB 的状态；若立刻退出说明参数/权限/依赖有问题
        time.sleep(1.0)
        with self._lock:
            if self.proc is proc and proc.poll() is not None:
                self.exit_code = proc.returncode
                tail = "\n".join(list(self.output)[-12:])
                self.error = "模拟器已退出" + (f"（code {proc.returncode}）" if proc.returncode is not None else "")
                raise RuntimeError(self.error + (f"\n{tail}" if tail else ""))
            owners = _listener_pids(port)
            if owners and proc.pid not in owners:
                try:
                    lifecycle.kill_tree(proc, timeout=2.0, wait=0.5)
                finally:
                    self.proc = None
                    lifecycle.untrack(proc)
                raise RuntimeError("模拟器端口被其他进程占用，已拒绝连接以避免接入错误服务")
            return self.status()

    def stop(self):
        with self._lock:
            proc = self.proc
            if not proc:
                return {"stopped": False}
            self.proc = None
            running = proc.poll() is None
            if running:
                lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass
            lifecycle.untrack(proc)
            self.exit_code = proc.poll()
            return {"stopped": True, "was_running": running}
