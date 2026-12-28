"""TakeApart 静态分析 worker（Ghidra 内核）。

Ghidra 的 Program/项目句柄是进程级状态，一个进程同时只服务一个数据库，
所以放在独立进程里跑；与父进程之间走回环 TCP + 换行分隔 JSON，
stdout/stderr 先重定向到日志文件，避免 JVM 的输出污染协议。

协议：{"id": <int>, "cmd": <str>, "args": {...}}  ->
      {"id": <int>, "ok": true, "data": ...} | {"id": <int>, "ok": false, "error": "..."}

命令集与字段结构与原来的 IDA 版一致，上层（server.py / agent.py /
debug_decomp.py）无需改动。
"""

import gc
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import traceback

from contextlib import contextmanager
from pathlib import Path

BASE_DIR = Path(os.environ.get("TAKEAPART_ROOT") or Path(__file__).absolute().parent.parent)

# 固件裸镜像 / 处理器名 -> Ghidra LanguageID。
# 键同时接受原 IDA 风格（ARM:ARMv7-M、mipsl…）和 Ghidra 风格（MIPS:LE:32:default）。
LANG_MAP = {
    "arm:armv7-m": "ARM:LE:32:Cortex",
    "arm:armv7m": "ARM:LE:32:Cortex",
    "arm:armv8-m": "ARM:LE:32:Cortex",
    "arm:armv7": "ARM:LE:32:v7",
    "arm:armv5t": "ARM:LE:32:v5t",
    "arm:armv8-a": "AARCH64:LE:64:v8A",
    "arm:armv8a": "AARCH64:LE:64:v8A",
    "arm64": "AARCH64:LE:64:v8A",
    "aarch64": "AARCH64:LE:64:v8A",
    "mipsl": "MIPS:LE:32:default",
    "mipsb": "MIPS:BE:32:default",
    "mips64l": "MIPS:LE:64:default",
    "mips64b": "MIPS:BE:64:default",
    "ppc": "PowerPC:BE:32:default",
    "powerpc": "PowerPC:BE:32:default",
    "ppc64": "PowerPC:BE:64:default",
    "riscv32": "RISCV:LE:32:RV32GC",
    "rv32": "RISCV:LE:32:RV32GC",
    "riscv": "RISCV:LE:64:RV64GC",
    "riscv64": "RISCV:LE:64:RV64GC",
    "rv64": "RISCV:LE:64:RV64GC",
}


class _FilteredLog:
    """过滤 PyGhidra/JPype 初始化时的已知噪声，保留真实错误。

    PyGhidra 3.2 会为每个 Java 类打印一组
    "Failed to add property customizations ... Java slot is null" 堆栈，
    一次启动几百行，容易把真正的错误淹没。这里只丢弃这一组固定模式。
    """

    def __init__(self, raw):
        self._raw = raw
        self._buf = ""
        self._drop = False
        self._groups = 0
        self._lines = 0
        self._lock = threading.Lock()
        self.encoding = "utf-8"
        self.errors = "replace"

    def write(self, text):
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8", "replace")
        elif not isinstance(text, str):
            text = str(text)
        with self._lock:
            self._buf += text
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                keep = self._accept(line)
                if keep is not None:
                    self._raw.write(keep + "\n")
        return len(text)

    def _accept(self, line):
        s = line.strip()
        if self._drop:
            if (line.startswith("  File ")
                    or line.startswith("    ")
                    or s == "Traceback (most recent call last):"
                    or s.startswith("AttributeError: Java slot is null")
                    or not s):
                self._lines += 1
                return None
            self._drop = False
        if line.startswith("Failed to add property customizations for <java class"):
            self._drop = True
            self._groups += 1
            self._lines += 1
            return None
        return line

    def flush(self):
        with self._lock:
            if self._buf:
                keep = self._accept(self._buf)
                if keep is not None:
                    self._raw.write(keep)
                self._buf = ""
            self._raw.flush()

    def close(self):
        with self._lock:
            if self._buf:
                keep = self._accept(self._buf)
                if keep is not None:
                    self._raw.write(keep)
                self._buf = ""
            if self._groups:
                self._raw.write(
                    "[takeapart] 已过滤 %d 组 JPype property customization 警告"
                    "（约 %d 行，不影响分析）\n" % (self._groups, self._lines))
                self._groups = 0
            try:
                self._raw.flush()
            finally:
                self._raw.close()

    def fileno(self):
        return self._raw.fileno()

    def isatty(self):
        return False

    def writable(self):
        return True

    def reconfigure(self, **kwargs):
        return None


def _hexdump(data, base):
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        hexpart = hexpart.ljust(47)
        asci = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append({"addr": base + off, "hex": hexpart, "ascii": asci})
    return lines


class Worker:
    def __init__(self):
        self.program = None
        self.project = None
        self.program_name = ""
        self.project_dir = None
        self.open_path = None
        self.source_path = None
        self.lang_id = ""
        self.requested_proc = ""
        self.format = ""
        self.entry_hint = 0
        self.seq = 0
        self._decomp = None
        self._jvm_ready = False
        self._jvm_error = None

    # ---------------- JVM / Ghidra 启动 ----------------
    @staticmethod
    def _ascii_support_jar():
        """让 JPype 从一个纯 ASCII 路径加载 org.jpype.jar。

        JPype 用 Path(__file__).resolve() 定位自己的 jar；项目放在中文路径下时
        resolve() 会还原成中文真实路径，而 Ghidra 会设置
        -Djava.system.class.loader=ghidra.GhidraClassLoader，这种情况下 JPype
        不允许 classpath 里出现非 ASCII 字符，会直接拒绝启动 JVM。
        做法：把 jar 复制到 ASCII 目录，并改写 jpype._core.__file__ 让其使用副本。
        """
        import jpype._core as core
        jar = Path(core.__file__).absolute().parent.parent / "org.jpype.jar"
        try:
            jar = jar.resolve()
        except OSError:
            pass
        if not jar.exists() or str(jar).isascii():
            return
        base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
        if not str(base).isascii():
            base = os.environ.get("ProgramData") or "C:\\ProgramData"
        dst_dir = Path(base) / "TakeApart" / "jpype-support"
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / "org.jpype.jar"
        try:
            if not dst.exists() or dst.stat().st_size != jar.stat().st_size:
                shutil.copy2(jar, dst)
        except OSError as e:
            raise RuntimeError(f"无法把 org.jpype.jar 复制到 ASCII 目录: {e}")
        core.__file__ = str(dst_dir / "jpype" / "_core.py")

    def _ensure_jvm(self, xmx_hint=""):
        if self._jvm_ready:
            return
        if self._jvm_error:
            raise RuntimeError(self._jvm_error)
        ghidra_dir = BASE_DIR / "vendor" / "ghidra"
        if not (ghidra_dir / "support" / "analyzeHeadless.bat").exists():
            self._jvm_error = (
                "缺少 vendor/ghidra（Ghidra 内核未安装）。请先执行一次 "
                "scripts\\fetch-ghidra.ps1 下载 Ghidra 与 JDK（约 600 MB）")
            raise RuntimeError(self._jvm_error)
        jdk = BASE_DIR / "vendor" / "jdk"
        if (jdk / "bin" / "java.exe").exists():
            os.environ["JAVA_HOME"] = str(jdk)
        os.environ["GHIDRA_INSTALL_DIR"] = str(ghidra_dir)
        try:
            from pyghidra.launcher import HeadlessPyGhidraLauncher
            self._ascii_support_jar()
            launcher = HeadlessPyGhidraLauncher(install_dir=ghidra_dir)
            # 堆上限优先级：父进程按物理内存/文件大小算出的提示（OOM 重试时会放大）
            # > 环境变量 TAKEAPART_JVM_XMX > 2g 兜底；JPype 未设置时默认只给物理内存 25%
            xmx = str(xmx_hint or os.environ.get("TAKEAPART_JVM_XMX") or "2g").strip()
            if xmx and not any(str(a).lower().startswith("-xmx") for a in launcher.vm_args):
                launcher.add_vmargs(f"-Xmx{xmx}")
            # 让 G1 在关闭目标/空闲后把不再使用的堆归还给系统，避免反复打开文件后
            # 已提交堆一路涨到 -Xmx 并常驻（表现为「内存泄漏」）
            for flag in ("-XX:+UseG1GC", "-XX:MinHeapFreeRatio=10", "-XX:MaxHeapFreeRatio=30",
                         "-XX:G1PeriodicGCInterval=60000", "-XX:-ShrinkHeapInSteps"):
                if not any(str(a).lower() == flag.lower() for a in launcher.vm_args):
                    launcher.add_vmargs(flag)
            launcher.start()
        except Exception as e:
            self._jvm_error = f"Ghidra 内核启动失败: {e}"
            raise RuntimeError(self._jvm_error)
        self._jvm_ready = True

    def _require(self):
        if self.program is None:
            raise RuntimeError("尚未打开文件")
        return self.program

    # ---------------- 基本工具 ----------------
    def _addr(self, ea):
        from jpype.types import JLong
        return self.program.getAddressFactory().getDefaultAddressSpace().getAddress(JLong(int(ea)))

    def _bytes(self, ea, size):
        """按地址读内存。

        Ghidra 的 Memory 只有 getBytes(Address, byte[]) 这一个批量接口，
        所以要自己开 Java byte[] 再转换（int 版本的重载并不存在）。
        """
        size = int(size)
        if size <= 0:
            return b""
        from jpype import JArray, JByte
        buf = JArray(JByte)(size)
        try:
            got = int(self.program.getMemory().getBytes(self._addr(ea), buf))
        except Exception:
            return b""
        if got <= 0:
            return b""
        return bytes((int(buf[i]) & 0xFF) for i in range(got))

    def _name_at(self, ea):
        try:
            addr = self._addr(ea)
        except Exception:
            return ""
        try:
            f = self.program.getFunctionManager().getFunctionAt(addr)
            if f is not None:
                return str(f.getName())
        except Exception:
            pass
        try:
            sym = self.program.getSymbolTable().getPrimarySymbol(addr)
            if sym is not None:
                return str(sym.getName())
        except Exception:
            pass
        return ""

    def _func_name_at(self, ea):
        try:
            f = self.program.getFunctionManager().getFunctionContaining(self._addr(ea))
            if f is not None:
                return str(f.getName())
        except Exception:
            pass
        return ""

    @contextmanager
    def _tx(self, desc):
        tid = self.program.startTransaction(desc)
        ok = True
        try:
            yield tid
        except Exception:
            ok = False
            raise
        finally:
            self.program.endTransaction(tid, ok)

    # ---------------- 打开 / 关闭 ----------------
    @staticmethod
    def _is_raw(path):
        try:
            with open(path, "rb") as f:
                head = f.read(4)
        except OSError:
            return True
        if head[:4] == b"\x7fELF":
            return False
        if head[:2] == b"MZ":
            return False
        if head[:4] == b"\xcf\xfa\xed\xfe" or head[:4] == b"\xce\xfa\xed\xfe":
            return False
        return True

    def _pick_language(self, proc, raw):
        key = proc.strip().lower()
        if not key:
            return "x86:LE:32:default" if raw else ""
        if key in LANG_MAP:
            return LANG_MAP[key]
        # 已经是 Ghidra LanguageID（含 :LE: / :BE:）
        if ":" in proc and re.search(r":(LE|BE):", proc, re.I):
            return proc
        return "x86:LE:32:default" if raw else ""

    def _language(self, lang_id):
        from ghidra.program.model.lang import LanguageID
        from ghidra.program.util import DefaultLanguageService
        return DefaultLanguageService.getLanguageService().getLanguage(LanguageID(lang_id))

    def _drop_decomp(self):
        """释放反编译器原生资源；改名/补丁后旧的缓存必须丢弃。"""
        ifc = self._decomp
        self._decomp = None
        if ifc is not None:
            try:
                ifc.dispose()
            except Exception:
                pass

    @staticmethod
    def _java_gc():
        """关闭目标后立即回收 Ghidra 在 JVM 堆里的临时对象，配合 MaxHeapFreeRatio 归还内存。"""
        try:
            from java.lang import System
            System.gc()
        except Exception:
            pass

    def _close_program(self, save=True):
        had = self.project is not None or self.program is not None
        self._drop_decomp()
        self.entry_hint = 0
        if save and self.project is not None and self.program is not None:
            try:
                self.project.save(self.program)
            except Exception:
                pass
        if self.project is not None:
            try:
                self.project.close()
            except Exception:
                pass
        self.project = None
        self.program = None
        self.program_name = ""
        if self.project_dir is not None:
            shutil.rmtree(self.project_dir, ignore_errors=True)
            self.project_dir = None
        if had:
            self._java_gc()

    def cmd_open(self, args):
        path = args.get("path") or ""
        if not path or not os.path.exists(path):
            raise RuntimeError(f"文件不存在: {path}")
        if path.lower().endswith((".gzf", ".gpr", ".rep")):
            raise RuntimeError("Ghidra 工程包不能直接当作输入；请打开原始二进制文件")
        self._ensure_jvm(str(args.get("xmx") or ""))
        from java.io import File
        from ghidra.base.project import GhidraProject
        self._close_program()

        self.seq += 1
        src = os.path.abspath(path)
        raw = self._is_raw(src)
        proc = str(args.get("proc") or "").strip()
        try:
            want_base = int(args.get("base") or 0)
        except (TypeError, ValueError):
            want_base = 0
        try:
            want_entry = int(args.get("entry") or 0)
        except (TypeError, ValueError):
            want_entry = 0

        lang_id = self._pick_language(proc, raw)
        self.requested_proc = proc
        self.lang_id = lang_id

        proj_dir = BASE_DIR / "data" / "db" / "projects" / f"p{os.getpid()}_{self.seq:04d}"
        shutil.rmtree(proj_dir, ignore_errors=True)
        proj_dir.mkdir(parents=True, exist_ok=True)
        self.project_dir = proj_dir
        self.project = GhidraProject.createProject(str(proj_dir), "takeapart", False)

        name = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(src).name) or "program"
        if not name or name.startswith("."):
            name = "program.bin"
        try:
            if lang_id:
                lang = self._language(lang_id)
                program = self.project.importProgram(File(src), lang, lang.getDefaultCompilerSpec())
            else:
                program = self.project.importProgram(File(src))
        except Exception as e:
            self._close_program()
            raise RuntimeError(f"Ghidra 载入失败: {e}")
        if program is None:
            self._close_program()
            raise RuntimeError("Ghidra 无法识别该文件格式；固件请在架构下拉里选择处理器后重试")
        self.program = program
        self.program_name = name
        try:
            self.project.saveAs(program, "/", name, True)
        except Exception:
            pass

        # 固件裸镜像：按用户给的基址整体平移（PE/ELF 保持文件自身基址）
        if raw:
            try:
                cur = int(program.getImageBase().getOffset())
                if cur != want_base:
                    with self._tx("image base"):
                        program.setImageBase(self._addr(want_base), True)
            except Exception as e:
                self._close_program()
                raise RuntimeError(f"按 0x{want_base:x} 设置基址失败: {e}")

        # Cortex-M：向量表 base+4 处是复位向量（Thumb 地址，bit0 置位）
        if not want_entry and "cortex" in lang_id.lower():
            try:
                blob = self._bytes(want_base + 4, 4)
                if len(blob) == 4:
                    pc = int.from_bytes(blob, "little") & ~1
                    if want_base <= pc < want_base + (1 << 20):
                        want_entry = pc
            except Exception:
                want_entry = 0

        if want_entry:
            self._mark_entry(want_entry)

        # 裸机固件：在自动分析前挂载未初始化 SRAM 段与 volatile 外设 MMIO 段并注入寄存器符号，
        # 让反编译器保留 volatile 外设轮询循环并直接显示 IWDG_KR / USART1_DR 等语义名
        if raw:
            try:
                self._setup_raw_mmio(program, proc, lang_id, want_base)
            except Exception:
                pass

        from pyghidra import analyze
        try:
            analyze(program)
        except Exception as e:
            msg = str(e)
            # 失败后释放半成品工程，避免把已损坏的分析状态留在内存里
            try:
                self._close_program(save=False)
            except Exception:
                pass
            if ("OutOfMemoryError" in msg or "Java heap space" in msg
                    or "GC overhead limit exceeded" in msg):
                raise RuntimeError(f"Ghidra 自动分析失败（内存不足）: {msg}")
            raise RuntimeError(f"Ghidra 自动分析失败: {msg}")

        if want_entry:
            self._mark_entry(want_entry)

        self.open_path = path
        self.source_path = src
        self.entry_hint = want_entry
        self.format = self._format_name(program)
        meta = self._meta()
        meta["db_path"] = path
        meta["fw_entry"] = want_entry
        return meta

    def _mark_entry(self, ea):
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.app.cmd.function import CreateFunctionCmd
        try:
            addr = self._addr(ea)
        except Exception:
            return
        try:
            program = self.program
            fm = program.getFunctionManager()
            if fm.getFunctionAt(addr) is not None:
                return
            with self._tx("mark entry"):
                try:
                    program.getSymbolTable().addExternalEntryPoint(addr)
                except Exception:
                    pass
                DisassembleCommand(addr, None, True).applyTo(program)
                CreateFunctionCmd(addr).applyTo(program)
        except Exception:
            pass

    @staticmethod
    def _format_name(program):
        try:
            text = str(program.getExecutableFormat() or "")
        except Exception:
            text = ""
        low = text.lower()
        try:
            bits = int(program.getDefaultPointerSize()) * 8
        except Exception:
            bits = 0
        if "portable executable" in low or "pe " in low or "(pe" in low:
            return f"PE{bits or ''}"
        if "elf" in low or "linking format" in low:
            return f"ELF{bits or ''}"
        if "mach-o" in low or "macho" in low:
            return f"Mach-O{bits or ''}"
        if "binary" in low or "raw" in low:
            return "RAW"
        return text or "未知格式"

    def _proc_name(self):
        lid = self.lang_id
        if not lid and self.program is not None:
            try:
                lid = str(self.program.getLanguage().getLanguageID().toString())
                self.lang_id = lid
            except Exception:
                lid = ""
        low = (lid or "").lower()
        if low.startswith("mips:"):
            return "mipsl" if ":le:" in low else "mipsb"
        if low.startswith("powerpc:"):
            return "PPC64" if ":64:" in low else "PPC"
        if low.startswith("arm:") or low.startswith("aarch64:"):
            return "ARM"
        if low.startswith("x86:"):
            return "metapc"
        if low.startswith("riscv"):
            return "riscv32" if ":32:" in low else "riscv64"
        try:
            proc = str(self.program.getLanguage().getProcessor().toString())
        except Exception:
            proc = ""
        return self.requested_proc or proc

    def _meta(self):
        program = self._require()
        mem = program.getMemory()
        meta = {
            "path": self.open_path or "",
            "format": self.format or self._format_name(program),
            "proc": self._proc_name(),
            "bits": 64,
            "base": 0,
            "entry": 0,
            "text_start": 0,
            "text_end": 0,
            "func_count": 0,
            "func_truncated": False,
        }
        try:
            meta["bits"] = int(program.getDefaultPointerSize()) * 8
        except Exception:
            pass
        try:
            meta["base"] = int(program.getImageBase().getOffset())
        except Exception:
            pass
        try:
            ep = program.getEntryPoint()
            if ep is not None:
                meta["entry"] = int(ep.getOffset())
        except Exception:
            pass
        if self.entry_hint:
            # 固件裸镜像：以用户给出的入口为准（Ghidra 的 getEntryPoint
            # 在裸二进制上返回的是镜像内的第一个入口符号，不一定是它）
            meta["entry"] = int(self.entry_hint)
        best = None
        try:
            for block in mem.getBlocks():
                if not block.isExecute():
                    continue
                name = str(block.getName() or "").lower()
                if "text" in name or ".code" in name:
                    best = block
                    break
                if best is None:
                    best = block
        except Exception:
            best = None
        if best is not None:
            try:
                meta["text_start"] = int(best.getStart().getOffset())
                meta["text_end"] = int(best.getEnd().getOffset()) + 1
            except Exception:
                pass
        if not meta["entry"] and meta["text_start"]:
            meta["entry"] = meta["text_start"]
        try:
            fm = program.getFunctionManager()
            it = fm.getFunctions(True)
            n = 0
            while it.hasNext():
                it.next()
                n += 1
                if n >= 200000:
                    meta["func_truncated"] = True
                    break
            meta["func_count"] = n
        except Exception:
            pass
        return meta

    def cmd_close(self, args):
        self._close_program()
        self.open_path = None
        self.source_path = None
        return {"closed": True}

    def cmd_save(self, args):
        path = args.get("path") or ""
        if not path:
            raise RuntimeError("缺少保存路径")
        program = self._require()
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.project.save(program)
        except Exception as e:
            raise RuntimeError(f"保存工程失败: {e}")
        df = None
        try:
            df = self.project.getRootFolder().getFile(self.program_name)
        except Exception:
            df = None
        if df is None:
            raise RuntimeError("保存失败：工程里找不到当前程序")
        from java.io import File as JFile
        from ghidra.util.task import TaskMonitor
        try:
            if out.exists():
                out.unlink()
        except OSError:
            pass
        try:
            df.packFile(JFile(str(out)), TaskMonitor.DUMMY)
        except Exception as e:
            raise RuntimeError(f"保存失败（工程打包出错）: {e}")
        if not out.exists() or out.stat().st_size == 0:
            raise RuntimeError("保存失败（工程打包未写入）")
        return {"path": str(out)}

    def cmd_meta(self, args):
        return self._meta()

    # ---------------- 列表类 ----------------
    def cmd_functions(self, args):
        program = self._require()
        cap = int(args.get("max", 60000))
        funcs = []
        truncated = False
        fm = program.getFunctionManager()
        it = fm.getFunctions(True)
        while it.hasNext():
            f = it.next()
            try:
                start = int(f.getEntryPoint().getOffset())
                end = int(f.getBody().getMaxAddress().getOffset()) + 1
            except Exception:
                continue
            funcs.append({
                "ea": start,
                "end": end,
                "name": str(f.getName()),
                "size": end - start,
                "lib": bool(f.isExternal()),
                "thunk": bool(f.isThunk()),
            })
            if len(funcs) >= cap:
                truncated = True
                break
        return {"functions": funcs, "truncated": truncated}

    def cmd_names(self, args):
        program = self._require()
        cap = max(1, min(int(args.get("max", 60000)), 200000))
        low = str(args.get("filter") or "").strip().lower()
        fm = program.getFunctionManager()
        st = program.getSymbolTable()
        items = []
        truncated = False
        it = st.getAllSymbols(True)
        while it.hasNext():
            sym = it.next()
            try:
                name = str(sym.getName() or "")
                ea = int(sym.getAddress().getOffset())
            except Exception:
                continue
            if not name or sym.isDynamic():
                continue
            if low and low not in name.lower():
                continue
            try:
                is_func = fm.getFunctionAt(sym.getAddress()) is not None
            except Exception:
                is_func = False
            items.append({"ea": ea, "name": name, "func": is_func})
            if len(items) >= cap:
                truncated = True
                break
        items.sort(key=lambda x: (x["name"].lower(), x["ea"]))
        return {"names": items, "truncated": truncated}

    def cmd_lookup(self, args):
        program = self._require()
        name = (args.get("name") or "").strip()
        if not name:
            raise RuntimeError("缺少名称")
        st = program.getSymbolTable()
        fm = program.getFunctionManager()
        space = program.getAddressFactory().getDefaultAddressSpace()
        try:
            it = st.getSymbols(name)
            while it.hasNext():
                sym = it.next()
                addr = sym.getAddress()
                if addr.getAddressSpace() != space:
                    continue
                ea = int(addr.getOffset())
                return {"ea": ea, "name": self._name_at(ea) or name, "exact": True}
        except Exception:
            pass
        low = name.lower()
        fallback = None
        it = fm.getFunctions(True)
        while it.hasNext():
            f = it.next()
            try:
                n = str(f.getName())
                ea = int(f.getEntryPoint().getOffset())
            except Exception:
                continue
            if n == name:
                return {"ea": ea, "name": n, "exact": True}
            if fallback is None and n and low in n.lower():
                fallback = {"ea": ea, "name": n, "exact": False}
        if fallback is not None:
            return fallback
        raise RuntimeError(f"找不到符号: {name}")

    # ---------------- 反汇编 ----------------
    def _comment(self, cu):
        try:
            from ghidra.program.model.listing import CommentType
            text = cu.getComment(CommentType.EOL)
            return str(text) if text else ""
        except Exception:
            pass
        try:
            text = cu.getComment(0)
            return str(text) if text else ""
        except Exception:
            return ""

    def _line(self, ea):
        program = self.program
        listing = program.getListing()
        try:
            addr = self._addr(ea)
        except Exception:
            return {"ea": ea, "bytes": "", "text": "", "code": False,
                    "ref": None, "ref_name": "", "cmt": ""}
        ins = None
        try:
            ins = listing.getInstructionAt(addr)
        except Exception:
            ins = None
        if ins is not None:
            try:
                size = int(ins.getLength())
            except Exception:
                size = 1
            text = ""
            try:
                text = str(ins.toString())
            except Exception:
                text = ""
            ref, ref_name = None, ""
            try:
                for target in ins.getFlows():
                    to = int(target.getOffset())
                    if to == ea + size:
                        continue
                    ref = to
                    ref_name = self._name_at(to)
                    break
            except Exception:
                pass
            return {"ea": ea, "bytes": self._bytes(ea, size).hex(), "text": text,
                    "code": True, "ref": ref, "ref_name": ref_name,
                    "cmt": self._comment(ins)}
        blob = self._bytes(ea, 1)
        text = f"db 0x{blob[0]:02x}" if blob else ""
        cmt = ""
        try:
            cu = listing.getCodeUnitAt(addr)
            if cu is not None:
                cmt = self._comment(cu)
        except Exception:
            pass
        return {"ea": ea, "bytes": blob.hex(), "text": text, "code": False,
                "ref": None, "ref_name": "", "cmt": cmt}

    def cmd_disasm(self, args):
        program = self._require()
        ea = int(args.get("ea", 0))
        max_lines = int(args.get("max", 3000))
        listing = program.getListing()
        fm = program.getFunctionManager()
        name = ""
        start, end = ea, None
        try:
            f = fm.getFunctionAt(self._addr(ea))
        except Exception:
            f = None
        if f is not None and not args.get("any"):
            start = int(f.getEntryPoint().getOffset())
            end = int(f.getBody().getMaxAddress().getOffset()) + 1
            name = str(f.getName())
        lines = []
        cur = start
        guard = 0
        while guard < max_lines:
            if end is not None and cur >= end:
                break
            line = self._line(cur)
            lines.append(line)
            step = 1
            try:
                ins = listing.getInstructionAt(self._addr(cur))
                if ins is not None:
                    step = max(1, int(ins.getLength()))
            except Exception:
                step = 1
            cur += step
            guard += 1
        return {"name": name or self._name_at(start), "start": start,
                "end": end if end is not None else cur, "lines": lines,
                "truncated": guard >= max_lines and (end is None or cur < end)}

    # ---------------- 反编译 ----------------
    def _decompiler(self):
        if self._decomp is None:
            from ghidra.app.decompiler import DecompInterface
            from ghidra.app.decompiler import DecompileOptions
            ifc = DecompInterface()
            try:
                ifc.setOptions(DecompileOptions())
            except Exception:
                pass
            ifc.toggleCCode(True)
            ifc.toggleSyntaxTree(True)
            if not ifc.openProgram(self.program):
                raise RuntimeError("Ghidra 反编译器初始化失败")
            self._decomp = ifc
        return self._decomp

    def _function_at(self, ea, create=False):
        program = self.program
        fm = program.getFunctionManager()
        addr = self._addr(ea)
        f = None
        try:
            f = fm.getFunctionAt(addr)
        except Exception:
            f = None
        if f is None:
            try:
                f = fm.getFunctionContaining(addr)
            except Exception:
                f = None
        if f is None and create:
            from ghidra.app.cmd.disassemble import DisassembleCommand
            from ghidra.app.cmd.function import CreateFunctionCmd
            try:
                with self._tx("create function"):
                    DisassembleCommand(addr, None, True).applyTo(program)
                    CreateFunctionCmd(addr).applyTo(program)
            except Exception:
                pass
            try:
                f = fm.getFunctionContaining(addr)
            except Exception:
                f = None
        return f

    def cmd_decompile(self, args):
        from ghidra.util.task import ConsoleTaskMonitor
        self._require()
        ea = int(args.get("ea", 0))
        func = self._function_at(ea, create=bool(args.get("create")))
        if func is None:
            raise RuntimeError("该地址不在函数内")
        try:
            ifc = self._decompiler()
            res = ifc.decompileFunction(func, 120, ConsoleTaskMonitor())
        except RuntimeError:
            raise
        except Exception as e:
            raise RuntimeError(f"反编译异常: {e}")
        if res is None:
            raise RuntimeError("反编译失败（无返回）")
        try:
            if not res.decompileCompleted():
                raise RuntimeError(res.getErrorMessage() or "反编译未完成")
            text = str(res.getDecompiledFunction().getC())
        except RuntimeError:
            raise
        except Exception as e:
            raise RuntimeError(f"反编译异常: {e}")
        return {"name": str(func.getName()),
                "ea": int(func.getEntryPoint().getOffset()), "text": text}

    def cmd_decompile_all(self, args):
        program = self._require()
        cap = max(1, min(int(args.get("max", 2000)), 20000))
        ready = True
        try:
            ifc = self._decompiler()
        except Exception:
            ifc, ready = None, False
        from ghidra.util.task import ConsoleTaskMonitor
        fm = program.getFunctionManager()
        it = fm.getFunctions(True)
        items, failed, skipped = [], 0, 0
        decompiled_since_reset = 0
        truncated = False
        try:
            while it.hasNext():
                if len(items) >= cap:
                    truncated = True
                    break
                f = it.next()
                try:
                    start = int(f.getEntryPoint().getOffset())
                    name = str(f.getName()) or f"sub_{start:X}"
                    is_lib = bool(f.isExternal() or f.isThunk())
                except Exception:
                    continue
                if is_lib:
                    skipped += 1
                    continue
                text = ""
                source = "decompiler"
                if ready and ifc is not None:
                    try:
                        res = ifc.decompileFunction(f, 120, ConsoleTaskMonitor())
                        if res is not None and res.decompileCompleted():
                            text = str(res.getDecompiledFunction().getC()).rstrip()
                        res = None
                    except Exception:
                        text = ""
                    decompiled_since_reset += 1
                    # Ghidra 原生 C++ 子进程 decompile.exe 在连续反编译数百个函数后原生堆会暴涨且不回落；
                    # 每 200 个函数主动销毁重启一次，结束时统一释放并回收 JNI/JVM 临时 AST 对象。
                    if decompiled_since_reset >= 200:
                        decompiled_since_reset = 0
                        self._drop_decomp()
                        gc.collect()
                        self._java_gc()
                        try:
                            ifc = self._decompiler()
                        except Exception:
                            ifc, ready = None, False
                if not text:
                    source = "pseudo"
                    failed += 1
                    try:
                        text = self.cmd_pseudo({"ea": start, "max": 4000})["text"].rstrip()
                    except Exception as e:
                        text = f"// [无法生成反编译或伪 C] {e}"
                items.append({"ea": start, "name": name, "source": source, "text": text})
                f = None
        finally:
            self._drop_decomp()
            gc.collect()
            self._java_gc()
        meta = self._meta()
        return {"items": items, "count": len(items), "fallback": failed,
                "skipped": skipped, "truncated": truncated,
                "decompiler": bool(ready), "proc": meta["proc"], "bits": meta["bits"]}

    def cmd_pseudo(self, args):
        self._require()
        ea = int(args.get("ea", 0))
        max_lines = max(16, min(int(args.get("max", 1200)), 6000))
        snippet = bool(args.get("any"))
        data = self.cmd_disasm({"ea": ea, "max": max_lines, "any": snippet})
        lines = data.get("lines") or []
        start = int(data.get("start") or ea)
        is_func = not snippet
        meta = self._meta()
        bits = meta.get("bits") or 64
        abi = "win64" if str(meta.get("format") or "").startswith("PE") else "sysv64"
        here = str(Path(__file__).absolute().parent)
        if here not in sys.path:
            sys.path.insert(0, here)
        import pseudoc
        text = pseudoc.generate(lines, name=data.get("name") or "", start=start,
                                end=data.get("end"), is_func=is_func,
                                max_insn=max_lines, abi=abi, bits=bits)
        proc = str(meta.get("proc") or "")
        if proc.lower() not in ("metapc", "pc", "80386", "x86", ""):
            text = (f"// 当前处理器为 {proc}：伪 C 启发式按 x86 语义生成，"
                    f"仅供参考，请以反编译视图为准\n" + text)
        return {"ea": start, "name": data.get("name") or "", "text": text,
                "count": len(lines), "is_func": is_func}

    # ---------------- 交叉引用 ----------------
    def cmd_xrefs(self, args):
        program = self._require()
        ea = int(args.get("ea", 0))
        direction = args.get("dir", "to")
        rm = program.getReferenceManager()
        items = []
        addr = self._addr(ea)
        if direction == "to":
            it = rm.getReferencesTo(addr)
            while it.hasNext():
                ref = it.next()
                try:
                    other = int(ref.getFromAddress().getOffset())
                    if other <= 0:
                        continue
                    rtype = str(ref.getReferenceType())
                    items.append({
                        "ea": other,
                        "func": self._func_name_at(other),
                        "type": rtype,
                        "text": self._line(other).get("text", ""),
                        "code": bool(ref.getReferenceType().isCall()
                                     or ref.getReferenceType().isJump()
                                     or ref.getReferenceType().isFlow()),
                    })
                except Exception:
                    continue
                if len(items) >= 500:
                    break
        else:
            for ref in rm.getReferencesFrom(addr):
                try:
                    other = int(ref.getToAddress().getOffset())
                    rtype = str(ref.getReferenceType())
                    items.append({
                        "ea": other,
                        "func": self._func_name_at(ea),
                        "type": rtype,
                        "text": self._line(ea).get("text", ""),
                        "code": bool(ref.getReferenceType().isCall()
                                     or ref.getReferenceType().isJump()
                                     or ref.getReferenceType().isFlow()),
                    })
                except Exception:
                    continue
                if len(items) >= 500:
                    break
        return {"items": items}

    def cmd_func_rel(self, args):
        program = self._require()
        ea = int(args.get("ea", 0))
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        listing = program.getListing()
        func = self._function_at(ea)
        if func is None:
            raise RuntimeError("该地址不在任何函数内")
        start = int(func.getEntryPoint().getOffset())

        def entry(owner_ea, ref_ea):
            f = fm.getFunctionContaining(self._addr(owner_ea))
            func_ea = int(f.getEntryPoint().getOffset()) if f is not None else int(owner_ea)
            name = str(f.getName()) if f is not None else self._name_at(owner_ea)
            return {"ea": func_ea, "name": name, "ref": int(ref_ea)}

        callers, callees = {}, {}
        it = rm.getReferencesTo(self._addr(start))
        while it.hasNext():
            ref = it.next()
            try:
                rtype = ref.getReferenceType()
                if not (rtype.isCall() or rtype.isJump() or rtype.isFlow()):
                    continue
                frm = int(ref.getFromAddress().getOffset())
                if frm <= 0:
                    continue
            except Exception:
                continue
            e = entry(frm, frm)
            callers.setdefault(e["ea"], e)
        try:
            for ins in listing.getInstructions(func.getBody(), True):
                src = int(ins.getAddress().getOffset())
                for ref in rm.getReferencesFrom(ins.getAddress()):
                    try:
                        if not ref.getReferenceType().isCall():
                            continue
                        target = int(ref.getToAddress().getOffset())
                    except Exception:
                        continue
                    tf = fm.getFunctionAt(self._addr(target))
                    if tf is None:
                        continue
                    e = entry(target, src)
                    callees.setdefault(e["ea"], e)
        except Exception:
            pass
        return {
            "func": {"ea": start, "name": self._name_at(start) or str(func.getName())},
            "callers": sorted(callers.values(), key=lambda x: x["ea"])[:300],
            "callees": sorted(callees.values(), key=lambda x: x["ea"])[:300],
        }

    # ---------------- 数据 ----------------
    def cmd_strings(self, args):
        program = self._require()
        min_len = int(args.get("min_len", 4))
        cap = int(args.get("max", 20000))
        listing = program.getListing()
        items = []
        truncated = False
        it = listing.getDefinedData(True)
        while it.hasNext():
            d = it.next()
            try:
                val = d.getValue()
            except Exception:
                continue
            if val is None or not isinstance(val, str):
                continue
            if len(val) < min_len:
                continue
            try:
                items.append({"ea": int(d.getAddress().getOffset()),
                              "len": int(d.getLength()), "text": val})
            except Exception:
                continue
            if len(items) >= cap:
                truncated = True
                break
        if not items:
            items, truncated = self._scan_strings(min_len, cap)
        return {"strings": items, "truncated": truncated}

    def _scan_strings(self, min_len, cap):
        program = self._require()
        items = []
        truncated = False
        for block in program.getMemory().getBlocks():
            try:
                if not block.isInitialized():
                    continue
                size = int(block.getSize())
                if size <= 0 or size > 64 * 1024 * 1024:
                    continue
                base = int(block.getStart().getOffset())
                buf = self._bytes(base, size)
            except Exception:
                continue
            start, cur = None, 0
            for i, b in enumerate(buf + b"\x00"):
                printable = 32 <= b < 127 or b in (9,)
                if printable:
                    if start is None:
                        start = i
                else:
                    if start is not None and i - start >= min_len:
                        text = buf[start:i].decode("latin-1")
                        items.append({"ea": base + start, "len": i - start, "text": text})
                        if len(items) >= cap:
                            return items, True
                    start = None
        return items, truncated

    def cmd_imports(self, args):
        program = self._require()
        imports = []
        st = program.getSymbolTable()
        rm = program.getReferenceManager()
        space = program.getAddressFactory().getDefaultAddressSpace()
        try:
            it = st.getExternalSymbols()
            while it.hasNext():
                sym = it.next()
                try:
                    ns = sym.getParentNamespace()
                    module = str(ns.getName()) if ns is not None else ""
                    addr = sym.getAddress()
                    ea = int(addr.getOffset())
                    if addr.getAddressSpace() != space:
                        # 外部符号本身在 EXTERNAL 空间，取指向它的 IAT 地址更好用
                        ea = 0
                        try:
                            refs = rm.getReferencesTo(addr)
                            if refs.hasNext():
                                ea = int(refs.next().getFromAddress().getOffset())
                        except Exception:
                            ea = 0
                    imports.append({
                        "module": module,
                        "ea": ea,
                        "name": str(sym.getName()),
                        "ordinal": 0,
                    })
                except Exception:
                    continue
        except Exception as e:
            raise RuntimeError(f"读取导入表失败: {e}")
        return {"imports": imports}

    def cmd_entries(self, args):
        program = self._require()
        entries = []
        seen = set()
        st = program.getSymbolTable()
        try:
            it = st.getExternalEntryPointIterator()
            while it.hasNext():
                ea = int(it.next().getOffset())
                if ea in seen:
                    continue
                seen.add(ea)
                entries.append({"ea": ea, "ordinal": len(entries),
                                "name": self._name_at(ea)})
        except Exception:
            pass
        try:
            ep = program.getEntryPoint()
            if ep is not None:
                ea = int(ep.getOffset())
                if ea not in seen:
                    entries.insert(0, {"ea": ea, "ordinal": 0, "name": self._name_at(ea)})
        except Exception:
            pass
        return {"entries": entries}

    def cmd_segments(self, args):
        program = self._require()
        segs = []
        for block in program.getMemory().getBlocks():
            perm = 0
            try:
                if block.isExecute():
                    perm |= 1
                if block.isWrite():
                    perm |= 2
                if block.isRead():
                    perm |= 4
            except Exception:
                pass
            segs.append({
                "name": str(block.getName() or ""),
                "start": int(block.getStart().getOffset()),
                "end": int(block.getEnd().getOffset()) + 1,
                "cls": "CODE" if perm & 1 else "DATA",
                "perm": perm,
            })
        return {"segments": segs}

    def cmd_hex(self, args):
        self._require()
        ea = int(args.get("ea", 0))
        size = max(1, min(int(args.get("size", 512)), 65536))
        data = self._bytes(ea, size)
        return {"ea": ea, "size": len(data), "hex": data.hex(), "lines": _hexdump(data, ea)}

    # ---------------- 搜索 ----------------
    @staticmethod
    def _parse_pattern(patstr):
        tokens = patstr.replace(",", " ").split()
        pat = []
        for t in tokens:
            t = t.lower()
            if t in ("??", "?", "..", "**"):
                pat.append(None)
                continue
            if t.startswith("0x"):
                t = t[2:]
            if len(t) == 1:
                t = "0" + t
            if len(t) != 2:
                raise RuntimeError(f"非法字节: {t}")
            pat.append(int(t, 16))
        if not pat:
            raise RuntimeError("缺少搜索字节")
        return pat

    @staticmethod
    def _search_buffer(buf, pat, limit, base, results):
        wildcard = any(p is None for p in pat)
        if not wildcard:
            needle = bytes(pat)
            idx = 0
            while len(results) < limit:
                i = buf.find(needle, idx)
                if i < 0:
                    break
                results.append(base + i)
                idx = i + 1
            return
        first = next((i for i, p in enumerate(pat) if p is not None), None)
        if first is None:
            raise RuntimeError("搜索模式不能全为通配符")
        idx = 0
        while len(results) < limit:
            i = buf.find(bytes([pat[first]]), idx)
            if i < 0:
                break
            pos = i - first
            if pos >= 0 and pos + len(pat) <= len(buf):
                ok = True
                for k, p in enumerate(pat):
                    if p is not None and buf[pos + k] != p:
                        ok = False
                        break
                if ok:
                    results.append(base + pos)
            idx = i + 1

    def cmd_search(self, args):
        program = self._require()
        pat = self._parse_pattern((args.get("pattern") or "").strip())
        limit = max(1, min(int(args.get("max", 200)), 2000))
        results = []
        for block in program.getMemory().getBlocks():
            if len(results) >= limit:
                break
            try:
                if not block.isInitialized():
                    continue
                size = int(block.getSize())
                if size <= 0 or size > 64 * 1024 * 1024:
                    continue
                base = int(block.getStart().getOffset())
                buf = self._bytes(base, size)
            except Exception:
                continue
            if not buf:
                continue
            self._search_buffer(buf, pat, limit, base, results)
        return {"results": results, "truncated": len(results) >= limit}

    def cmd_gadget_scan(self, args):
        program = self._require()
        low = (self.lang_id or "").lower()
        bits = 32
        try:
            bits = int(program.getDefaultPointerSize()) * 8
        except Exception:
            pass
        be = ":be:" in low
        pats = []
        arch = f"{self._proc_name() or '?'}/{bits} 位"
        if low.startswith("mips"):
            jr = bytes.fromhex("03e00008")
            if be:
                jr = jr[::-1]
            pats = [(jr + b"\x00\x00\x00\x00", "jr ra; nop", 160), (jr, "jr ra", 160)]
        elif low.startswith("arm") or low.startswith("aarch64"):
            if bits == 64:
                pats = [(bytes.fromhex("c0035fd6"), "ret", 200),
                        (bytes.fromhex("fd7bc1a8c0035fd6"), "ldp x29, x30, [sp], #16; ret", 120)]
            else:
                pats = [(bytes.fromhex("1eff2fe1"), "bx lr (ARM)", 200),
                        (bytes.fromhex("7047"), "bx lr (Thumb)", 200)]
        elif low.startswith("riscv"):
            if bits == 64:
                pats = [(bytes.fromhex("67800080") if not be else bytes.fromhex("80008067"), "ret", 200),
                        (bytes.fromhex("8280") if not be else bytes.fromhex("8082"), "c.jr ra", 200)]
        elif low.startswith("powerpc"):
            blr = bytes.fromhex("4e800020")
            if not be:
                blr = blr[::-1]
            pats = [(blr, "blr", 200)]
        else:
            rdi = "rdi" if bits == 64 else "edi"
            rsi = "rsi" if bits == 64 else "esi"
            rdx = "rdx" if bits == 64 else "edx"
            rsp = "rsp" if bits == 64 else "esp"
            rax = "rax" if bits == 64 else "eax"
            rcx = "rcx" if bits == 64 else "ecx"
            rbx = "rbx" if bits == 64 else "ebx"
            rbp = "rbp" if bits == 64 else "ebp"
            pats = [
                (b"\xc3", "ret", 40),
                (b"\xc2", "ret imm16", 60),
                (b"\xc9\xc3", "leave; ret", 120),
                (b"\x5f\xc3", f"pop {rdi}; ret", 160),
                (b"\x5e\xc3", f"pop {rsi}; ret", 160),
                (b"\x5a\xc3", f"pop {rdx}; ret", 160),
                (b"\x58\xc3", f"pop {rax}; ret", 160),
                (b"\x59\xc3", f"pop {rcx}; ret", 160),
                (b"\x5b\xc3", f"pop {rbx}; ret", 100),
                (b"\x5d\xc3", f"pop {rbp}; ret", 100),
                (b"\x5c\xc3", f"pop {rsp}; ret", 60),
                (b"\x0f\x05\xc3", "syscall; ret", 80),
                (b"\x0f\x34\xc3", "sysenter; ret", 40),
                (b"\xff\xe4", f"jmp {rsp}", 40),
            ]
        if not pats:
            return {"hits": [], "arch": arch, "scanned": 0,
                    "note": "该架构暂未内置 gadget 模式，可用 search_bytes 搜索自定义字节"}
        needle = str(args.get("filter") or "").strip().lower()
        max_hits = max(1, min(int(args.get("max", 80)), 500))
        hits, scanned, truncated = [], 0, False
        for block in program.getMemory().getBlocks():
            if len(hits) >= max_hits:
                break
            try:
                if not block.isExecute():
                    continue
                size = int(block.getSize())
                if size <= 0 or size > 8 * 1024 * 1024:
                    continue
                start = int(block.getStart().getOffset())
                buf = self._bytes(start, size)
            except Exception:
                continue
            if not buf:
                continue
            scanned += len(buf)
            name = str(block.getName() or "")
            for pat, label, cap in pats:
                if len(hits) >= max_hits:
                    truncated = True
                    break
                if needle and needle not in label.lower():
                    continue
                cnt, idx = 0, 0
                while cnt < cap:
                    i = buf.find(pat, idx)
                    if i < 0:
                        break
                    hits.append({"ea": start + i, "text": label,
                                 "bytes": pat.hex(), "seg": name})
                    cnt += 1
                    idx = i + 1
                    if len(hits) >= max_hits:
                        truncated = True
                        break
        return {"hits": hits, "arch": arch, "scanned": scanned, "truncated": truncated}

    # ---------------- 编辑 ----------------
    def cmd_rename(self, args):
        program = self._require()
        ea = int(args.get("ea", 0))
        name = (args.get("name") or "").strip()
        if not name:
            raise RuntimeError("名称不能为空")
        from ghidra.program.model.symbol import SourceType
        addr = self._addr(ea)
        try:
            with self._tx("rename"):
                fm = program.getFunctionManager()
                func = fm.getFunctionAt(addr)
                if func is None:
                    func = fm.getFunctionContaining(addr)
                if func is not None:
                    func.setName(name, SourceType.USER_DEFINED)
                else:
                    program.getSymbolTable().createLabel(addr, name, SourceType.USER_DEFINED)
        except Exception as e:
            raise RuntimeError(f"重命名失败: {e}")
        self._drop_decomp()
        return {"ea": ea, "name": self._name_at(ea) or name}

    def cmd_comment(self, args):
        program = self._require()
        ea = int(args.get("ea", 0))
        text = args.get("text", "") or ""
        from ghidra.program.model.listing import CommentType
        addr = self._addr(ea)
        listing = program.getListing()
        try:
            with self._tx("comment"):
                if listing.getCodeUnitAt(addr) is None:
                    from ghidra.app.cmd.disassemble import DisassembleCommand
                    DisassembleCommand(addr, None, True).applyTo(program)
                listing.setComment(addr, CommentType.EOL, text)
        except Exception as e:
            raise RuntimeError(f"写注释失败: {e}")
        return {"ea": ea, "comment": text}

    def _file_offset(self, ea):
        program = self.program
        try:
            block = program.getMemory().getBlock(self._addr(ea))
        except Exception:
            return -1
        if block is None:
            return -1
        try:
            for info in block.getSourceInfos():
                off = int(info.getFileBytesOffset(self._addr(ea)))
                if off >= 0:
                    return off
        except Exception:
            pass
        try:
            base = int(program.getImageBase().getOffset())
            return int(ea) - base
        except Exception:
            return -1

    def cmd_patch(self, args):
        program = self._require()
        ea = int(args.get("ea", 0))
        hexs = re.sub(r"[^0-9a-fA-F]", "", str(args.get("bytes") or ""))
        if not hexs or len(hexs) % 2:
            raise RuntimeError("补丁字节必须是非空偶数长度十六进制")
        data = bytes.fromhex(hexs)
        result = {"ea": ea, "size": len(data)}
        if args.get("file"):
            off = self._file_offset(ea)
            if off < 0:
                raise RuntimeError("该地址没有对应的文件偏移（可能不在文件映射段）")
            src = self.source_path or ""
            if not src or not os.path.isfile(src):
                try:
                    src = str(program.getExecutablePath() or "")
                except Exception:
                    src = ""
            if not src or not os.path.isfile(src):
                raise RuntimeError("找不到原始输入文件，无法生成补丁副本")
            src_size = os.path.getsize(src)
            if off + len(data) > src_size:
                raise RuntimeError("文件偏移越界，补丁未应用")
            out = src + ".patched"
            # 流式复制原文件并在目标偏移写入补丁，避免把大固件整文件读进内存
            try:
                with open(src, "rb") as fi, open(out, "wb") as fo:
                    left = off
                    while left > 0:
                        chunk = fi.read(min(1 << 20, left))
                        if not chunk:
                            raise RuntimeError("读取原始文件失败")
                        fo.write(chunk)
                        left -= len(chunk)
                    fo.write(data)
                    fi.seek(off + len(data))
                    shutil.copyfileobj(fi, fo, 1 << 20)
            except Exception:
                try:
                    os.remove(out)
                except OSError:
                    pass
                raise
            result["file"] = out
            result["offset"] = off
        try:
            from ghidra.app.cmd.disassemble import DisassembleCommand
            listing = program.getListing()
            start_addr = self._addr(ea)
            end_addr = self._addr(ea + len(data) - 1)
            with self._tx("patch"):
                # Ghidra 不允许直接改指令内部的字节，先清掉该范围的指令再做补丁
                try:
                    listing.clearCodeUnits(start_addr, end_addr, False)
                except Exception:
                    pass
                mem = program.getMemory()
                for i, b in enumerate(data):
                    mem.setByte(self._addr(ea + i), b if b < 128 else b - 256)
                try:
                    DisassembleCommand(start_addr, None, True).applyTo(program)
                except Exception:
                    pass
        except Exception as e:
            raise RuntimeError(f"写入 Ghidra 数据库失败: {e}")
        applied = self._bytes(ea, len(data))
        if applied != data:
            raise RuntimeError("写入 Ghidra 数据库失败（读回校验不一致）")
        self._drop_decomp()
        return result

    def cmd_ping(self, args):
        out = {"pong": True}
        if self._jvm_ready:
            try:
                from java.lang import Runtime
                rt = Runtime.getRuntime()
                out["jvm_max_mb"] = int(rt.maxMemory() // (1024 * 1024))
                out["jvm_used_mb"] = int((rt.totalMemory() - rt.freeMemory()) // (1024 * 1024))
            except Exception:
                pass
        return out

    def _setup_raw_mmio(self, program, proc, lang_id, base):
        sys.path.insert(0, str(BASE_DIR))
        from takeapart import mmio_db
        prof = mmio_db.profile_for(proc, lang_id, base)
        if not prof:
            return
        from ghidra.program.model.symbol import SourceType
        from ghidra.program.model.listing import CodeUnit
        mem = program.getMemory()
        st = program.getSymbolTable()
        listing = program.getListing()
        with self._tx("mmio map"):
            for rname, rstart, rsize, r_r, r_w, r_x, is_vol in prof["regions"]:
                try:
                    a0 = self._addr(rstart)
                    a1 = self._addr(rstart + rsize - 1)
                    if mem.contains(a0) or mem.contains(a1):
                        continue
                    blk = mem.createUninitializedBlock(rname, a0, int(rsize), False)
                    blk.setRead(bool(r_r))
                    blk.setWrite(bool(r_w))
                    blk.setExecute(bool(r_x))
                    blk.setVolatile(bool(is_vol))
                except Exception:
                    continue
            for raddr, sym_name, periph, _cat, desc in prof["regs"]:
                try:
                    addr = self._addr(raddr)
                    if not mem.contains(addr):
                        continue
                    st.createLabel(addr, sym_name, SourceType.IMPORTED)
                    if desc:
                        cu = listing.getCodeUnitAt(addr)
                        if cu is not None:
                            cu.setComment(CodeUnit.EOL_COMMENT, f"[{periph}] {desc}")
                except Exception:
                    continue

    def cmd_mmio(self, args):
        """查询当前静态目标中对外设 MMIO 寄存器的交叉引用（软硬联动精确定位喂狗/串口/GPIO 函数）。"""
        program = self._require()
        sys.path.insert(0, str(BASE_DIR))
        from takeapart import mmio_db
        hint = str(args.get("family") or self.requested_proc or "")
        base = int(program.getImageBase().getOffset())
        prof = mmio_db.profile_for(hint, self.lang_id, base)
        if not prof:
            return {"supported": False, "family": "", "items": []}
        board_pins = args.get("board_pins") or {}  # {"GPIOA": ["PA9 -> UART1_TX"], ...}
        rm = program.getReferenceManager()
        fm = program.getFunctionManager()
        items = []
        for raddr, sym_name, periph, cat, desc in prof["regs"]:
            try:
                addr = self._addr(raddr)
                it = rm.getReferencesTo(addr)
            except Exception:
                continue
            funcs = []
            seen_f = set()
            ref_count = 0
            while it.hasNext() and ref_count < 64:
                ref = it.next()
                ref_count += 1
                try:
                    from_ea = int(ref.getFromAddress().getOffset())
                    fn = fm.getFunctionContaining(ref.getFromAddress())
                    fea = int(fn.getEntryPoint().getOffset()) if fn is not None else from_ea
                    fname = str(fn.getName()) if fn is not None else f"0x{from_ea:x}"
                except Exception:
                    continue
                if fea not in seen_f:
                    seen_f.add(fea)
                    funcs.append({"ea": fea, "name": fname, "site": from_ea})
            if not funcs:
                continue
            items.append({
                "mmio": raddr,
                "mmio_hex": f"0x{raddr:08x}",
                "register": sym_name,
                "peripheral": periph,
                "category": cat,
                "desc": desc,
                "board_nets": list(board_pins.get(periph) or [])[:6],
                "functions": funcs[:12],
                "ref_count": ref_count,
            })
        return {"supported": True, "family": prof["family"], "items": items}

    def cmd_quit(self, args):
        self._close_program(save=False)
        return {"bye": True}


HANDLERS = {}


def _start_parent_watchdog(parent_pid: int, worker: "Worker", log):
    """父进程存活心跳看门狗：即使在嵌套 Job Object 失效或极端强杀场景下，一旦父进程消失，
    worker 也在 1.5s 内主动清理反编译器（decompile.exe / demangler_*.exe）与临时工程目录并强制退出。"""
    sys.path.insert(0, str(BASE_DIR))
    try:
        from takeapart import lifecycle
        lifecycle.install_job_object()
    except Exception:
        return
    if parent_pid <= 0:
        return

    def _watch():
        while True:
            time.sleep(1.5)
            if not lifecycle.is_pid_alive(parent_pid):
                # 先挂 3 秒硬自毁看门狗，防止主线程卡在 decompileFunction 时 _drop_decomp 同步锁死
                lifecycle.start_exit_watchdog(3.0, 0)
                try:
                    lifecycle.kill_children(os.getpid(), timeout=1.5)
                except Exception:
                    pass
                pdir = getattr(worker, "project_dir", None)
                if pdir is not None:
                    shutil.rmtree(pdir, ignore_errors=True)
                try:
                    log.write(f"[takeapart] 父进程 {parent_pid} 已退出，worker 自动释放 JVM 并退出\n")
                    log.close()
                except Exception:
                    pass
                os._exit(0)

    t = threading.Thread(target=_watch, name="parent-watchdog", daemon=True)
    t.start()


def main():
    # argv: port token log_path [parent_pid]
    port = int(sys.argv[1])
    token = sys.argv[2]
    log_path = sys.argv[3]
    parent_pid = int(sys.argv[4]) if len(sys.argv) > 4 else 0
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    # 每次 worker 启动重写日志，避免上一次的 JPype 噪声残留
    raw_log = open(log_path, "w", encoding="utf-8", buffering=1)
    log = _FilteredLog(raw_log)
    sys.stdout = log
    sys.stderr = log

    sock = socket.create_connection(("127.0.0.1", port), timeout=120)
    sock.settimeout(None)
    f = sock.makefile("rwb")

    def send(obj):
        f.write((json.dumps(obj) + "\n").encode("utf-8"))
        f.flush()

    send({"type": "hello", "token": token, "pid": os.getpid()})

    worker = Worker()
    _start_parent_watchdog(parent_pid, worker, log)
    HANDLERS.update({
        "ping": worker.cmd_ping,
        "init_jvm": lambda args: worker._ensure_jvm(str(args.get("xmx") or "")),
        "open": worker.cmd_open,
        "close": worker.cmd_close,
        "save": worker.cmd_save,
        "meta": worker.cmd_meta,
        "functions": worker.cmd_functions,
        "disasm": worker.cmd_disasm,
        "lookup": worker.cmd_lookup,
        "decompile": worker.cmd_decompile,
        "decompile_all": worker.cmd_decompile_all,
        "pseudo": worker.cmd_pseudo,
        "xrefs": worker.cmd_xrefs,
        "strings": worker.cmd_strings,
        "imports": worker.cmd_imports,
        "entries": worker.cmd_entries,
        "segments": worker.cmd_segments,
        "hex": worker.cmd_hex,
        "search": worker.cmd_search,
        "gadget_scan": worker.cmd_gadget_scan,
        "rename": worker.cmd_rename,
        "comment": worker.cmd_comment,
        "names": worker.cmd_names,
        "func_rel": worker.cmd_func_rel,
        "patch": worker.cmd_patch,
        "mmio": worker.cmd_mmio,
        "quit": worker.cmd_quit,
    })

    try:
        while True:
            line = f.readline()
            if not line:
                break
            try:
                req = json.loads(line.decode("utf-8"))
            except Exception:
                continue
            rid = req.get("id")
            cmd = req.get("cmd", "")
            args = req.get("args") or {}
            try:
                fn = HANDLERS.get(cmd)
                if fn is None:
                    raise RuntimeError(f"未知命令: {cmd}")
                data = fn(args)
                send({"id": rid, "ok": True, "data": data})
                if cmd == "quit":
                    break
            except Exception as e:
                log.write(f"[{cmd}] {e}\n{traceback.format_exc()}\n")
                log.flush()
                send({"id": rid, "ok": False, "error": str(e)})
    finally:
        # 父进程断开连接或 quit 时先挂 4 秒硬退出保险，再清理工程目录与子进程（decompile.exe 等）
        try:
            sys.path.insert(0, str(BASE_DIR))
            from takeapart import lifecycle as _lc
            _lc.start_exit_watchdog(4.0, 0)
        except Exception:
            _lc = None
        try:
            worker._close_program(save=False)
        except Exception:
            pass
        if _lc is not None:
            try:
                _lc.kill_children(os.getpid(), timeout=1.5)
            except Exception:
                pass
        pdir = getattr(worker, "project_dir", None)
        if pdir is not None:
            shutil.rmtree(pdir, ignore_errors=True)
        try:
            f.close()
            sock.close()
        except Exception:
            pass
        try:
            log.close()
        except Exception:
            pass
        # Ghidra/JPype 在 JVM 内部会起非守护 Java 线程（文件系统轮询、任务监视器等），
        # 走常规 Py_FinalizeEx 可能挂死导致数 GB JVM 常驻后台；清理完毕后直接 os._exit(0)。
        os._exit(0)


if __name__ == "__main__":
    main()
