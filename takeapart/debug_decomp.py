"""Decompile a runtime address with the bundled Ghidra runtime.

The dynamic view only has capstone output, so map the runtime PC back into the
static image (GDB's `info files` reports the relocated entry point) and reuse
the same Ghidra worker as the static workspace when possible. If the decompiler
cannot help, fall back to the in-project heuristic pseudo-C generator.
"""

import os
import re
import threading
from pathlib import Path
from typing import Optional

from . import pseudoc
from .static_engine import StaticEngine


def _same_path(a: str, b: str) -> bool:
    try:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))
    except OSError:
        return False


def _as_addr(value) -> int:
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        return int(text, 0)
    except ValueError:
        if re.fullmatch(r"\d+", text):
            return int(text, 10)
    raise RuntimeError(f"无法解析地址: {value}")


def _c_name(name: str, addr: int) -> str:
    name = re.sub(r"[^A-Za-z0-9_]", "_", name or "").strip("_")
    return name or f"dyn_{addr:x}"


class DebugDecompiler:
    def __init__(self, shared_static: StaticEngine, data_dir: Path):
        self.shared = shared_static
        self.data_dir = Path(data_dir)
        self._lock = threading.RLock()
        self._engine: Optional[StaticEngine] = None
        self._engine_path = ""
        self._entry_cache = {}

    # ---------------- engine selection ----------------
    def _engine_for(self, path: str) -> StaticEngine:
        shared = self.shared
        if (shared and shared.alive() and shared.meta and shared.file_path
                and _same_path(shared.file_path, path)):
            if shared.busy():
                raise RuntimeError("静态分析正在进行，请等分析完成后再试")
            return shared
        with self._lock:
            if self._engine is None:
                self._engine = StaticEngine(self.data_dir)
            if not (self._engine.alive() and self._engine.meta
                    and self._engine_path and _same_path(self._engine_path, path)):
                self._engine.open_sync(path)
                self._engine_path = path
            return self._engine

    # ---------------- address mapping ----------------
    def _runtime_entry(self, session) -> int:
        key = (session.pid, session.file_path)
        cached = self._entry_cache.get(key)
        if cached:
            return cached
        lines = session.command_output("info files", timeout=20)
        for line in reversed(lines):
            m = re.search(r"Entry point:\s*(0x[0-9a-fA-F]+)", line)
            if m:
                entry = int(m.group(1), 16)
                if len(self._entry_cache) > 16:
                    self._entry_cache.clear()
                self._entry_cache[key] = entry
                return entry
        return 0

    @staticmethod
    def _static_entry(engine: StaticEngine, meta: dict) -> int:
        try:
            entry = int(meta.get("entry") or 0)
        except (TypeError, ValueError):
            entry = 0
        if entry:
            return entry
        try:
            rows = (engine.call("entries", {}) or {}).get("entries") or []
            if rows:
                return int(rows[0].get("ea") or 0)
        except Exception:
            pass
        return 0

    @staticmethod
    def _in_code(engine: StaticEngine, meta: dict, ea: int) -> bool:
        try:
            start = int(meta.get("text_start") or 0)
            end = int(meta.get("text_end") or 0)
            if start and end and start <= ea < end:
                return True
        except (TypeError, ValueError):
            pass
        try:
            segs = (engine.call("segments", {}) or {}).get("segments") or []
        except Exception:
            return False
        for seg in segs:
            try:
                if int(seg.get("start") or 0) <= ea < int(seg.get("end") or 0):
                    name = str(seg.get("name") or "").lower()
                    cls = str(seg.get("cls") or "").upper()
                    return cls == "CODE" or "text" in name or "code" in name
            except (TypeError, ValueError):
                continue
        return False

    # ---------------- fallbacks ----------------
    @staticmethod
    def _func_name(snap: dict, addr: int) -> str:
        frames = snap.get("frames") or []
        if frames:
            name = str(frames[0].get("func") or "").strip()
            if name and name not in ("??", "?"):
                return name
        return f"sub_{addr:x}"

    def _dynamic_pseudo(self, session, addr: int, snap: dict, why: str) -> dict:
        try:
            lines = session.disasm_at(hex(addr), 240).get("lines") or []
        except Exception as e:
            raise RuntimeError(f"{why}；动态反汇编也不可用: {e}")
        if not lines:
            raise RuntimeError(f"{why}；该地址无法读取或反汇编")
        bits = 32 if session.arch == "x86-32" else 64
        abi = "win64" if (os.name == "nt" and not session.remote) else "sysv64"
        name = _c_name(self._func_name(snap, addr), addr)
        rows = [{"ea": ln.get("ea"), "text": ln.get("text", ""), "code": True,
                 "cmt": ""} for ln in lines]
        text = pseudoc.generate(rows, name=name, start=addr, is_func=False,
                                max_insn=240, abi=abi, bits=bits)
        return {
            "addr": addr,
            "name": name,
            "text": text,
            "method": "dynamic",
            "fallback": True,
            "note": f"{why}；以下为按动态反汇编片段生成的启发式伪 C",
        }

    def _static_pseudo(self, engine: StaticEngine, static_ea: int, addr: int,
                       runtime_entry: int, why: str) -> dict:
        data = engine.call("pseudo", {"ea": static_ea, "max": 1800})
        name = str(data.get("name") or "")
        if not name:
            name = _c_name("", static_ea)
        return {
            "addr": addr,
            "mapped_to": static_ea,
            "func_ea": int(data.get("ea") or static_ea),
            "name": name,
            "text": str(data.get("text") or ""),
            "method": "static-pseudo",
            "fallback": True,
            "runtime_entry": runtime_entry,
            "note": f"反编译器未生成函数级 C（{why}）；以下为启发式伪 C",
        }

    # ---------------- public ----------------
    def decompile(self, session, addr=None) -> dict:
        if not session.active:
            raise RuntimeError("调试器未连接，请先加载并运行目标")
        if session.running:
            raise RuntimeError("目标正在运行，请先暂停再生成伪 C")
        if session.exited:
            raise RuntimeError("目标已退出，无法生成伪 C")
        snap = session.snapshot()
        target = _as_addr(addr) if addr not in (None, "") else int(snap.get("pc") or 0)
        if target <= 0:
            raise RuntimeError("缺少反编译地址")

        path = os.path.abspath(session.file_path or "")
        if not os.path.isfile(path):
            raise RuntimeError("尚未加载目标文件")

        try:
            engine = self._engine_for(path)
        except Exception as e:
            return self._dynamic_pseudo(session, target, snap, f"静态引擎不可用（{e}）")

        meta = engine.meta or {}
        try:
            runtime_entry = self._runtime_entry(session)
        except Exception:
            runtime_entry = 0
        static_entry = self._static_entry(engine, meta)
        if runtime_entry and static_entry:
            static_ea = target - (runtime_entry - static_entry)
        else:
            static_ea = target

        if not self._in_code(engine, meta, static_ea):
            return self._dynamic_pseudo(
                session, target, snap,
                "该地址不在主程序代码段（可能位于 DLL/系统模块，或装载偏移无法确定）")

        try:
            data = engine.call("decompile", {"ea": static_ea, "create": True})
            return {
                "addr": target,
                "mapped_to": static_ea,
                "func_ea": int(data.get("ea") or static_ea),
                "name": str(data.get("name") or _c_name("", static_ea)),
                "text": str(data.get("text") or ""),
                "method": "decompiler",
                "fallback": False,
                "runtime_entry": runtime_entry,
                "note": "",
            }
        except Exception as e:
            why = str(e)
        try:
            return self._static_pseudo(engine, static_ea, target, runtime_entry, why)
        except Exception:
            return self._dynamic_pseudo(session, target, snap, f"静态伪 C 失败（{why}）")

    def shutdown(self):
        # 正有反编译在跑时锁会被占住：不等待，直接强杀私有引擎
        eng = None
        if self._lock.acquire(timeout=0.2):
            try:
                eng = self._engine
                self._engine = None
                self._engine_path = ""
            finally:
                self._lock.release()
            if eng is not None:
                try:
                    eng.shutdown()
                except Exception:
                    pass
        else:
            eng = self._engine
            self._engine = None
            self._engine_path = ""
            if eng is not None:
                try:
                    eng.force_kill()
                except Exception:
                    pass
