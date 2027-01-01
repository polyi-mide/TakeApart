"""TakeApart web server: local-only FastAPI app."""

import asyncio
import atexit
import builtins
import copy
import hashlib
import json
import os
import re
import shutil
import stat
import string
import subprocess
import tempfile
import threading
import time
from contextlib import asynccontextmanager, contextmanager
from functools import wraps
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .static_engine import StaticEngine, StaticBusy, NoStaticProgram
from .gdb_engine import GdbSession, MAX_MEM_WRITE_BYTES, validate_remote_target
from .debug_decomp import DebugDecompiler
from .firmware import (
    scan_firmware, deep_scan_firmware, extract_firmware,
    uimage_info, dtb_text, firmware_strings, diff_rootfs, DEFAULT_DEEP,
    clear_caches as clear_firmware_caches,
    purge_firmware_outputs,
)
from .agent import AgentManager, expr_may_have_side_effects, _is_local_base
from .hardware import HardwareEngine
from .mcp_client import McpManager
from .emulator import EmulatorManager, elf_info
from . import emu_install
from .projects import ProjectStore
from .fwhealth import analyze_rootfs
from . import lifecycle, probe, chipdb
from . import serial_probe
from . import modelfmt
from . import pipeline
from . import session_auth, popup_tasks, errors, session_state
from . import svd_dtb
from . import chip_kb
from . import mmio_index
from . import evidence_graph
from . import evidence_store
from . import parse_worker
from . import reverse_core
from . import cfg_core
from . import reverse_skills
from . import native_core
from . import version_diff
from . import debug_guards
from .session_manifest import SessionManifestStore
from .runtime_paths import app_data_dir
from .extensions import ExtensionError, ExtensionSpec, ReadonlyExtensionRegistry

BASE = Path(__file__).resolve().parent.parent
WEB = BASE / "web"
LEGACY_DATA = BASE / "data"
DATA = app_data_dir(BASE)
DATA.mkdir(parents=True, exist_ok=True)
errors.configure_log_dir(DATA)


def _seed_runtime_templates():
    """Copy only small package templates into a new per-user data root."""
    if DATA == LEGACY_DATA.resolve():
        return
    for name in ("config.json", "mcp.json", "model_test.json", "ghidra.json"):
        source = LEGACY_DATA / name
        target = DATA / name
        try:
            if source.is_file() and not target.exists() and source.stat().st_size <= 2 * 1024 * 1024:
                shutil.copyfile(source, target)
        except OSError:
            continue


_seed_runtime_templates()
DROP_DIR = DATA / "drops"
MAX_UPLOAD_BYTES = 16 * 1024 ** 3
MAX_UPLOAD_TOTAL_BYTES = MAX_UPLOAD_BYTES + 512 * 1024 ** 2
MAX_UPLOAD_SECONDS = 15 * 60
MAX_STATIC_FUNCTIONS = 200_000
MAX_STATIC_STRINGS = 100_000
MAX_STATIC_IMPORTS = 20_000
MAX_STATIC_ENTRIES = 20_000
MAX_STATIC_SEGMENTS = 4_096
MAX_STATIC_CFG_BYTES = 64 * 1024  # ghidra_worker.cmd_hex hard limit
MAX_NATIVE_ANALYZE_BYTES = native_core.MAX_IMAGE_BYTES
MAX_AGENT_TEXT = 20_000
MAX_AGENT_BODY_BYTES = 512 * 1024
# Every JSON API request is bounded before FastAPI/Pydantic materialises it.
# The upload endpoint is intentionally excluded because it streams firmware to
# disk and has its own 16 GiB per-file plus shared-budget checks below.
MAX_API_BODY_BYTES = 64 * 1024 ** 2
# The middleware keeps a bounded copy of each non-upload body until FastAPI
# finishes parsing it.  Count both the bytearray and the immutable bytes copy
# so concurrent chunked requests cannot multiply the process RSS without a
# hard upper bound.  A request that cannot reserve its next chunk fails fast
# with 429 instead of waiting in the event loop while memory pressure grows.
MAX_API_INFLIGHT_BODY_BYTES = 128 * 1024 ** 2
MAX_EXPORT_TEXT_BYTES = 16 * 1024 * 1024
MAX_UI_PAYLOAD_BYTES = 256 * 1024
MAX_STATIC_PATCH_BYTES = 1024 * 1024
MAX_STATIC_OPEN_BYTES = 2 * 1024 ** 3
MAX_MODEL_OPEN_BYTES = 2 * 1024 ** 3
MAX_MODEL_BODY_BYTES = 32 * 1024 * 1024
MAX_MODEL_PATCHES = 4_096
MAX_MODEL_PATCH_BYTES = 16 * 1024 * 1024
MAX_MODEL_EDIT_ITEMS = 4_096
MAX_MODEL_EDIT_TEXT_BYTES = 2 * 1024 * 1024
_UPLOAD_LOCK = asyncio.Lock()
_UPLOAD_ACTIVE = {}
_BODY_BUDGET_LOCK = asyncio.Lock()
_BODY_BUDGET_USED = 0
SETTINGS_PATH = DATA / "config.json"

static = StaticEngine(DATA)
gdb = GdbSession()
bridge = probe.Probe()
dbg_decomp = DebugDecompiler(static, DATA)
hw = HardwareEngine(DATA)
mcp = McpManager(DATA, BASE)
emu = EmulatorManager()
projects = ProjectStore(DATA / "projects")
analysis_sessions = SessionManifestStore(DATA / "analysis_sessions")

DELTA = {"value": None, "key": None}
_hwmap_lock = threading.RLock()
_hwmap_state = {"data": None, "dt_peer": None, "svd_peer": None, "applied_static_path": "", "last_apply": None, "corr_cache": None}
_pipeline_lock = threading.Lock()
_pipeline_state = {"report": None, "session_id": ""}
_MODEL_RUN_LOCK = threading.Lock()
# The model runner is the only long-lived child process that the model page
# may cancel. Keep its handle and cancellation event explicitly owned by this
# process instead of inferring ownership from a PID or command line.
_MODEL_RUN_STATE_LOCK = threading.RLock()
_MODEL_RUN_STATE = {"token": None, "cancel": None, "proc": None, "done": None}
_MODEL_RUN_STOP_WAIT = 8.0
_MODEL_CLOSE_GATE_WAIT = 2.0
_NATIVE_HEAVY_GATE = threading.BoundedSemaphore(1)
# A second request analysing a multi-gigabyte model or firmware image can
# duplicate several large allocations.  Fail fast instead of queuing work in
# the Starlette thread pool, which keeps the local UI responsive and bounds
# process memory under hostile or accidental concurrent requests.
_MODEL_HEAVY_GATE = threading.BoundedSemaphore(1)
_FIRMWARE_HEAVY_GATE = threading.BoundedSemaphore(1)
_EXTENSION_HEAVY_GATE = threading.BoundedSemaphore(2)
_EXTENSION_BLOCKED_NAMES = frozenset({
    "config.json", "session.token", "mcp.json", "model_test.json", "ghidra.json",
    "settings.json",
})


def _try_heavy_gate(gate, detail, fn, *args, **kwargs):
    if not gate.acquire(blocking=False):
        raise HTTPException(status_code=429, detail=detail)
    try:
        return _guard(fn, *args, **kwargs)
    finally:
        gate.release()


def _heavy_gate(gate, detail):
    """Decorate a sync route with a fail-fast heavy-task semaphore."""
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            return _try_heavy_gate(gate, detail, fn, *args, **kwargs)
        return wrapped
    return decorate


def _model_runner_begin(popup_task=None):
    """Reserve a cancellation slot before model-run validation or spawn."""
    if session_state.current_popup_role() == "observer":
        raise HTTPException(status_code=403, detail="观察者小窗仅可只读查看，不能启动模型试跑")
    cancel = threading.Event()
    done = threading.Event()
    token = object()
    with _MODEL_RUN_STATE_LOCK:
        if not popup_tasks.claim(popup_task, kind="model_run"):
            raise HTTPException(status_code=409, detail="小窗任务已取消、过期或重复启动")
        _MODEL_RUN_STATE.update(popup_task=popup_task, token=token, cancel=cancel, proc=None, done=done)
    return token, cancel, done


@contextmanager
def _popup_scoped_task(popup_task, kind, *, workspace="model", target_path="", require_owner=True):
    """Bind a synchronous long task to a popup lease and session task record."""
    role = session_state.current_popup_role()
    if require_owner and role == "observer":
        raise HTTPException(status_code=403, detail="观察者小窗仅可只读查看，不能执行该任务")
    pt = popup_task if isinstance(popup_task, str) and popup_task.strip() else None
    if pt is not None and not popup_tasks.claim(pt, kind=kind):
        raise HTTPException(status_code=409, detail="小窗任务已取消、过期或重复启动")
    cancel = popup_tasks.cancel_event(pt) if pt is not None else None
    task_id = session_state.registry.begin_task(
        workspace, kind, popup_task=pt, target_path=target_path,
    )
    try:
        yield cancel
    except InterruptedError as exc:
        session_state.registry.finish_task(task_id, "cancelled", error_code="TA_ERR_TASK_CANCELLED")
        raise HTTPException(status_code=409, detail=str(exc) or "小窗任务已取消") from exc
    except HTTPException as exc:
        session_state.registry.finish_task(
            task_id, "failed", error_code=errors.error_code_for(exc.status_code, exc.detail),
        )
        raise
    except Exception:
        session_state.registry.finish_task(task_id, "failed", error_code="TA_ERR_INTERNAL")
        raise
    else:
        session_state.registry.finish_task(task_id, "succeeded")
    finally:
        popup_tasks.release(pt)


def _model_runner_set_process(token, proc):
    """Attach a spawned process unless a close already cancelled the run."""
    with _MODEL_RUN_STATE_LOCK:
        if _MODEL_RUN_STATE.get("token") is not token:
            return False
        if _MODEL_RUN_STATE.get("cancel") is not None and _MODEL_RUN_STATE["cancel"].is_set():
            return False
        _MODEL_RUN_STATE["proc"] = proc
        return True


def _model_runner_cancelled(cancel):
    if cancel is not None and cancel.is_set():
        raise HTTPException(status_code=409, detail="模型试跑已取消")


def _model_runner_finish(token):
    with _MODEL_RUN_STATE_LOCK:
        if _MODEL_RUN_STATE.get("token") is not token:
            return
        done = _MODEL_RUN_STATE.get("done")
        popup_tasks.release(_MODEL_RUN_STATE.get("popup_task"))
        _MODEL_RUN_STATE.update(popup_task=None, token=None, cancel=None, proc=None, done=None)
    if done is not None:
        done.set()


def _model_runner_stop(wait=_MODEL_RUN_STOP_WAIT, *, popup_task=None):
    """Cancel only the currently registered TakeApart model runner."""
    with _MODEL_RUN_STATE_LOCK:
        if popup_task is not None and popup_task != _MODEL_RUN_STATE.get("popup_task"):
            return {"stopped": False, "active": False, "alive": False}
        cancel = _MODEL_RUN_STATE.get("cancel")
        proc = _MODEL_RUN_STATE.get("proc")
        done = _MODEL_RUN_STATE.get("done")
        active = cancel is not None
        if cancel is not None:
            cancel.set()
    if proc is not None:
        try:
            if proc.poll() is None:
                lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
        except Exception:
            pass
    finished = bool(done.wait(max(0.0, float(wait))) if done is not None else not active)
    try:
        alive = bool(proc is not None and proc.poll() is None)
    except Exception:
        alive = False
    return {"stopped": bool(active and finished and not alive),
            "active": bool(active and not finished), "alive": alive}


def _clear_pipeline_cache():
    with _pipeline_lock:
        _pipeline_state["report"] = None
        _pipeline_state["session_id"] = ""


def _invalidate_hwmap_corr_cache():
    with _hwmap_lock:
        _hwmap_state["corr_cache"] = None


def _collect_board_pins(hwmap_data=None) -> dict:
    board_pins = {}
    try:
        if hwmap_data and hw.model:
            for k, arr in svd_dtb.board_pins_for_hwmap(hwmap_data, hw.model).items():
                board_pins[k] = list(arr)
    except Exception:
        pass
    try:
        from . import mmio_db
        nl = ((hw.model or {}).get("sch_netlist") or {}).get("nets") or []
        for net in nl:
            nname = str(net.get("name") or "")
            if not nname:
                continue
            for p in net.get("pins") or []:
                periph, _bit = mmio_db.pin_to_gpio_periph(p.get("name") or "")
                if periph:
                    lbl = f"{p.get('name')} -> {nname} ({p.get('designator')}.{p.get('pin')})"
                    bucket = board_pins.setdefault(periph, [])
                    if lbl not in bucket and len(bucket) < 16:
                        bucket.append(lbl)
    except Exception:
        pass
    return board_pins


def _sync_hwmap_overlay():
    with _hwmap_lock:
        data = _hwmap_state["data"]
        if not data:
            static.hwmap_overlay = None
            return None
        payload = {
            "title": data.get("title") or data.get("name") or "DeviceTree/SVD",
            "kind": data.get("kind") or "dtb",
            "path": data.get("path") or "",
            "memory": data.get("memory") or [],
            "peripherals": [p for p in (data.get("peripherals") or []) if p.get("status") == "okay"],
            "board_pins": _collect_board_pins(data),
        }
        static.hwmap_overlay = payload
        return payload


def _hwmap_snapshot(inject_res=None) -> dict:
    with _hwmap_lock:
        data = _hwmap_state["data"]
        svd_peer = copy.deepcopy(_hwmap_state.get("svd_peer"))
        dt_peer = copy.deepcopy(_hwmap_state.get("dt_peer"))
        if not data:
            return {"open": False, "applied_to_static": False}
        cur_static_path = str((static.meta or {}).get("path") or "")
        applied = bool(cur_static_path and _hwmap_state["applied_static_path"] == cur_static_path)
        last_apply = inject_res or (_hwmap_state["last_apply"] if applied else None)
        cache_key = (
            session_state.current_session_id(),
            id(data),
            session_state.file_fingerprint(data.get("path")),
            id(hw.model) if hw.model else 0,
            session_state.file_fingerprint(getattr(hw, "path", "")),
            str(getattr(hw, "active_view", "") or ""),
        )
        cached = _hwmap_state["corr_cache"]
    if cached and cached[0] == cache_key:
        corr, bpins = cached[1], cached[2]
    else:
        hw_dbg = None
        if hw.model and getattr(hw, "path", ""):
            try:
                hw_dbg = hw.debug()
            except Exception:
                hw_dbg = None
        corr = svd_dtb.correlate_with_board(data, hw.model, hw_dbg)
        bpins = _collect_board_pins(data)
        with _hwmap_lock:
            if _hwmap_state["data"] is data:
                _hwmap_state["corr_cache"] = (cache_key, corr, bpins)
    periphs_view = []
    for p in (data.get("peripherals") or []):
        pv = dict(p)
        pv["board_nets"] = list(bpins.get(p.get("name") or "") or [])[:6]
        periphs_view.append(pv)
    peer_pair = svd_dtb.correlate_svd_dt(svd_peer, dt_peer)
    return {
        "open": True,
        "kind": data.get("kind"),
        "path": data.get("path"),
        "name": data.get("name"),
        "title": data.get("title"),
        "model": data.get("model"),
        "compatible": data.get("compatible") or [],
        "cpu": data.get("cpu") or {},
        "chosen": data.get("chosen") or {},
        "memory": data.get("memory") or [],
        "stats": data.get("stats") or {},
        "notes": data.get("notes") or [],
        "peripherals": periphs_view,
        "subdevices": data.get("subdevices") or [],
        "partitions": data.get("partitions") or [],
        "applied_to_static": applied,
        "inject": last_apply,
        "board_correlation": corr,
        # Keep the active map's pair for backwards compatibility and expose
        # both slots explicitly so loading the second map never hides the
        # first one.  The lightweight peer summaries avoid retaining a second
        # full register tree in the web response.
        "svd_dt": data.get("svd_dt") or peer_pair,
        "hwmap_slots": {"svd": svd_peer, "dt": dt_peer},
    }


def _hwmap_peer_summary(data: dict | None) -> dict | None:
    """Keep only lightweight base-address rows for SVD <-> DT cross-checking."""
    if not isinstance(data, dict) or data.get("kind") not in ("svd", "dts", "dtb"):
        return None
    return {
        "kind": data.get("kind"),
        "name": data.get("name") or "",
        "path": data.get("path") or "",
        "title": data.get("title") or "",
        "model": data.get("model") or "",
        "compatible": list(data.get("compatible") or [])[:32],
        "peripherals": [
            {"name": p.get("name") or "", "base": p.get("base"), "status": p.get("status")}
            for p in (data.get("peripherals") or [])[:svd_dtb.MAX_PERIPHERALS]
            if isinstance(p, dict)
        ],
        "notes": list(data.get("notes") or [])[:32],
    }


def _hwmap_load_and_apply(path: str, offset: int = 0, apply_static: bool = True) -> dict:
    if parse_worker.isolated_enabled():
        data = parse_worker.run_isolated("hwmap_load", {"path": path, "offset": offset})
    else:
        data = svd_dtb.load_hw_map(path, offset=offset)
    with _hwmap_lock:
        kind = data.get("kind")
        if kind == "svd":
            peer = _hwmap_state.get("dt_peer")
            _hwmap_state["svd_peer"] = _hwmap_peer_summary(data)
        elif kind in ("dts", "dtb"):
            peer = _hwmap_state.get("svd_peer")
            _hwmap_state["dt_peer"] = _hwmap_peer_summary(data)
        else:
            peer = _hwmap_state.get("data")
        data["svd_dt"] = svd_dtb.correlate_svd_dt(peer, data)
        _hwmap_state["data"] = data
        _hwmap_state["applied_static_path"] = ""
        _hwmap_state["last_apply"] = None
        _hwmap_state["corr_cache"] = None
    payload = _sync_hwmap_overlay()
    inject_res = None
    if apply_static and payload and static.meta and not static.busy():
        inject_res = static.call("apply_hwmap", payload)
        with _hwmap_lock:
            _hwmap_state["applied_static_path"] = str((static.meta or {}).get("path") or "")
            _hwmap_state["last_apply"] = inject_res
    agent._invalidate_tool_cache()
    return _hwmap_snapshot(inject_res)


class _HwMapOps:
    @property
    def path(self) -> str:
        with _hwmap_lock:
            d = _hwmap_state["data"]
            return str(d.get("path") or "") if isinstance(d, dict) else ""

    def load(self, path: str, offset: int = 0, apply_static: bool = True) -> dict:
        return _hwmap_load_and_apply(path, offset=offset, apply_static=apply_static)

    def state(self) -> dict:
        return _hwmap_snapshot()


hwmap_ops = _HwMapOps()
agent = AgentManager(BASE, SETTINGS_PATH, static, gdb, DELTA, hw, mcp, hwmap=hwmap_ops)

# 主进程挂进 kill-on-close 的 Job：崩溃/被强杀时系统自动结束全部子进程
lifecycle.install_job_object(
    process_memory_limit=lifecycle.configured_job_memory_limit())

_shutdown_lock = threading.Lock()


def release_memory_all():
    """清空所有驻留内存的大对象缓存并收缩进程堆。"""
    try:
        _model_cache.clear()
    except Exception:
        pass
    try:
        clear_firmware_caches()
    except Exception:
        pass
    try:
        hw.reset()
    except Exception:
        pass
    try:
        with _hwmap_lock:
            _hwmap_state["data"] = None
            _hwmap_state["dt_peer"] = None
            _hwmap_state["svd_peer"] = None
            _hwmap_state["applied_static_path"] = ""
            _hwmap_state["last_apply"] = None
            _hwmap_state["corr_cache"] = None
        static.hwmap_overlay = None
    except Exception:
        pass
    try:
        agent.forget_static()
        agent.forget_model()
    except Exception:
        pass
    _clear_pipeline_cache()
    _reset_delta()
    lifecycle.trim_process_memory()


def shutdown_all(deadline=9.0):
    """退出时统一释放所有外部进程与临时文件。

    各组件并行收尾、每步都有超时；任一步卡住（例如 Ghidra 正在分析、gdb 命令
    未返回）也不会拖住其余步骤，最后 Job Object 兜底。可重复调用。
    """
    started = time.monotonic()
    try:
        budget = max(0.0, float(deadline))
    except (TypeError, ValueError, OverflowError):
        budget = 9.0
    if budget > 0.0:
        acquired = _shutdown_lock.acquire(timeout=budget)
    else:
        acquired = _shutdown_lock.acquire(blocking=False)
    if not acquired:
        return False
    try:
        # Every cleanup phase shares one wall-clock budget.  A hung process
        # must not make the supposedly bounded shutdown wait once per tracked
        # worker before the actual components get a chance to close.
        # Reserve part of the wall-clock budget for component shutdown threads
        # so an initial kill_tracked sweep cannot starve gdb/static cleanup.
        first_sweep = min(max(0.0, started + budget - time.monotonic()), max(1.0, budget * 0.5))
        lifecycle.kill_tracked(max_seconds=first_sweep)
        steps = [
            ("agent", agent.stop),
            ("emulator", emu.stop),
            ("probe", bridge.stop),
            ("gdb", gdb.shutdown),
            ("mcp", lambda: mcp.stop_all(permanent=True)),
            ("debug-decomp", dbg_decomp.shutdown),
            ("static", static.shutdown),
        ]
        threads = []
        for name, fn in steps:
            def runner(f=fn):
                try:
                    f()
                except Exception:
                    pass
            t = threading.Thread(target=runner, name=f"shutdown-{name}", daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=max(0.5, started + budget - time.monotonic()))
        remaining = max(0.0, started + budget - time.monotonic())
        lifecycle.kill_tracked(max_seconds=remaining)
        lifecycle.cleanup_stale_temp(include_self=True)
        release_memory_all()
        # Extracted firmware may contain decrypted plaintext.  Remove the
        # application-owned artifacts on normal shutdown unless the operator
        # explicitly opted into keeping them for export.
        try:
            purge_firmware_outputs()
        except Exception:
            pass
        return True
    finally:
        try:
            _shutdown_lock.release()
        except Exception:
            pass


atexit.register(lambda: lifecycle.run_bounded(shutdown_all, 10.0, "atexit-shutdown"))


def _reset_delta():
    DELTA["value"] = None
    DELTA["key"] = None


def _resolve_rel(value):
    """配置里允许存相对路径；解析到当前程序目录，保证整包可搬移。"""
    text = str(value or "").strip()
    if not text or os.path.isabs(text):
        return text
    if "\\" not in text and "/" not in text:
        return text
    return str((BASE / text).resolve())


def _store_rel(value):
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        p = Path(text)
        if p.is_absolute():
            return p.resolve().relative_to(BASE.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    return text


_settings_cache = {"key": None, "cfg": None}


def _load_settings():
    # 按文件 mtime + 大小 + gdb-multiarch 是否就绪缓存，避免每次 /api/health、/api/debug/load 都读盘解析
    multi = _find_gdb_multiarch()
    try:
        st = SETTINGS_PATH.stat()
        key = (st.st_mtime_ns, st.st_size, multi)
    except OSError:
        key = (None, None, multi)
    if _settings_cache["key"] == key and _settings_cache["cfg"] is not None:
        return copy.deepcopy(_settings_cache["cfg"])
    defaults = {"gdb_cmd": _detect_gdb(), "remote": "", "last_path": "", "agent": {}}
    try:
        cfg = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        if isinstance(cfg, dict):
            defaults.update({k: v for k, v in cfg.items() if k in defaults})
    except Exception:
        pass
    defaults["gdb_cmd"] = _resolve_rel(defaults["gdb_cmd"])
    try:
        defaults["remote"] = validate_remote_target(defaults.get("remote", ""))
    except ValueError:
        defaults["remote"] = ""
    cmd = defaults["gdb_cmd"] or ""
    if not _gdb_cmd_allowed(cmd):
        cmd = ""
    # 保存的路径可能因项目搬移而失效；找不到时回退内置 GDB
    if (not cmd) or (("\\" in cmd or "/" in cmd) and not os.path.exists(cmd)):
        defaults["gdb_cmd"] = _detect_gdb()
    else:
        defaults["gdb_cmd"] = cmd
    _settings_cache["key"] = key
    _settings_cache["cfg"] = copy.deepcopy(defaults)
    return defaults


def _dir_within(path, root):
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # 不同盘符
        return False


def _gdb_cmd_allowed(value):
    """gdb_cmd 必须是名为 gdb / gdb-multiarch 的可执行文件，并且位于受信位置：
    项目 vendor/gdb/ 目录下，或与 shutil.which(...) 解析出的结果一致。
    拒绝 UNC 路径；裸名字只在系统 PATH 中存在时接受。"""
    text = str(value or "").strip().strip('"')
    if not text:
        return False
    if os.path.basename(text).lower() not in (
            "gdb.exe", "gdb", "gdb-multiarch.exe", "gdb-multiarch"):
        return False
    if text.startswith("\\\\") or text.startswith("//"):
        return False
    if "\\" not in text and "/" not in text:
        return bool(shutil.which(text))
    real = os.path.normcase(os.path.realpath(os.path.abspath(text)))
    vendor = os.path.normcase(os.path.realpath(str(BASE / "vendor" / "gdb")))
    if _dir_within(real, vendor):
        return True
    for cand in ("gdb", "gdb.exe", "gdb-multiarch", "gdb-multiarch.exe"):
        found = shutil.which(cand)
        if found and os.path.normcase(os.path.realpath(found)) == real:
            return True
    return False


def _check_gdb_cmd(value):
    """只允许指向受信位置的 GDB 可执行文件，避免设置接口被当成任意程序启动器。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if not _gdb_cmd_allowed(_resolve_rel(text)):
        raise HTTPException(
            status_code=400,
            detail="gdb_cmd 只允许指向项目 vendor/gdb/ 下的 gdb.exe / gdb，"
                   "或与系统 PATH 中 gdb 一致的可执行文件；不接受 UNC 路径")
    return text


def _find_gdb_multiarch():
    """已安装的 gdb-multiarch：优先项目内（含一键安装的 vendor/gdb/multiarch），其次 PATH。"""
    for rel in ("multiarch/gdb-multiarch.exe", "gdb-multiarch.exe",
                "multiarch/gdb-multiarch", "gdb-multiarch"):
        p = BASE / "vendor" / "gdb" / rel
        if p.is_file():
            return str(p)
    for name in ("gdb-multiarch", "gdb-multiarch.exe"):
        found = shutil.which(name)
        if found:
            return found
    return ""


def _detect_gdb():
    # 默认优先内置 x86_64 版 gdb.exe；跨架构/远程目标在 debug_load 里按 arch/remote 切到 gdb-multiarch
    vendor = BASE / "vendor" / "gdb" / "gdb.exe"
    if vendor.is_file():
        return str(vendor)
    multi = _find_gdb_multiarch()
    if multi:
        return multi
    found = shutil.which("gdb")
    return found or "gdb"


def _gdb_for_target(cmd, arch="", remote=""):
    """本地原生 x86/x64 目标优先用内置 gdb.exe；远程或非 x86 目标优先用 gdb-multiarch。

    gdb-multiarch 在 Windows 上调试本地 PE 时停不到 main（会停在加载器），因此不能无条件替换。
    """
    cmd = cmd or _detect_gdb()
    multi = _find_gdb_multiarch()
    bundled = BASE / "vendor" / "gdb" / "gdb.exe"
    a = str(arch or "").lower()
    native = (not a) or ("x86" in a) or ("amd64" in a) or ("i386" in a)
    if multi and (remote or not native):
        return multi
    if bundled.is_file():
        if not cmd:
            return str(bundled)
        try:
            same_multi = (multi and os.path.normcase(os.path.realpath(cmd))
                          == os.path.normcase(os.path.realpath(multi)))
        except OSError:
            same_multi = False
        if same_multi:
            return str(bundled)
    return cmd


def _save_settings(cfg):
    data = dict(cfg)
    if data.get("gdb_cmd"):
        data["gdb_cmd"] = _store_rel(data["gdb_cmd"])
    if data.get("last_path"):
        data["last_path"] = _store_rel(data["last_path"])
    # 原子写入：先写临时文件再替换，避免异常退出留下半截 config.json（内含助手密钥密文）
    tmp = SETTINGS_PATH.with_name(f"{SETTINGS_PATH.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, SETTINGS_PATH)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    _settings_cache["key"] = None
    _settings_cache["cfg"] = None


def _arch_from_meta(meta):
    if not meta:
        return "x86-64"
    proc = (meta.get("proc") or "").lower()
    bits = meta.get("bits", 64)
    if proc in ("metapc", "pc", "80386", "80386p", "80386r"):
        return "x86-64" if bits == 64 else "x86-32"
    if "arm" in proc:
        return "arm64" if bits == 64 else "arm"
    return "x86-64"


def _parse_addr(value):
    m = re.fullmatch(r"\s*(0x[0-9a-fA-F]+|\d+)\s*", str(value or ""))
    if not m:
        raise ValueError(f"无法解析地址: {value}")
    return int(m.group(1), 16) if m.group(1).lower().startswith("0x") else int(m.group(1))


def _debug_allowed_roots():
    roots = [BASE.resolve(), DATA.resolve()]
    target = str(getattr(gdb, "file_path", "") or "").strip()
    if target:
        try:
            roots.append(Path(target).expanduser().resolve().parent)
        except OSError:
            pass
    meta = getattr(static, "meta", None) or {}
    static_path = str(meta.get("path") or "").strip() if isinstance(meta, dict) else ""
    if static_path:
        try:
            roots.append(Path(static_path).expanduser().resolve().parent)
        except OSError:
            pass
    out = []
    seen = set()
    for root in roots:
        key = os.path.normcase(str(root))
        if key not in seen:
            seen.add(key)
            out.append(root)
    return out


def _validate_debug_io_path(value, label):
    text = str(value or "").strip().strip('"')
    if not text:
        return ""
    if len(text) > 4096:
        raise HTTPException(status_code=400, detail=f"{label}路径过长")
    try:
        path = Path(text).expanduser().resolve()
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=f"{label}路径无法解析") from exc
    if label == "工作目录":
        valid_type = path.is_dir()
    else:
        valid_type = path.is_file()
    if not valid_type:
        raise HTTPException(status_code=404, detail=f"{label}不存在: {text}")
    if not any(_dir_within(str(path), str(root)) for root in _debug_allowed_roots()):
        raise HTTPException(status_code=403,
                            detail=f"{label}必须位于项目目录或当前调试目标所在目录")
    return str(path)


def _reject_unsafe_attach_pid(pid):
    try:
        value = int(pid)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="进程 PID 非法") from exc
    if value <= 0 or not lifecycle.is_pid_alive(value):
        raise HTTPException(status_code=404, detail="目标进程不存在")
    blocked = {os.getpid(), os.getppid()}
    for owner in (gdb, bridge, emu, getattr(agent, "local", None), static):
        proc = getattr(owner, "proc", None) or getattr(owner, "_proc", None)
        if proc is not None and getattr(proc, "pid", None):
            blocked.add(int(proc.pid))
    for srv in getattr(mcp, "servers", {}).values():
        proc = getattr(srv, "proc", None)
        if proc is not None and getattr(proc, "pid", None):
            blocked.add(int(proc.pid))
    try:
        blocked.update(int(x) for x in lifecycle.child_pids())
    except Exception:
        pass
    if value in blocked:
        raise HTTPException(status_code=403, detail="禁止附加 TakeApart 自身或其托管进程")


class OpenReq(BaseModel):
    path: str
    proc: str = ""
    base: str = ""
    entry: str = ""


class FwScanReq(BaseModel):
    path: str
    reveal: bool = False


class FwExtractReq(BaseModel):
    path: str
    offset: int = Field(..., ge=0, le=9223372036854775807)
    kind: str = ""
    size: int = Field(0, ge=0, le=9223372036854775807)
    # The key is deliberately passed by path.  The 64-byte secret never travels
    # through JSON, logs, or the browser state.  It is read just before the
    # read-only UBIFS extraction and released with the request.
    key_path: str = ""


class FwDeepReq(BaseModel):
    path: str
    offset: int = Field(0, ge=0, le=9223372036854775807)
    size: int = Field(0, ge=0, le=9223372036854775807)
    max_hits: int = 400


class FwDiffReq(BaseModel):
    path_a: str
    path_b: str
    max_items: int = 400


class PopupTaskRequest(BaseModel):
    popup_task: Optional[str] = Field(None, min_length=36, max_length=36)


class PopupReserveReq(BaseModel):
    role: str = "owner"
    owner_id: str = ""
    kind: str = ""


class PopupLaunchReq(BaseModel):
    kind: str
    path: str = ""
    role: str = "owner"


class PopupStopReq(BaseModel):
    popup_task: str = Field(..., min_length=36, max_length=36)


class ModelOpenReq(PopupTaskRequest):
    path: str


class ModelEditReq(PopupTaskRequest):
    path: str
    out_path: str
    meta: list = []
    meta_delete: list = []
    tensor_rename: list = []
    tensor_delete: list = []


class ModelPatchReq(PopupTaskRequest):
    path: str
    out_path: str
    patches: list = []


class ModelSelfTestReq(PopupTaskRequest):
    path: str
    ref: str = ""


class ModelTestCfgReq(BaseModel):
    enabled: bool = False
    command: str = ""
    threads: int = 4
    ctx: int = 512
    max_tokens: int = 64
    timeout: int = 120


class ModelRunReq(PopupTaskRequest):
    path: str
    prompt: str = ""
    input: str = ""


class SaveReq(BaseModel):
    path: str = ""


class RenameReq(BaseModel):
    ea: int
    name: str


class CommentReq(BaseModel):
    ea: int
    text: str = ""


class LoadReq(BaseModel):
    path: str
    remote: Optional[str] = None
    arch: str = ""


class RunReq(BaseModel):
    args: str = ""
    cwd: str = ""
    stdin: str = ""


class EmuStartReq(BaseModel):
    elf: str
    qemu: str = ""
    port: int = 1234
    sysroot: str = ""


class ProjectCreateReq(BaseModel):
    name: str = ""


class ProjectUpdateReq(BaseModel):
    name: Optional[str] = None
    board: Optional[str] = None
    hwmap: Optional[str] = None
    firmware: Optional[str] = None
    rootfs: Optional[List[str]] = None
    targets: Optional[List[str]] = None
    models: Optional[List[str]] = None
    notes: Optional[str] = None


class PipelineReq(BaseModel):
    board: str = ""
    hwmap: str = ""
    firmware: str = ""
    rootfs: str = ""
    models: List[str] = []
    address_space: Optional[dict] = None


class EvidenceVerifyReq(BaseModel):
    evidence_id: str
    verification_status: str
    note: str = ""
    actor: str = "analyst"


class AddressSpaceUpdateReq(BaseModel):
    load_base: str = ""
    runtime_base: str = ""
    bus: str = "cpu-physical"
    mapping_source: str = "analyst_confirmed"
    verification_status: str = "analyst_verified"
    assumptions: List[str] = []


class EvidenceSqliteExportReq(BaseModel):
    name: str = ""
    label: str = ""


class AuthExchangeReq(BaseModel):
    code: str


class PipelineResumeReq(BaseModel):
    allow_changed_inputs: bool = False


class ExtensionRunReq(BaseModel):
    path: str


class PipelineDiffReq(BaseModel):
    left: dict = {}
    right: dict = {}
    max_items: int = 256


class ProjectAttachReq(BaseModel):
    kind: str
    path: str


class BreakReq(BaseModel):
    spec: str


class MemReadReq(BaseModel):
    addr: str
    len: int = 256
    confirm_side_effect: bool = False


class MemWriteReq(BaseModel):
    addr: str
    data: str
    confirm_side_effect: bool = False


class RegWriteReq(BaseModel):
    name: str
    value: str
    confirm_side_effect: bool = False


class EvalReq(BaseModel):
    expr: str


class SettingsReq(BaseModel):
    gdb_cmd: str = ""
    remote: Optional[str] = None
    last_path: str = ""


class PatchReq(BaseModel):
    ea: int
    bytes: str
    file: bool = False


class ExportReq(BaseModel):
    name: str
    text: str


class BreakCondReq(BaseModel):
    number: int
    cond: str = ""


class BreakEnableReq(BaseModel):
    number: int
    enabled: bool = True


class BreakIgnoreReq(BaseModel):
    number: int
    count: int = 0


class WatchReq(BaseModel):
    expr: str
    kind: str = "write"


class ThreadReq(BaseModel):
    id: str


class FrameReq(BaseModel):
    level: int


class DisasmAtReq(BaseModel):
    addr: str
    count: int = 48


class DebugDecompileReq(BaseModel):
    addr: str = ""


class AttachReq(BaseModel):
    pid: int


class FwOffsetReq(BaseModel):
    path: str
    offset: int = Field(0, ge=0, le=9223372036854775807)


class FwStringsReq(BaseModel):
    path: str
    offset: int = Field(0, ge=0, le=9223372036854775807)
    size: int = Field(0, ge=0, le=9223372036854775807)
    min_len: int = 4
    max: int = 3000


_win_toolhelp = None
_win_toolhelp_lock = threading.Lock()


def _toolhelp():
    """模块级单次绑定 Toolhelp32（进程/模块枚举），避免每次请求重复 WinDLL 与结构体定义。"""
    global _win_toolhelp
    if os.name != "nt":
        return None
    if _win_toolhelp is not None:
        return _win_toolhelp
    with _win_toolhelp_lock:
        if _win_toolhelp is not None:
            return _win_toolhelp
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

        class MODULEENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("GlblcntUsage", wintypes.DWORD),
                ("ProccntUsage", wintypes.DWORD), ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
                ("modBaseSize", wintypes.DWORD), ("hModule", wintypes.HMODULE),
                ("szModule", wintypes.WCHAR * 256), ("szExePath", wintypes.WCHAR * 260),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        _win_toolhelp = (ctypes, wintypes, k32, PROCESSENTRY32W, MODULEENTRY32W,
                         wintypes.HANDLE(-1).value)
    return _win_toolhelp


def _list_processes():
    th = _toolhelp()
    if th is None:
        return []
    ctypes, wintypes, k32, PROCESSENTRY32W, _mod, invalid = th
    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snap or snap == invalid:
        return []
    procs = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        ok = k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            procs.append({"pid": int(entry.th32ProcessID), "name": entry.szExeFile})
            ok = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    procs.sort(key=lambda x: (x["name"].lower(), x["pid"]))
    return procs


def _module_base(pid, name):
    th = _toolhelp()
    if th is None:
        return None
    ctypes, wintypes, k32, _pe, MODULEENTRY32W, invalid = th
    snap = k32.CreateToolhelp32Snapshot(0x00000008 | 0x00000010, int(pid))
    if not snap or snap == invalid:
        return None
    me = MODULEENTRY32W()
    me.dwSize = ctypes.sizeof(MODULEENTRY32W)
    target = (name or "").lower()
    first = None
    try:
        ok = k32.Module32FirstW(snap, ctypes.byref(me))
        while ok:
            addr = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value
            if addr:
                if first is None:
                    first = int(addr)
                if me.szModule.lower() == target:
                    return int(addr)
            ok = k32.Module32NextW(snap, ctypes.byref(me))
    finally:
        k32.CloseHandle(snap)
    return first


def _guard(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except HTTPException:
        raise
    except NoStaticProgram as e:
        raise HTTPException(404, str(e)) from e
    except StaticBusy as e:
        raise HTTPException(409, str(e)) from e
    except InterruptedError as e:
        raise HTTPException(409, str(e) or "任务已取消") from e
    except Exception as e:
        payload, _cid = errors.build_error_payload(
            500, str(e), path=getattr(fn, "__name__", "internal"),
            settings=_load_settings(), exc=e,
        )
        raise HTTPException(status_code=500, detail=payload["detail"]) from e


def _file_request(fn, value, *args):
    """Translate expected local reader failures without hiding programming errors."""
    path = _canonical_path(value)
    if not path:
        raise HTTPException(400, "请选择有效的文件路径")
    try:
        if not Path(path).exists():
            raise HTTPException(404, "文件不存在")
        if not Path(path).is_file():
            raise HTTPException(400, "请选择普通文件")
        return fn(path, *args)
    except HTTPException:
        raise
    except FileNotFoundError as exc:
        raise HTTPException(404, "文件不存在") from exc
    except PermissionError as exc:
        raise HTTPException(403, "文件访问被拒绝") from exc
    except TimeoutError as exc:
        raise HTTPException(408, "解析超时") from exc
    except (ValueError, RuntimeError) as exc:
        message = str(exc)[:500]
        status = 422
        if "正在打开" in message or "正在解析" in message:
            status = 409
        elif any(word in message for word in ("超过", "超出内存", "全局预算", "上限", "memory limit")):
            status = 413
        elif "超时" in message:
            status = 408
        elif "偏移" in message or "暂不支持" in message:
            status = 400
        raise HTTPException(status, message) from exc


def _read_fscrypt_key(key_path: str, source_path: str = "") -> bytes | None:
    """Read one caller-selected fscrypt key without accepting key material over HTTP.

    The GUI sends only a local path.  A key must be a regular, non-link file of
    exactly 64 bytes, matching the fscrypt v2 master-key contract.  When an
    image path is supplied, keep the key inside the project/data tree or the
    image's own directory.  This prevents a token holder from using an
    arbitrary host file as a key source.  Reading one extra byte catches a file
    that changes while it is being opened.
    """
    raw = str(key_path or "").strip().strip('"')
    if not raw:
        return None
    if len(raw) > 4096 or any(ord(ch) < 32 for ch in raw):
        raise HTTPException(status_code=400, detail="fscrypt 主密钥路径无效")
    if os.path.islink(raw):
        raise HTTPException(status_code=400, detail="fscrypt 主密钥必须是普通文件，不能是符号链接")
    path = _canonical_path(raw)
    if not path:
        raise HTTPException(status_code=400, detail="fscrypt 主密钥路径无效")
    if source_path:
        source = _canonical_path(source_path)
        if not source or not os.path.isfile(source):
            raise HTTPException(status_code=404, detail="固件文件不存在")
        roots = [BASE.resolve(), DATA.resolve(), Path(source).resolve().parent]
        real = os.path.normcase(path)
        if not any(_dir_within(real, os.path.normcase(str(root))) for root in roots):
            raise HTTPException(status_code=403,
                                detail="fscrypt 主密钥必须位于项目目录、应用数据目录或固件同目录")
    try:
        info = os.stat(path)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="fscrypt 主密钥文件不存在") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="fscrypt 主密钥文件访问被拒绝") from exc
    if not stat.S_ISREG(info.st_mode):
        raise HTTPException(status_code=400, detail="fscrypt 主密钥必须是普通文件")
    if info.st_size != 64:
        raise HTTPException(status_code=422, detail="fscrypt 主密钥必须恰好 64 字节")
    try:
        with open(path, "rb") as stream:
            key = stream.read(65)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="fscrypt 主密钥文件访问被拒绝") from exc
    if len(key) != 64:
        raise HTTPException(status_code=422, detail="fscrypt 主密钥必须恰好 64 字节")
    return key


def _static_ea(value):
    """Validate an address before passing it across the Ghidra boundary."""
    ea = reverse_core.parse_address(value)
    if ea is None:
        raise HTTPException(status_code=400, detail="地址无效")
    return ea


@asynccontextmanager
async def lifespan(app):
    lifecycle.cleanup_stale_temp()
    _prune_drops(keep=12, max_older_bytes=256 * 1024 * 1024)

    def _autostart_mcp():
        # 后台按配置启动 enabled 的 MCP 服务，失败不影响主程序
        for name, srv in list(mcp.servers.items()):
            if not getattr(srv, "enabled", True):
                continue
            ok, _hint = srv.availability()
            if not ok:
                continue
            try:
                mcp.start(name)
            except Exception:
                pass

    threading.Thread(target=_autostart_mcp, name="mcp-autostart", daemon=True).start()
    async def reap_popups():
        while True:
            await asyncio.sleep(5)
            await asyncio.to_thread(_expire_popup_tasks)

    reaper = asyncio.create_task(reap_popups())
    try:
        yield
    finally:
        reaper.cancel()
        await asyncio.gather(reaper, return_exceptions=True)
    # 不阻塞事件循环，且整体有 9 秒上限；即使这里没跑完，退出时 Job Object 也会兜底
    await asyncio.to_thread(shutdown_all)


app = FastAPI(title="TakeApart", lifespan=lifespan)
# 只接受本机 Host，挡掉 DNS 重绑定页面对 127.0.0.1 的跨域访问
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.mount("/static", StaticFiles(directory=str(WEB)), name="static")


@app.exception_handler(StarletteHTTPException)
async def _http_exception_handler(request: Request, exc: StarletteHTTPException):
    payload, cid = errors.build_error_payload(
        exc.status_code, exc.detail, path=request.url.path, settings=_load_settings(),
    )
    headers = dict(exc.headers or {})
    headers["X-TakeApart-Correlation-Id"] = cid
    headers["Cache-Control"] = "no-store"
    return JSONResponse(status_code=exc.status_code, content=payload, headers=headers)


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception):
    payload, cid = errors.build_error_payload(
        500, str(exc), path=request.url.path, settings=_load_settings(), exc=exc,
    )
    return JSONResponse(
        status_code=500,
        content=payload,
        headers={"X-TakeApart-Correlation-Id": cid, "Cache-Control": "no-store"},
    )


@app.middleware("http")
async def _no_store(request: Request, call_next):
    global _BODY_BUDGET_USED
    path = request.url.path
    ctx_tokens = session_state.bind_request_context(
        request.headers.get("x-takeapart-session"),
        request.headers.get("x-takeapart-popup-role"),
    )
    # FastAPI normally parses a JSON body before the route handler runs.  A
    # Content-Length check alone is bypassed by chunked requests and therefore
    # lets an unbounded body reach Pydantic.  The upload endpoint is excluded
    # because it streams to disk and has its own 16 GiB/shared-budget checks.
    body_limit = None
    body_limit_detail = ""
    if (path.startswith("/api/") and path != "/api/upload"
            and request.method.upper() not in {"GET", "HEAD"}):
        body_limit = MAX_API_BODY_BYTES
        body_limit_detail = f"API 请求体超过 {MAX_API_BODY_BYTES // (1024 * 1024)} MiB 上限"
        if path == "/api/agent/chat":
            body_limit = MAX_AGENT_BODY_BYTES
            body_limit_detail = "助手请求体超过 512 KiB 上限"
        elif path in ("/api/model/edit", "/api/model/patch"):
            body_limit = MAX_MODEL_BODY_BYTES
            body_limit_detail = "模型编辑请求体超过 32 MiB 上限"
        try:
            declared_length = int(request.headers.get("content-length") or 0)
        except (TypeError, ValueError):
            declared_length = 0
        if declared_length < 0:
            return JSONResponse({"detail": "请求体长度无效"}, status_code=400)
        if declared_length > body_limit:
            return JSONResponse({"detail": body_limit_detail}, status_code=413)
    if path.startswith("/api/"):
        if path == "/api/auth/exchange" and request.method.upper() == "POST":
            pass
        else:
            # 只认请求头：?token= 会留在地址栏/历史/日志里，接口一律不接受查询参数
            supplied = request.headers.get("x-takeapart-token") or ""
            if not session_auth.check_token(supplied):
                return JSONResponse(
                    {"detail": "未授权的本地会话请求（缺少或错误的 X-TakeApart-Token 请求头）；请通过 TakeApart 窗口或 run.py 打印的地址访问"},
                    status_code=403,
                )
    elif path == "/":
        # 推荐通过一次性短时启动码 ?code= 换取令牌；兼容入口仍支持 ?token=，脚本读完立即清除
        supplied_code = request.query_params.get("code")
        if supplied_code is not None and not session_auth.peek_bootstrap_code(supplied_code):
            return JSONResponse(
                {"detail": "一次性启动码无效或已过期，请重新启动 TakeApart 或使用 run.py 打印的新地址"},
                status_code=403,
            )
        supplied = request.query_params.get("token")
        if supplied is not None and not session_auth.check_token(supplied):
            return JSONResponse(
                {"detail": "会话令牌无效（可能是旧的页面地址），请重新启动 TakeApart 或使用 run.py 打印的新地址"},
                status_code=403,
            )
    body_reserved = 0
    try:
      if body_limit is not None:
        # Read at most the bounded amount before FastAPI sees the request.  A
        # receive-wrapper exception is converted to a generic 400 by FastAPI's
        # body parser, so pre-reading lets us return a deterministic 413 for
        # chunked requests as well.  _CachedRequest.wrapped_receive() will
        # replay this bounded body to the route without another socket read.
        body_buffer = bytearray()
        original_receive = request._receive
        while True:
            message = await original_receive()
            message_type = message.get("type")
            if message_type == "http.disconnect":
                break
            if message_type != "http.request":
                continue
            chunk = message.get("body") or b""
            if len(body_buffer) + len(chunk) > body_limit:
                return JSONResponse({"detail": body_limit_detail}, status_code=413)
            # The mutable buffer and the immutable request._body copy coexist
            # until the handler returns.  Reserve both sizes up front to bound
            # concurrent chunked requests by process memory.
            reserve = len(chunk) * 2
            if reserve:
                async with _BODY_BUDGET_LOCK:
                    if _BODY_BUDGET_USED + reserve > MAX_API_INFLIGHT_BODY_BYTES:
                        return JSONResponse({"detail": "并发请求体内存预算已满，请稍后重试"}, status_code=429)
                    _BODY_BUDGET_USED += reserve
                body_reserved += reserve
            body_buffer.extend(chunk)
            if not message.get("more_body", False):
                break
        request._body = bytes(body_buffer)
        request._stream_consumed = True
      # 桌面版使用持久 WebView2 配置目录，禁止缓存界面资源以免升级后仍加载旧脚本
      resp = await call_next(request)
      if path == "/" or path.startswith("/static/") or path.startswith("/api/"):
          resp.headers["Cache-Control"] = "no-store"
      if path == "/" or path.startswith("/static/"):
        # 界面里会渲染样本字符串/符号名等不可信内容，CSP 作为 esc() 之外的第二道防线：
        # 禁止内联脚本与外部脚本源，只允许同源资源与 data:/blob: 图片。
          resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
            "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
          resp.headers["X-Content-Type-Options"] = "nosniff"
          resp.headers["Referrer-Policy"] = "no-referrer"
      return resp
    finally:
      session_state.reset_request_context(ctx_tokens)
      if body_reserved:
          async with _BODY_BUDGET_LOCK:
              _BODY_BUDGET_USED = max(0, _BODY_BUDGET_USED - body_reserved)


@app.get("/")
def index():
    return FileResponse(str(WEB / "index.html"))


@app.get("/api/health")
def health():
    settings = _load_settings()
    # 不回传 agent 配置（可能含密钥密文），只给界面需要的字段
    safe_settings = {k: settings.get(k, "") for k in ("gdb_cmd", "remote", "last_path")}
    return {
        "ok": True,
        "static_alive": static.alive(),
        "static_log": str(static.log_path),
        "gdb": settings.get("gdb_cmd", ""),
        "settings": safe_settings,
        "static_open": bool(static.meta),
        "debug_active": bool(gdb.active),
    }


def _resource_snapshot():
    snap = lifecycle.process_tree_memory()
    rows = list(snap.get("children") or [])
    tracked = lifecycle.tracked_process_snapshot()
    groups = {"ghidra": 0, "gdb": 0, "model": 0, "mcp": 0, "unknown": 0}
    worker_pid = static.worker_pid()
    # process_tree_memory lists parents before children, including conhost.
    ghidra_pids = {worker_pid} if worker_pid else set()
    for row in rows:
        name = str(row.get("name") or "").lower()
        # Names are best-effort.  Keep inaccessible processes in unknown so the
        # UI never presents an unverified type as an actual Ghidra/GDB process.
        if row.get("ppid") in ghidra_pids and row.get("pid"):
            ghidra_pids.add(row["pid"])
        if row.get("pid") in ghidra_pids or any(x in name for x in ("java", "ghidra")):
            key = "ghidra"
        elif any(x in name for x in ("gdb", "qemu")):
            key = "gdb"
        elif any(x in name for x in ("llama", "python", "model")):
            key = "model"
        elif any(x in name for x in ("node", "npm", "npx")):
            key = "mcp"
        else:
            key = "unknown"
        groups[key] += int(row.get("rss") or 0)
    return {
        "pid": snap.get("pid"),
        "rss": snap.get("rss", 0),
        "peak_rss": snap.get("peak_rss", 0),
        "total_rss": snap.get("total_rss", 0),
        "total_peak_rss": snap.get("total_peak_rss", 0),
        "cpu_seconds": snap.get("cpu_seconds", 0),
        "total_cpu_seconds": snap.get("total_cpu_seconds", 0),
        "children": len(rows),
        "children_truncated": bool(snap.get("children_truncated")),
        "tracked": tracked,
        # A stale tracked Popen is the only orphan signal we can establish
        # without guessing ownership from a process name. Unclassified child
        # processes remain visible in the regular rows/groups fields.
        "orphan_candidates": int(tracked.get("stale") or 0),
        "groups": groups,
        "static_open": bool(static.meta),
        "static_busy": bool(static.busy()),
        "debug_active": bool(gdb.active),
        "probe_active": bool(bridge.proc and bridge.proc.poll() is None),
    }


@app.get("/api/resources")
def resources():
    """Return bounded local process-memory telemetry for the status bar."""
    return _resource_snapshot()


def _unified_task_snapshot():
    """Merge subsystem status into the bounded lifecycle task registry."""
    try:
        static_job = static.job_status()
        static_state = static_job.get("state") if isinstance(static_job, dict) else "idle"
        static_state = {"done": "succeeded", "error": "failed"}.get(static_state, static_state)
        lifecycle.sync_external_task(
            "static-engine", "static", static_state or "idle",
            label="静态分析", error=static_job.get("error", "") if isinstance(static_job, dict) else "",
            progress=static_job.get("progress") if isinstance(static_job, dict) else None)
    except Exception:
        lifecycle.sync_external_task("static-engine", "static", "failed", label="静态分析", error="状态不可用")
    gdb_state = "running" if bool(gdb.active and gdb.proc and gdb.proc.poll() is None) else "idle"
    lifecycle.sync_external_task("gdb-session", "gdb", gdb_state,
                                 label="GDB 调试", error="GDB 进程已退出" if gdb.active and gdb_state == "idle" else "")
    probe_state = "running" if bool(bridge.proc and bridge.proc.poll() is None) else "idle"
    lifecycle.sync_external_task("probe-bridge", "probe", probe_state,
                                 label="硬件探针", error=getattr(bridge, "fault", "") or "")
    try:
        mcp_state = mcp.status()
        for item in (mcp_state.get("servers") if isinstance(mcp_state, dict) else [])[:64]:
            if not isinstance(item, dict):
                continue
            name = item.get("name") if isinstance(item.get("name"), str) else "mcp"
            state = item.get("status") if isinstance(item.get("status"), str) else "stopped"
            state = state if state in ("queued", "running", "failed", "cancelled", "timeout", "succeeded", "idle") else "idle"
            lifecycle.sync_external_task("mcp:" + name[:64], "mcp", state,
                                         label="MCP " + name[:96], error=item.get("error", ""))
    except Exception:
        lifecycle.sync_external_task("mcp:status", "mcp", "failed", label="MCP", error="状态不可用")
    snap = lifecycle.task_snapshot()
    ss = session_state.registry.snapshot()
    snap["sessions"] = ss["sessions"]
    snap["recent_tasks"] = ss["recent_tasks"]
    snap["popup_leases"] = popup_tasks.active_leases()
    return snap


@app.get("/api/tasks")
def tasks():
    """Return one bounded lifecycle view for all local analysis subsystems."""
    return _unified_task_snapshot()


@app.post("/api/resources/release")
def resources_release():
    """Release idle Python caches without closing an active analysis session."""
    before = _resource_snapshot()
    clear_firmware_caches()
    _clear_pipeline_cache()
    # Releasing idle caches must not invalidate the address delta used by an
    # active debugger session. The delta is recomputed when the session stops.
    delta_preserved = bool(gdb.active)
    if not delta_preserved:
        _reset_delta()
    lifecycle.cleanup_stale_temp()
    lifecycle.trim_process_memory()
    after = _resource_snapshot()
    return {
        "ok": True,
        "before": before,
        "after": after,
        "delta_preserved": delta_preserved,
        "reclaimed": max(0, int(before.get("total_rss") or 0) - int(after.get("total_rss") or 0)),
        "note": "仅清理空闲缓存，未关闭当前静态分析、调试或硬件会话",
    }


@app.get("/api/settings")
def get_settings():
    return _load_settings()


@app.post("/api/settings")
def post_settings(req: SettingsReq):
    cfg = _load_settings()
    if req.gdb_cmd.strip():
        cfg["gdb_cmd"] = _check_gdb_cmd(req.gdb_cmd)
    if req.remote is not None:
        try:
            cfg["remote"] = validate_remote_target(req.remote)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if req.last_path:
        cfg["last_path"] = req.last_path
    _save_settings(cfg)
    return cfg


# ----------------------------- static -----------------------------

@app.post("/api/static/open")
def static_open(req: OpenReq):
    try:
        target = Path(str(req.path or "").strip().strip('"')).expanduser()
        if not target.is_file():
            raise HTTPException(status_code=404, detail="静态分析文件不存在")
        if target.stat().st_size > MAX_STATIC_OPEN_BYTES:
            raise HTTPException(status_code=413, detail="静态分析文件超过 2 GiB 上限，为避免 Ghidra 挤压系统内存已拒绝")
        with target.open("rb") as fh:
            head = fh.read(128)
        zboot_header = native_core.native_header(head, max_bytes=128)
        # Both the classic ``MZ\0\0zimg`` form and the EFI-stub ARM64 Image
        # form can begin with a valid-looking PE header.  The latter is
        # identified by native_core as a Linux Image with ``efi_stub``.  Keep
        # it out of the Ghidra PE route as well, otherwise a real kernel can
        # spend minutes in the wrong loader before timing out.
        if zboot_header.get("zboot"):
            arch = zboot_header.get("arch") or "unknown"
            raise HTTPException(
                status_code=422,
                detail=(f"检测到 Linux EFI zImage（{arch}），已避免误按 PE 交给 Ghidra；"
                        "请使用原生分析查看内核入口，当前 Ghidra 不提供该架构的加载器"),
            )
        if (zboot_header.get("format") == "Linux Image"
                and zboot_header.get("efi_stub") and not req.proc.strip()):
            arch = zboot_header.get("arch") or "unknown"
            raise HTTPException(
                status_code=422,
                detail=(f"检测到 Linux EFI zImage（{arch}），已避免误按 PE 交给 Ghidra；"
                        "请使用原生分析查看内核入口，或显式指定处理器（如 ARM64）按裸镜像载入"),
            )
        # Container formats carry their own architecture.  A raw .bin/.img
        # does not, so accepting the UI's default processor would silently load
        # it as x86 and produce plausible-looking false evidence.  An explicit
        # processor is enough to proceed.  A missing base remains 0 for legacy
        # raw images whose addresses are relative to the beginning of the file.
        # Treat every Mach-O byte order and fat/universal header as a native
        # container.  The previous check only covered little-endian thin
        # images, so a valid universal binary was rejected as an untyped raw
        # image before Ghidra could inspect its slices.
        known_container = (head[:4] == b"\x7fELF" or head[:2] == b"MZ"
                           or head[:4] in (
                               b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                               b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
                               b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                               b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
                           )
                           or cfg_core.is_arm64_image(head))
        if not known_container and not req.proc.strip():
            raise HTTPException(status_code=400,
                                detail="裸固件无法自动识别架构，请选择处理器（基址可留空，默认 0）")
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=f"无法读取静态分析文件: {exc}") from exc
    try:
        base = _parse_addr(req.base) if req.base.strip() else 0
        entry = _parse_addr(req.entry) if req.entry.strip() else 0
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _reset_delta()
    # Use the same canonical path that passed the file and size checks.  Passing
    # the raw request again made quoted or ``~`` paths pass validation and then
    # fail inside StaticEngine, leaving the UI with a misleading start error.
    return _guard(static.start_open, str(target), req.proc.strip(), base, entry)


@app.post("/api/static/native-header")
def static_native_header(req: OpenReq):
    """Read a bounded native header without starting Ghidra.

    This is the self-owned reverse-engineering root path. It gives the UI an
    architecture and entry-point fact before a heavyweight provider is ready.
    Only fixed ELF/PE/Mach-O fields in a bounded prefix are inspected.
    """
    target = _require_file(req.path)
    try:
        base = _parse_addr(req.base) if req.base.strip() else 0
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        result = native_core.native_header_path(target, base=base, max_bytes=64 * 1024)
        result["size"] = min(os.path.getsize(target), 64 * 1024 * 1024 * 1024)
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"无法读取静态分析文件: {exc}") from exc
    result["path"] = target
    return result


@app.post("/api/static/native-analyze")
def static_native_analyze(req: OpenReq):
    """Run the bounded TakeApart-native triage path on one selected file.

    This route is deliberately independent of the Ghidra worker.  It reads a
    bounded prefix, discovers ELF/PE/raw segments and follows direct call
    targets through ``cfg_core``.  No target code is executed and no outside
    path is accepted beyond the normal local-file authorization boundary.
    """
    path = _canonical_path(req.path)
    if not path or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="原生分析文件不存在")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"无法读取原生分析文件: {exc}") from exc
    if size > MAX_STATIC_OPEN_BYTES:
        raise HTTPException(status_code=413, detail="原生分析目标超过 2 GiB 上限")
    try:
        base = _parse_addr(req.base) if str(req.base or "").strip() else 0
        entry = _parse_addr(req.entry) if str(req.entry or "").strip() else None
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="基址或入口地址无效") from exc
    try:
        return _try_heavy_gate(
            _NATIVE_HEAVY_GATE, "原生分析正在进行，请稍候",
            native_core.analyze_path, path, arch=req.proc, base=base, entry=entry,
            max_bytes=MAX_NATIVE_ANALYZE_BYTES, max_functions=512,
        )
    except HTTPException:
        raise
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)[:400]) from exc


@app.post("/api/static/native-compare")
def static_native_compare(req: OpenReq):
    """Compare local native function discovery with the open Ghidra target.

    The comparison is opt-in because asking Ghidra for its complete function
    table can be expensive.  Both analyses stay read-only and the response
    keeps disagreements explicit, so a partial native result cannot replace a
    provider result or be presented as a proof of equivalence.
    """
    path = _canonical_path(req.path)
    if not path or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="原生分析文件不存在")
    meta = static.meta if isinstance(static.meta, dict) else {}
    open_path = _canonical_path(meta.get("path")) if meta.get("path") else ""
    if not open_path or os.path.normcase(open_path) != os.path.normcase(path):
        raise HTTPException(status_code=409, detail="请先在静态分析页打开同一文件，再进行交叉一致性比较")
    if static.busy():
        raise HTTPException(status_code=409, detail="静态引擎正在分析，请稍候")
    try:
        base = _parse_addr(req.base) if str(req.base or "").strip() else 0
        entry = _parse_addr(req.entry) if str(req.entry or "").strip() else None
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="基址或入口地址无效") from exc

    def run_compare():
        native = native_core.analyze_path(
            path, arch=req.proc, base=base, entry=entry,
            max_bytes=MAX_NATIVE_ANALYZE_BYTES, max_functions=512,
        )
        provider = _guard(static.call, "functions", {"max": min(MAX_STATIC_FUNCTIONS, 200_000)})
        comparison = native_core.compare_with_provider(native, provider, provider_name="Ghidra")
        native["provider_comparison"] = comparison
        return native

    try:
        return _try_heavy_gate(_NATIVE_HEAVY_GATE, "原生分析正在进行，请稍候", run_compare)
    except HTTPException:
        raise
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)[:400]) from exc


@app.post("/api/fw/scan")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
def fw_scan(req: FwScanReq):
    return _file_request(scan_firmware, req.path)


@app.post("/api/fw/deep")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
def fw_deep(req: FwDeepReq):
    size = req.size if req.size > 0 else DEFAULT_DEEP
    return _file_request(deep_scan_firmware, req.path, req.offset, size, req.max_hits)


@app.post("/api/fw/extract")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
def fw_extract(req: FwExtractReq):
    kind = str(req.kind or "").strip().lower()
    if req.key_path and kind not in ("", "ubifs"):
        raise HTTPException(status_code=400, detail="fscrypt 主密钥只适用于 UBIFS 提取")
    source = _require_file(req.path)
    key = _read_fscrypt_key(req.key_path, source)
    def extract(path, offset, selected_kind, size):
        return extract_firmware(path, offset, selected_kind, size, fscrypt_key=key)
    return _file_request(extract, source, req.offset, req.kind, req.size)


@app.post("/api/fw/uimage")
def fw_uimage(req: FwOffsetReq):
    return _file_request(uimage_info, req.path, req.offset)


@app.post("/api/fw/dtb")
def fw_dtb(req: FwOffsetReq):
    return _file_request(dtb_text, req.path, req.offset)


@app.post("/api/fw/strings")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
def fw_strings(req: FwStringsReq):
    return _file_request(firmware_strings, req.path, req.offset, req.size, req.min_len, req.max)


def _rootfs_directory(value):
    from .runtime_paths import rootfs_path
    try:
        path = rootfs_path(value).resolve()
        if not path.exists():
            raise HTTPException(404, "目录不存在")
        if not path.is_dir():
            raise HTTPException(400, "请选择已解包的根文件系统目录")
        return str(path)
    except (ValueError, OSError, RuntimeError) as exc:
        raise HTTPException(400, "无效的根文件系统目录") from exc


@app.post("/api/fw/health")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
def fw_health(req: FwScanReq):
    return _guard(analyze_rootfs, _rootfs_directory(req.path), req.reveal)


@app.post("/api/fw/diff")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
def fw_diff(req: FwDiffReq):
    return _guard(diff_rootfs, _rootfs_directory(req.path_a), _rootfs_directory(req.path_b), req.max_items)


@app.get("/api/static/status")
def static_status():
    job = static.job_status()
    return {"job": job, "meta": static.meta}


@app.get("/api/static/meta")
def static_meta():
    if not static.meta:
        raise HTTPException(status_code=404, detail="尚未打开文件")
    return static.meta


def _safe_drop_name(name):
    name = os.path.basename(str(name or "").replace("\\", "/")).strip()
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(". ")
    return (name or "drop.bin")[:180]


def _prune_drops(keep=20, max_older_bytes=512 * 1024 * 1024):
    """限制应用数据目录 drops 的文件数与历史累计体积（始终保留最新上传的第 1 个文件）。"""
    try:
        now = time.time()
        files = []
        for p in DROP_DIR.iterdir():
            if not p.is_file():
                continue
            if p.name.endswith(".part"):
                # A process crash can leave a partial upload behind. Never
                # count it toward the budget, and reclaim only old parts so a
                # currently active upload is not disturbed.
                try:
                    if now - p.stat().st_mtime > 3600:
                        p.unlink()
                except OSError:
                    pass
                continue
            files.append(p)
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        older_bytes = 0
        for idx, p in enumerate(files):
            if idx == 0:
                continue
            try:
                sz = p.stat().st_size
            except OSError:
                sz = 0
            older_bytes += sz
            if idx >= keep or older_bytes > max_older_bytes:
                try:
                    p.unlink()
                except OSError:
                    pass
    except OSError:
        pass


def _drop_bytes():
    total = 0
    try:
        for p in DROP_DIR.iterdir():
            if p.is_file() and not p.name.endswith(".part"):
                try:
                    total += int(p.stat().st_size)
                except OSError:
                    pass
    except OSError:
        pass
    return total


@app.post("/api/upload")
async def upload_drop(request: Request, name: str = ""):
    if not name:
        name = request.headers.get("x-file-name", "")
    fname = _safe_drop_name(name)
    content_length = request.headers.get("content-length")
    try:
        declared = int(content_length) if content_length else 0
    except ValueError:
        declared = 0
    if declared > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="文件超过 16GB 上限")
    DROP_DIR.mkdir(parents=True, exist_ok=True)
    # Reserve a destination and the declared size briefly. The body itself is
    # streamed without holding the global lock so a slow client cannot block
    # unrelated uploads. Each chunk reserves its bytes before writing, which
    # keeps the shared budget safe even when several uploads run concurrently.
    async with _UPLOAD_LOCK:
        _prune_drops()
        existing = _drop_bytes()
        active_reserved = sum(
            max(int(v.get("actual", 0)), int(v.get("reservation", 0)))
            for v in _UPLOAD_ACTIVE.values()
        )
        if declared and existing + active_reserved + declared > MAX_UPLOAD_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="上传目录总容量超过限制，请先释放旧文件")
        stamp = time.strftime("%Y%m%d-%H%M%S")
        dest = DROP_DIR / f"{stamp}_{fname}"
        n = 1
        while dest.exists() or dest.with_name(dest.name + ".part").exists():
            dest = DROP_DIR / f"{stamp}-{n}_{fname}"
            n += 1
        part = dest.with_name(dest.name + ".part")
        _UPLOAD_ACTIVE[str(part)] = {"actual": 0, "reservation": declared}

    size = 0
    try:
        def _active_reserved_with(current_path, current_size):
            total = 0
            for key, value in _UPLOAD_ACTIVE.items():
                if key == current_path:
                    actual = current_size
                else:
                    actual = int(value.get("actual", 0))
                total += max(actual, int(value.get("reservation", 0)))
            return total

        async def _stream_to_part():
            nonlocal size
            with open(part, "xb") as out:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    next_size = size + len(chunk)
                    if next_size > MAX_UPLOAD_BYTES:
                        raise HTTPException(status_code=413, detail="上传文件或目录总容量超过限制")
                    async with _UPLOAD_LOCK:
                        existing_now = _drop_bytes()
                        active_now = _active_reserved_with(str(part), next_size)
                        if existing_now + active_now > MAX_UPLOAD_TOTAL_BYTES:
                            raise HTTPException(status_code=413, detail="上传文件或目录总容量超过限制")
                        state = _UPLOAD_ACTIVE.get(str(part))
                        if state is None:
                            raise HTTPException(status_code=409, detail="上传状态已失效")
                        state["actual"] = next_size
                    out.write(chunk)
                    size = next_size
            if size == 0:
                raise HTTPException(status_code=400, detail="收到空文件")

        await asyncio.wait_for(_stream_to_part(), timeout=MAX_UPLOAD_SECONDS)
        async with _UPLOAD_LOCK:
            state = _UPLOAD_ACTIVE.get(str(part))
            if state is None or int(state.get("actual", 0)) != size:
                raise HTTPException(status_code=409, detail="上传状态已失效")
            os.replace(part, dest)
            _UPLOAD_ACTIVE.pop(str(part), None)
            _prune_drops()
    except asyncio.CancelledError:
        async with _UPLOAD_LOCK:
            _UPLOAD_ACTIVE.pop(str(part), None)
        try:
            part.unlink()
        except OSError:
            pass
        raise
    except asyncio.TimeoutError:
        async with _UPLOAD_LOCK:
            _UPLOAD_ACTIVE.pop(str(part), None)
        try:
            part.unlink()
        except OSError:
            pass
        raise HTTPException(status_code=408, detail="上传超时")
    except HTTPException:
        async with _UPLOAD_LOCK:
            _UPLOAD_ACTIVE.pop(str(part), None)
        try:
            part.unlink()
        except OSError:
            pass
        raise
    except Exception as e:
        async with _UPLOAD_LOCK:
            _UPLOAD_ACTIVE.pop(str(part), None)
        try:
            part.unlink()
        except OSError:
            pass
        raise HTTPException(status_code=500, detail=f"写入失败: {e}")
    hint = ""
    try:
        probe = modelfmt.probe(str(dest))
        if probe.get("model"):
            hint = probe.get("format", "")
    except Exception:
        pass
    return {"path": str(dest), "name": fname, "size": size, "hint": hint}


# ----------------------------- model -----------------------------

_model_cache = {}


def _canonical_path(value):
    """Normalize a user-supplied local path once at the API boundary."""
    raw = str(value or "").strip().strip('"')
    if not raw:
        return ""
    if len(raw) > 4096 or any(ord(ch) < 32 for ch in raw):
        return ""
    try:
        return str(Path(raw).expanduser().resolve())
    except (OSError, ValueError, TypeError):
        try:
            return os.path.abspath(str(Path(raw).expanduser()))
        except (OSError, ValueError, TypeError):
            return ""


def _require_file(path):
    p = _canonical_path(path)
    if not p or not os.path.isfile(p):
        raise HTTPException(status_code=404, detail=f"文件不存在: {p}")
    return p


def _model_cache_put(sid, path, key, data):
    slot = (sid, path)
    _model_cache.pop(slot, None)
    while len(_model_cache) >= 4:
        _model_cache.pop(next(iter(_model_cache)), None)
    _model_cache[slot] = (key, data)


@app.post("/api/model/open")
@_heavy_gate(_MODEL_HEAVY_GATE, "已有模型分析任务正在运行，请稍候")
def model_open(req: ModelOpenReq):
    p = _require_file(req.path)
    st = os.stat(p)
    if st.st_size > MAX_MODEL_OPEN_BYTES:
        raise HTTPException(status_code=413, detail="模型文件超过 2 GiB 分析上限")
    sid = session_state.current_session_id()
    key = session_state.scoped_cache_key(p, session_id=sid)
    with _popup_scoped_task(req.popup_task, "model_open", workspace="model", target_path=p) as cancel:
        hit = _model_cache.get((sid, p))
        if hit and hit[0] == key:
            data = hit[1]
        else:
            try:
                if parse_worker.isolated_enabled():
                    data = parse_worker.run_isolated("model_analyze", {"path": p})
                else:
                    data = modelfmt.analyze(p, cancel=cancel)
            except InterruptedError:
                raise
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"模型解析失败: {e}")
            if cancel is not None and cancel.is_set():
                raise InterruptedError("小窗任务已取消")
            _model_cache_put(sid, p, key, data)
        # 仅主窗口或尚无主窗口模型时同步给分析助手，避免独立模型小窗覆盖主窗口上下文
        if not req.popup_task or getattr(agent, "_model_data", None) is None:
            agent._model_data = data
        return data


def _current_model_path() -> str:
    sid = session_state.current_session_id()
    try:
        for (slot_sid, p) in reversed(list(_model_cache.keys())):
            if slot_sid == sid:
                return str(p)
        for (_slot_sid, p) in reversed(list(_model_cache.keys())):
            return str(p)
    except Exception:
        pass
    mdata = getattr(agent, "_model_data", None)
    if isinstance(mdata, dict) and mdata.get("path"):
        return str(mdata["path"])
    return ""


@app.post("/api/model/close")
def model_close():
    # Close is the cancellation path for a local runner.  It must be able to
    # run before attempting to acquire the same heavy gate held by /run.
    _model_runner_stop()
    deadline = time.monotonic() + _MODEL_CLOSE_GATE_WAIT
    while not _MODEL_HEAVY_GATE.acquire(blocking=False):
        if time.monotonic() >= deadline:
            raise HTTPException(status_code=429, detail="已有模型任务正在运行，请稍候")
        time.sleep(0.02)
    try:
        return _guard(_model_close_impl)
    finally:
        _MODEL_HEAVY_GATE.release()


def _model_close_impl():
    had = bool(_model_cache or getattr(agent, "_model_data", None))
    _model_cache.clear()
    agent.forget_model()
    _clear_pipeline_cache()
    if had:
        lifecycle.trim_process_memory()
    return {"closed": True}


@app.post("/api/model/stop")
def model_stop():
    """Stop only the active local model runner, without the heavy gate."""
    return _model_runner_stop()


@app.get("/api/model/probe")
@_heavy_gate(_MODEL_HEAVY_GATE, "已有模型分析任务正在运行，请稍候")
def model_probe(path: str = ""):
    p = _require_file(path)
    try:
        return modelfmt.probe(p)
    except FileNotFoundError as exc:
        raise HTTPException(404, "文件不存在") from exc
    except (OSError, ValueError) as exc:
        raise HTTPException(400, str(exc)) from exc


def _resolve_popup_task_param(popup_task, header_task):
    if isinstance(popup_task, str) and popup_task.strip():
        return popup_task.strip()
    if isinstance(header_task, str) and header_task.strip():
        return header_task.strip()
    return None


@app.get("/api/model/hex")
def model_hex(path: str = "", offset: int = 0, size: int = 512,
              popup_task: Optional[str] = None,
              x_takeapart_popup_task: Optional[str] = Header(None)):
    p = _require_file(path)
    if not 0 <= offset <= 0x7fffffffffffffff:
        raise HTTPException(400, "偏移超出范围")
    pt = _resolve_popup_task_param(popup_task, x_takeapart_popup_task)
    with _popup_scoped_task(pt, "model_hex", workspace="model", target_path=p, require_owner=False) as cancel:
        try:
            return modelfmt.read_hex(p, offset, size, cancel=cancel)
        except InterruptedError:
            raise
        except FileNotFoundError as exc:
            raise HTTPException(404, "文件不存在") from exc
        except (OSError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc


@app.get("/api/model/strings")
@_heavy_gate(_MODEL_HEAVY_GATE, "已有模型分析任务正在运行，请稍候")
def model_strings(path: str = "", max_bytes: int = 8 * 1024 * 1024, limit: int = 3000,
                  popup_task: Optional[str] = None,
                  x_takeapart_popup_task: Optional[str] = Header(None)):
    p = _require_file(path)
    pt = _resolve_popup_task_param(popup_task, x_takeapart_popup_task)
    with _popup_scoped_task(pt, "model_strings", workspace="model", target_path=p, require_owner=False) as cancel:
        try:
            return modelfmt.extract_strings(p, max_bytes, limit, cancel=cancel)
        except InterruptedError:
            raise
        except FileNotFoundError as exc:
            raise HTTPException(404, "文件不存在") from exc
        except (OSError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc


def _model_out_path(src, out_path):
    out = (out_path or "").strip().strip('"')
    if not out:
        raise HTTPException(status_code=400, detail="缺少输出路径")
    if len(out) > 4096 or any(ord(ch) < 32 for ch in out):
        raise HTTPException(status_code=400, detail="输出路径无效")
    if os.path.normcase(os.path.abspath(out)) == os.path.normcase(os.path.abspath(src)):
        raise HTTPException(status_code=400, detail="输出路径不能与原文件相同（原文件必须保留）")
    src_real = os.path.realpath(src)
    out_real = os.path.realpath(out)
    src_parent = os.path.dirname(src_real)
    allowed = [src_parent, str((DATA / "models").resolve())]
    def _under(root):
        try:
            return os.path.commonpath([out_real, root]) == root
        except ValueError:
            return False
    if not any(_under(root) for root in allowed):
        raise HTTPException(status_code=400, detail="模型输出路径必须位于原文件目录或应用数据目录 models 内")
    if os.path.lexists(out):
        raise HTTPException(status_code=409, detail="输出文件已存在，请换一个新文件名，避免覆盖原文件")
    parent = os.path.dirname(out_real)
    if parent and not os.path.isdir(parent):
        try:
            os.makedirs(parent, exist_ok=True)
        except OSError as e:
            raise HTTPException(status_code=400, detail=f"无法创建输出目录: {e}")
    return out


def _static_save_path(value):
    text = str(value or "").strip().strip('"')
    root = (DATA / "db").resolve()
    if not text:
        src = str((static.meta or {}).get("path") or static.file_path or "program")
        text = f"{Path(src).stem}.gzf"
    try:
        out = Path(text).expanduser()
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="静态分析数据库输出路径无效") from exc
    if not out.is_absolute():
        out = root / out
    try:
        resolved = out.resolve()
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="静态分析数据库输出路径无法解析") from exc
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="静态分析数据库只能保存到应用数据目录 db") from exc
    if resolved.suffix.lower() != ".gzf":
        raise HTTPException(status_code=400, detail="静态分析数据库必须使用 .gzf 扩展名")
    return str(resolved)


def _model_edit_maps(req):
    fields = ("meta", "meta_delete", "tensor_rename", "tensor_delete")
    if any(len(getattr(req, name) or []) > MAX_MODEL_EDIT_ITEMS for name in fields):
        raise HTTPException(status_code=413, detail=f"模型编辑条目超过 {MAX_MODEL_EDIT_ITEMS} 项上限")
    total = 0
    for name in fields:
        for item in getattr(req, name) or []:
            try:
                total += len(json.dumps(item, ensure_ascii=False))
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="模型编辑项包含不可序列化数据")
            if total > MAX_MODEL_EDIT_TEXT_BYTES:
                raise HTTPException(status_code=413, detail="模型编辑文本总量超过 2 MiB 上限")
    meta = {}
    for item in req.meta or []:
        if not isinstance(item, dict) or "key" not in item:
            raise HTTPException(status_code=400, detail="元数据编辑项格式异常")
        meta[str(item["key"])] = item.get("value")
    meta_delete = [str(k) for k in (req.meta_delete or [])]
    rename = {}
    for item in req.tensor_rename or []:
        if not isinstance(item, dict) or not item.get("old") or not item.get("new"):
            raise HTTPException(status_code=400, detail="张量改名项格式异常")
        rename[str(item["old"])] = str(item["new"])
    tensor_delete = [str(n) for n in (req.tensor_delete or [])]
    return meta, meta_delete, rename, tensor_delete


@app.post("/api/model/edit")
@_heavy_gate(_MODEL_HEAVY_GATE, "已有模型编辑任务正在运行，请稍候")
def model_edit(req: ModelEditReq):
    src = _require_file(req.path)
    if os.path.getsize(src) > MAX_MODEL_OPEN_BYTES:
        raise HTTPException(status_code=413, detail="模型文件超过 2 GiB 编辑上限")
    out = _model_out_path(src, req.out_path)
    meta, meta_delete, rename, tensor_delete = _model_edit_maps(req)
    with _popup_scoped_task(req.popup_task, "model_edit", workspace="model", target_path=src) as cancel:
        fmt = modelfmt.probe(src).get("format", "")
        if cancel is not None and cancel.is_set():
            raise InterruptedError("小窗任务已取消")
        try:
            if fmt == "gguf":
                stats = modelfmt.rewrite_gguf(src, out, meta, meta_delete, rename, tensor_delete)
            elif fmt == "safetensors":
                stats = modelfmt.rewrite_safetensors(src, out, meta, meta_delete, rename, tensor_delete)
            else:
                raise HTTPException(status_code=400,
                                    detail="该格式暂不支持结构化编辑（可用字节补丁另存）")
            if cancel is not None and cancel.is_set():
                raise InterruptedError("小窗任务已取消")
        except HTTPException:
            raise
        except InterruptedError:
            try:
                os.remove(out)
            except OSError:
                pass
            raise
        except Exception as e:
            try:
                os.remove(out)
            except OSError:
                pass
            raise HTTPException(status_code=400, detail=f"编辑失败: {e}")
        _model_cache.clear()
        if not req.popup_task:
            agent.forget_model()
        report = modelfmt.selftest(out, src, cancel=cancel)
        return {"ok": True, "out_path": out, "stats": stats, "selftest": report}


@app.post("/api/model/patch")
@_heavy_gate(_MODEL_HEAVY_GATE, "已有模型编辑任务正在运行，请稍候")
def model_patch(req: ModelPatchReq):
    if len(req.patches or []) > MAX_MODEL_PATCHES:
        raise HTTPException(status_code=413, detail=f"补丁条目超过 {MAX_MODEL_PATCHES} 项上限")
    total_hex = 0
    for item in req.patches or []:
        if not isinstance(item, dict):
            raise HTTPException(status_code=400, detail="补丁项格式异常")
        raw_hex = str(item.get("hex") or "")
        if len(raw_hex) > MAX_MODEL_PATCH_BYTES * 2 + 64:
            raise HTTPException(status_code=413, detail="单条补丁超过 16 MiB 上限")
        total_hex += len(re.sub(r"\s+", "", raw_hex.removeprefix("0x")))
        if total_hex > MAX_MODEL_PATCH_BYTES * 2:
            raise HTTPException(status_code=413, detail="补丁总字节数超过 16 MiB 上限")
    src = _require_file(req.path)
    if os.path.getsize(src) > MAX_MODEL_OPEN_BYTES:
        raise HTTPException(status_code=413, detail="模型文件超过 2 GiB 编辑上限")
    out = _model_out_path(src, req.out_path)
    with _popup_scoped_task(req.popup_task, "model_patch", workspace="model", target_path=src) as cancel:
        if cancel is not None and cancel.is_set():
            raise InterruptedError("小窗任务已取消")
        try:
            stats = modelfmt.byte_patch(src, out, req.patches)
            if cancel is not None and cancel.is_set():
                raise InterruptedError("小窗任务已取消")
        except InterruptedError:
            try:
                os.remove(out)
            except OSError:
                pass
            raise
        except Exception as e:
            try:
                os.remove(out)
            except OSError:
                pass
            raise HTTPException(status_code=400, detail=f"补丁失败: {e}")
        _model_cache.clear()
        if not req.popup_task:
            agent.forget_model()
        report = modelfmt.selftest(out, src, cancel=cancel)
        return {"ok": True, "out_path": out, "stats": stats, "selftest": report}


@app.post("/api/model/selftest")
@_heavy_gate(_MODEL_HEAVY_GATE, "已有模型自检任务正在运行，请稍候")
def model_selftest(req: ModelSelfTestReq):
    src = _require_file(req.path)
    ref = (req.ref or "").strip()
    # Apply the same canonical path and regular-file checks to the optional
    # reference model as to the primary model.  The previous raw
    # ``os.path.isfile`` check made quoted/``~`` paths fail inconsistently.
    if ref:
        ref = _require_file(ref)
    with _popup_scoped_task(req.popup_task, "model_selftest", workspace="model", target_path=src, require_owner=False) as cancel:
        try:
            return modelfmt.selftest(src, ref or None, cancel=cancel)
        except InterruptedError:
            raise
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"自检失败: {e}")


# ---------------- 试跑（默认关闭；需本机运行器） ----------------

MODEL_TEST_PATH = DATA / "model_test.json"
_MODEL_TEST_DEFAULTS = {"enabled": False, "command": "", "threads": 4,
                        "ctx": 512, "max_tokens": 64, "timeout": 120}


def _bounded_model_test_int(value, default, minimum, maximum):
    """Normalize hand-edited model runner integers before they reach a worker."""
    # ``bool`` is an ``int`` subclass, but accepting true/false here makes a
    # malformed JSON file silently turn a timeout into five seconds.
    if type(value) is not int:
        return int(default)
    return max(int(minimum), min(int(value), int(maximum)))


def _load_model_test():
    cfg = dict(_MODEL_TEST_DEFAULTS)
    try:
        raw = json.loads(MODEL_TEST_PATH.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            enabled = raw.get("enabled")
            if type(enabled) is bool:
                cfg["enabled"] = enabled
            command = raw.get("command")
            if isinstance(command, str):
                # Keep /api/model/runtimes and command parsing bounded even if
                # a user or a crashed editor left an oversized JSON value.
                cfg["command"] = command.strip()[:4000]
            cfg["threads"] = _bounded_model_test_int(raw.get("threads"), 4, 1, 64)
            cfg["ctx"] = _bounded_model_test_int(raw.get("ctx"), 512, 64, 131072)
            cfg["max_tokens"] = _bounded_model_test_int(raw.get("max_tokens"), 64, 1, 4096)
            cfg["timeout"] = _bounded_model_test_int(raw.get("timeout"), 120, 5, 600)
    except Exception:
        pass
    return cfg


def _save_model_test(cfg):
    MODEL_TEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = MODEL_TEST_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, MODEL_TEST_PATH)


def _detect_runners():
    found = {}
    for name, exe in (("llama_cli", "llama-cli"), ("llama_server", "llama-server"),
                      ("main", "main"), ("ollama", "ollama")):
        p = shutil.which(exe) or shutil.which(exe + ".exe")
        if p and os.path.isfile(p):
            found[name] = p
    bases = [BASE / "vendor" / "llama.cpp" / "bin"]
    env_bin = os.environ.get("LLAMA_CPP_BIN", "").strip()
    if env_bin:
        bases.append(Path(_resolve_rel(env_bin)))
    for base in bases:
        if not base.is_dir():
            continue
        for exe in ("llama-cli.exe", "llama-server.exe", "main.exe"):
            p = base / exe
            if p.is_file():
                key = exe.split(".")[0].replace("-", "_")
                found.setdefault(key, str(p))
    return found


def _split_cmd(cmd):
    tokens, cur, in_quote, has = [], [], False, False
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if ch == '"':
            if in_quote and i + 1 < len(cmd) and cmd[i + 1] == '"':
                cur.append('"')
                i += 2
                continue
            in_quote = not in_quote
            has = True
        elif ch in " \t" and not in_quote:
            if cur or has:
                tokens.append("".join(cur))
                cur, has = [], False
        else:
            cur.append(ch)
        i += 1
    if in_quote:
        raise HTTPException(status_code=400, detail="运行器命令引号不闭合")
    if cur or has:
        tokens.append("".join(cur))
    return tokens


def _expand_runner(cfg, model, prompt, inp):
    template = (cfg.get("command") or "").strip()
    if not template:
        raise HTTPException(status_code=400, detail="未配置运行器命令")
    if "{model}" not in template:
        raise HTTPException(status_code=400, detail="运行器命令缺少 {model} 占位符")
    tokens = _split_cmd(template)
    repl = {
        "{model}": model, "{prompt}": prompt or "", "{input}": inp or "",
        "{max_tokens}": str(cfg.get("max_tokens", 64)),
        "{ctx}": str(cfg.get("ctx", 512)),
        "{threads}": str(cfg.get("threads", 4)),
    }
    argv = []
    for t in tokens:
        for k, v in repl.items():
            t = t.replace(k, v)
        argv.append(t)
    if os.name == "nt" and argv and "/" in argv[0]:
        # cmd.exe 等程序无法解析正斜杠形式的自身路径
        argv[0] = argv[0].replace("/", "\\")
    return argv


# The model test is a one-shot local CLI operation.  Server-style runners can
# open a listener and Ollama may pull a missing model from the network, which
# contradicts the offline/local-only contract of this application.  Detection
# may still report those binaries so the UI can explain why they are rejected.
_SAFE_MODEL_RUNNERS = {"llama-cli.exe", "main.exe", "llama-cli", "main"}
_RUNNER_MAX_ARGS = 64
_RUNNER_MAX_ARG_CHARS = 4096
_RUNNER_MAX_OUTPUT = 200 * 1024
_RUNNER_DENY_OPTIONS = (
    "--server", "--host", "--port", "--listen", "--endpoint", "--proxy",
    "--plugin", "--grammar-file", "--lora", "--lora-init-with-cpu",
    "--adapter", "--model-url", "--prompt-file", "--download", "--http",
    "--socket", "--rpc", "--api-key", "--auth", "--cert", "--key",
    "--hf-repo", "--hf-file", "--mmproj", "--image", "--audio",
    "--control-vector", "--vocab", "--chat-template-file", "--lookup",
)


def _runner_executable(argv):
    if not argv:
        raise HTTPException(status_code=400, detail="运行器命令为空")
    raw = str(argv[0] or "").strip()
    resolved = shutil.which(raw) if not os.path.dirname(raw) else raw
    if not resolved or not os.path.isfile(resolved):
        raise HTTPException(status_code=400, detail=f"找不到运行器: {raw}")
    path = Path(resolved).resolve()
    if path.name.lower() not in _SAFE_MODEL_RUNNERS:
        raise HTTPException(status_code=403,
                            detail="只允许本地一次性 llama.cpp CLI 运行器，已拒绝服务型、联网型或任意脚本")
    vendor_root = (BASE / "vendor" / "llama.cpp" / "bin").resolve()
    detected = {Path(x).resolve() for x in _detect_runners().values() if x}
    if path not in detected and not (path == vendor_root / path.name):
        raise HTTPException(status_code=403, detail="运行器不在已探测的可信路径中")
    return str(path)


def _validate_runner_argv(argv):
    if len(argv) > _RUNNER_MAX_ARGS:
        raise HTTPException(status_code=400, detail="运行器参数过多")
    runner_name = os.path.basename(str(argv[0] or "")).lower() if argv else ""
    if runner_name not in _SAFE_MODEL_RUNNERS:
        raise HTTPException(status_code=403,
                            detail="只允许本地一次性 llama.cpp CLI 运行器")
    if runner_name == "ollama.exe" or runner_name == "ollama":
        if len(argv) < 2 or str(argv[1]).strip().lower() != "run":
            raise HTTPException(status_code=403,
                                detail="Ollama 试跑只允许 run 子命令，已拒绝下载或服务管理操作")
    for arg in argv:
        value = str(arg or "")
        if len(value) > _RUNNER_MAX_ARG_CHARS:
            raise HTTPException(status_code=400, detail="运行器单个参数过长")
        low = value.strip().lower()
        if low.startswith(_RUNNER_DENY_OPTIONS):
            raise HTTPException(status_code=403,
                                detail="运行器参数包含网络、插件或外部加载选项，已拒绝")


def _runner_public_argv(argv):
    """Return option names without exposing model paths or prompt contents."""
    out = []
    for i, value in enumerate(argv):
        value = str(value or "")
        if i == 0:
            out.append(os.path.basename(value))
        elif value.startswith("-"):
            out.append(value.split("=", 1)[0][:160])
        else:
            out.append("<arg>")
    return out


def _runner_input_path(src, inp):
    if not inp:
        return ""
    try:
        p = Path(inp).expanduser().resolve()
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="输入文件路径无效") from exc
    if not p.is_file():
        raise HTTPException(status_code=404, detail=f"输入文件不存在: {inp}")
    try:
        src_root = Path(src).expanduser().resolve().parent
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="模型路径无效") from exc
    data_root = DATA.resolve()
    try:
        p.relative_to(src_root)
        return str(p)
    except ValueError:
        try:
            p.relative_to(data_root)
            return str(p)
        except ValueError:
            raise HTTPException(status_code=403,
                                detail="试跑输入必须与模型同目录或位于应用数据目录下")


@app.get("/api/model/runtimes")
def model_runtimes():
    return {"cfg": _load_model_test(), "detected": _detect_runners()}


@app.post("/api/model/testcfg")
def model_testcfg(req: ModelTestCfgReq):
    cfg = {
        "enabled": bool(req.enabled),
        "command": (req.command or "").strip()[:4000],
        "threads": max(1, min(int(req.threads or 4), 64)),
        "ctx": max(64, min(int(req.ctx or 512), 131072)),
        "max_tokens": max(1, min(int(req.max_tokens or 64), 4096)),
        # A one-shot local test should not be able to reserve a worker for an
        # hour through a hand-edited config file or API request.
        "timeout": max(5, min(int(req.timeout or 120), 600)),
    }
    try:
        _save_model_test(cfg)
    except OSError as e:
        raise HTTPException(status_code=500, detail=f"保存试跑配置失败: {e}")
    return cfg


@app.post("/api/model/run")
@_heavy_gate(_MODEL_HEAVY_GATE, "已有模型任务正在运行，请稍候")
def model_run(req: ModelRunReq):
    if not _MODEL_RUN_LOCK.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="已有模型试跑任务正在运行，请稍候")
    try:
        token, cancel, _ = _model_runner_begin(req.popup_task)
        try:
            return _model_run_impl(req, token=token, cancel=cancel)
        finally:
            _model_runner_finish(token)
    finally:
        _MODEL_RUN_LOCK.release()


def _model_run_impl(req: ModelRunReq, *, token=None, cancel=None):
    _model_runner_cancelled(cancel)
    src = _require_file(req.path)
    # Hard-refuse executing Pickle / PyTorch checkpoints or non-GGUF weights on
    # the local runner; untrusted pickle files must stay strictly on the static
    # bytecode audit path (SafeTensors preferred).
    try:
        probe_info = modelfmt.probe(src)
    except Exception:
        probe_info = {}
    probed_fmt = str((probe_info or {}).get("format") or "").lower()
    if probed_fmt in ("pickle", "torch_zip"):
        raise HTTPException(
            status_code=403,
            detail="已拒绝运行 Pickle / PyTorch 检查点：反序列化可执行任意代码，仅允许静态字节码审计，请优先使用 SafeTensors 或 GGUF",
        )
    if probed_fmt and probed_fmt not in ("gguf", "ggml", "unknown"):
        raise HTTPException(
            status_code=403,
            detail=f"当前一次性本地试跑仅允许 GGUF/GGML 模型，已拒绝 {probed_fmt} 格式（不可信载荷请走静态审计）",
        )
    cfg = _load_model_test()
    if not cfg.get("enabled"):
        raise HTTPException(status_code=409, detail="试跑功能未启用（默认关闭，请在模型分析 → 试跑中打开）")
    prompt = (req.prompt or "")[:20000]
    inp = _runner_input_path(src, (req.input or "").strip().strip('"'))
    src = str(Path(src).expanduser().resolve())
    argv = _expand_runner(cfg, src, prompt, inp)
    exe = _runner_executable(argv)
    argv[0] = exe
    _validate_runner_argv(argv)
    run_timeout = max(5, min(int(cfg.get("timeout", 120) or 120), 600))
    t0 = time.monotonic()
    creation = (0x08000000 | 0x00000200) if os.name == "nt" else 0
    safe_env = {}
    for key in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA"):
        if os.environ.get(key):
            safe_env[key] = os.environ[key]
    exe_dir = str(Path(exe).parent)
    # Do not inherit a user-controlled PATH into the model runner. The
    # executable and its adjacent DLLs are enough for the supported runners.
    safe_env["PATH"] = exe_dir
    _model_runner_cancelled(cancel)
    try:
        with tempfile.TemporaryDirectory(prefix="takeapart_runner_", dir=str(DATA)) as run_dir:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    cwd=run_dir, env=safe_env,
                                    creationflags=creation,
                                    start_new_session=(os.name != "nt"))
            if not _model_runner_set_process(token, proc):
                lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
                raise HTTPException(status_code=409, detail="模型试跑已取消")
            lifecycle.track(proc)
            output = bytearray()
            output_truncated = [False]

            def drain_output():
                try:
                    while proc.stdout is not None:
                        chunk = proc.stdout.read(64 * 1024)
                        if not chunk:
                            break
                        room = _RUNNER_MAX_OUTPUT - len(output)
                        if room > 0:
                            output.extend(chunk[:room])
                        if len(chunk) > max(0, room):
                            output_truncated[0] = True
                except (OSError, ValueError):
                    pass

            reader = threading.Thread(target=drain_output, name="model-runner-output", daemon=True)
            reader.start()
            try:
                try:
                    proc.wait(timeout=run_timeout)
                except subprocess.TimeoutExpired:
                    lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
                    raise HTTPException(status_code=504,
                                        detail=f"运行超时（{run_timeout}s），已终止运行器")
            finally:
                try:
                    reader.join(timeout=2.0)
                finally:
                    if proc.stdout is not None:
                        try:
                            proc.stdout.close()
                        except OSError:
                            pass
                    # If a force kill was denied or timed out, keep ownership
                    # in the lifecycle registry so shutdown/resource telemetry
                    # can retry instead of silently orphaning the runner.
                    try:
                        still_alive = proc.poll() is None
                    except Exception:
                        still_alive = False
                    if still_alive:
                        lifecycle.track(proc)
                    else:
                        lifecycle.untrack(proc)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"运行器启动失败: {e}")
    text = bytes(output).decode("utf-8", "replace")
    if output_truncated[0]:
        text += "\n…[运行器输出已截断]"
    return {"ok": proc.returncode == 0, "code": proc.returncode,
            "elapsed": round(time.monotonic() - t0, 2),
            "runner": os.path.basename(argv[0]),
            "argv": _runner_public_argv(argv),
            "output": text}


@app.post("/api/static/close")
def static_close():
    try:
        # 直接结束 Ghidra worker（即使正在分析大文件也能立即中断）：
        # JVM 堆与原生元空间一旦提交不会很快归还系统，整棵 worker 退出可立即释放数百 MB~数 GB 内存。
        static.cancel_and_close(timeout=1.5)
    except Exception:
        static.force_kill()
    finally:
        try:
            dbg_decomp.shutdown()
        except Exception:
            pass
        agent.forget_static()
        _clear_pipeline_cache()
        _reset_delta()
        lifecycle.trim_process_memory()
    return {"closed": True}


@app.get("/api/static/mmio")
def static_mmio(family: str = ""):
    if not static.meta:
        raise HTTPException(status_code=400, detail="尚未打开静态分析目标")
    with _hwmap_lock:
        hdata = _hwmap_state["data"]
    board_pins = _collect_board_pins(hdata)
    res = _guard(static.call, "mmio", {"family": family, "board_pins": board_pins})
    if isinstance(res, dict):
        res["hwmap_open"] = bool(hdata)
        res["hwmap_title"] = (hdata.get("title") or hdata.get("name") or "") if hdata else ""
    return res


class HwMapLoadReq(BaseModel):
    path: str
    offset: int = 0
    apply_static: bool = True


class HwMapCorrelateReq(BaseModel):
    path_a: str = ""
    path_b: str = ""
    offset_a: int = 0
    offset_b: int = 0


@app.post("/api/hwmap/load")
def hwmap_load(req: HwMapLoadReq):
    src = _require_file(req.path)
    try:
        return _hwmap_load_and_apply(src, offset=int(req.offset or 0), apply_static=bool(req.apply_static))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"加载设备树/SVD 失败: {e}")


@app.post("/api/hwmap/correlate")
def hwmap_correlate(req: HwMapCorrelateReq):
    """Read-only SVD <-> DTB/DTSI physical base-address cross-check."""
    if req.path_a.strip() or req.path_b.strip():
        if not (req.path_a.strip() and req.path_b.strip()):
            raise HTTPException(status_code=400, detail="请同时提供 SVD 与设备树（.dtb/.dts/.dtsi）两份文件路径")
        src_a = _require_file(req.path_a)
        src_b = _require_file(req.path_b)
        try:
            map_a = svd_dtb.load_hw_map(src_a, offset=int(req.offset_a or 0))
            map_b = svd_dtb.load_hw_map(src_b, offset=int(req.offset_b or 0))
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"加载设备树/SVD 失败: {e}")
        pair = svd_dtb.correlate_svd_dt(map_a, map_b)
        if not pair:
            raise HTTPException(status_code=400, detail="需要一份 CMSIS-SVD (.svd) 与一份设备树 (.dtb/.dts/.dtsi) 才能执行基址核对")
        return pair
    with _hwmap_lock:
        pair = svd_dtb.correlate_svd_dt(_hwmap_state.get("svd_peer"), _hwmap_state.get("dt_peer"))
    if not pair:
        raise HTTPException(status_code=400, detail="尚未同时加载 SVD 与设备树；请传入两份路径，或先后通过 /api/hwmap/load 加载")
    return pair


@app.get("/api/hwmap/state")
def hwmap_state():
    with _hwmap_lock:
        hdata = _hwmap_state["data"]
        if hdata and static.meta and not _hwmap_state["applied_static_path"] and static.hwmap_overlay:
            # 若用户在加载设备树之后才打开静态二进制，open 时已自动挂载，同步标记状态
            _hwmap_state["applied_static_path"] = str((static.meta or {}).get("path") or "")
    return _hwmap_snapshot()


@app.post("/api/hwmap/apply")
def hwmap_apply():
    if not static.meta:
        raise HTTPException(status_code=400, detail="尚未打开静态分析目标；请先打开固件/ELF，或直接加载设备树后打开目标自动注入")
    if static.busy():
        raise HTTPException(status_code=409, detail="静态引擎正在分析，请稍候")
    payload = _sync_hwmap_overlay()
    if not payload:
        raise HTTPException(status_code=400, detail="尚未加载设备树 (.dtb/.dts) 或 SVD (.svd)")
    inject_res = _guard(static.call, "apply_hwmap", payload)
    with _hwmap_lock:
        _hwmap_state["applied_static_path"] = str((static.meta or {}).get("path") or "")
        _hwmap_state["last_apply"] = inject_res
    agent._invalidate_tool_cache()
    return _hwmap_snapshot(inject_res)


@app.post("/api/hwmap/close")
def hwmap_close():
    with _hwmap_lock:
        _hwmap_state["data"] = None
        _hwmap_state["dt_peer"] = None
        _hwmap_state["svd_peer"] = None
        _hwmap_state["applied_static_path"] = ""
        _hwmap_state["last_apply"] = None
        _hwmap_state["corr_cache"] = None
    static.hwmap_overlay = None
    _clear_pipeline_cache()
    agent._invalidate_tool_cache()
    lifecycle.trim_process_memory()
    return {"closed": True}


@app.post("/api/static/save")
def static_save(req: SaveReq):
    if not static.meta:
        raise HTTPException(status_code=404, detail="尚未打开文件")
    if static.busy():
        raise HTTPException(status_code=409, detail="静态引擎正在分析，请稍候")
    return _guard(static.save_db, _static_save_path(req.path))


@app.get("/api/static/functions")
def static_functions(max: int = 60000):
    cap = builtins.max(1, builtins.min(int(max), MAX_STATIC_FUNCTIONS))
    return _guard(static.call, "functions", {"max": cap})


@app.get("/api/static/disasm")
def static_disasm(ea: int, max: int = 3000):
    cap = builtins.max(16, builtins.min(int(max), 12000))
    return _guard(static.call, "disasm", {"ea": _static_ea(ea), "max": cap})


@app.get("/api/static/cfg")
def static_cfg(ea: int, max_bytes: int = 65536):
    """Recover a bounded instruction IR/CFG with TakeApart-owned code.

    Ghidra supplies only the already-open program's byte window.  Decoding,
    block formation and confidence labels happen in ``cfg_core`` so reports
    remain useful when the provider's decompiler output is unavailable.
    """
    if not static.meta:
        raise HTTPException(status_code=400, detail="尚未打开文件")
    # Reject malformed/out-of-range addresses before crossing the provider
    # boundary.  Java/Ghidra expects a signed long-backed address and an
    # arbitrary Python integer could otherwise reach the worker and turn a
    # user typo into a provider exception or a stale CFG response.
    requested_ea = reverse_core.parse_address(ea)
    if requested_ea is None:
        raise HTTPException(status_code=400, detail="入口地址无效")
    cap = builtins.max(16, builtins.min(int(max_bytes), MAX_STATIC_CFG_BYTES))
    dis = _guard(static.call, "disasm", {"ea": ea, "max": 256})
    if dis is None:
        dis = {}
    if not isinstance(dis, dict):
        raise HTTPException(status_code=502, detail="静态引擎返回了无效反汇编响应")
    start = reverse_core.parse_address(dis.get("start"))
    if start is None:
        start = reverse_core.parse_address(ea)
    if start is None:
        raise HTTPException(status_code=400, detail="入口地址无效")
    blob = _guard(static.call, "hex", {"ea": start, "size": cap})
    if blob is None:
        blob = {}
    if not isinstance(blob, dict):
        raise HTTPException(status_code=502, detail="静态引擎返回了无效字节响应")
    raw_hex_value = blob.get("hex")
    if not isinstance(raw_hex_value, str) or not raw_hex_value.strip():
        raise HTTPException(status_code=502, detail="静态引擎未返回字节窗口")
    raw_hex = raw_hex_value.strip()
    if len(raw_hex) % 2 or len(raw_hex) > cap * 2:
        raise HTTPException(status_code=502, detail="静态引擎返回了无效字节窗口")
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise HTTPException(status_code=502, detail="静态引擎返回了非法字节窗口") from exc
    meta = static.meta if isinstance(static.meta, dict) else {}
    # Ghidra reports both ARM and AArch64 as ``ARM`` in ``proc``.  Preserve
    # the pointer width when selecting our independent decoder, while keeping
    # unknown processor names visible so cfg_core can return an explicit
    # unsupported-architecture result instead of silently decoding as x86.
    proc = str(meta.get("proc") or "").strip()
    proc_low = proc.lower()
    try:
        bits = int(meta.get("bits") or 0)
    except (TypeError, ValueError, OverflowError):
        bits = 0
    if proc_low in {"metapc", "x86", "x86-64", "x64", "amd64"}:
        arch = "x86-64" if bits >= 64 or proc_low in {"x86-64", "x64", "amd64"} else "x86"
    elif ("aarch64" in proc_low or "arm64" in proc_low
          or ("arm" in proc_low and (bits >= 64 or ":64:" in proc_low))):
        arch = "arm64"
    elif proc_low.startswith("arm") or "cortex" in proc_low:
        thumb = dis.get("thumb")
        if thumb is None:
            thumb = (start & 1 or "thumb" in proc_low or "v7-m" in proc_low
                     or (reverse_core.parse_address(meta.get("entry")) or 0) & 1)
        arch = "thumb" if thumb else "arm"
    elif proc_low.startswith("superh") and meta.get("endian") in ("big", "little"):
        arch = "sh2eb" if meta["endian"] == "big" else "sh"
    elif proc_low.startswith("mips"):
        arch = ("mips64" if bits == 64 else "mips") + ("el" if proc_low in ("mipsl", "mipsel", "mips64el") or meta.get("endian") == "little" else "")
    elif proc_low.startswith(("ppc", "powerpc")):
        arch = ("ppc64" if bits == 64 else "ppc") + ("le" if meta.get("endian") == "little" else "")
    elif "riscv" in proc_low or proc_low.startswith("rv"):
        arch = "riscv64" if bits >= 64 or "64" in proc_low else "riscv32"
    else:
        arch = proc or ("x86-64" if bits >= 64 else "x86")
    # CFG evidence must survive moving the same target to another directory.
    # Prefer the bounded whole-file identity already used by the pipeline. If
    # the provider path is unavailable, identify the consumed byte window and
    # mark it partial instead of falling back to an absolute path.
    source_identity = ""
    try:
        identity = pipeline._source_identity(meta.get("path") or "")
        if isinstance(identity, dict) and identity.get("digest"):
            source_identity = (f"sha256:{identity['digest']}"
                               f":complete={bool(identity.get('complete'))}"
                               f":size={int(identity.get('size') or 0)}")
    except Exception:
        source_identity = ""
    if not source_identity:
        source_identity = ("cfg-window-sha256:" + hashlib.sha256(raw).hexdigest()
                           + f":start=0x{start:x}:size={len(raw)}:partial")
    graph = cfg_core.analyze_bytes(
        raw, arch=arch, base=start, entry=start,
        source=source_identity, max_bytes=cap,
        max_instructions=12000, max_blocks=4000, max_edges=12000,
    )
    graph["evidence_source"] = source_identity
    graph["function"] = {
        "ea": start,
        "name": str(dis.get("name") or "")[:256],
        "end": reverse_core.parse_address(dis.get("end")),
    }
    graph["provider"] = {"name": "Ghidra bytes", "decoder": "TakeApart cfg_core"}
    return graph


@app.get("/api/static/lookup")
def static_lookup(name: str):
    return _guard(static.call, "lookup", {"name": name})


@app.get("/api/static/decompile")
def static_decompile(ea: int):
    return _guard(static.call, "decompile", {"ea": _static_ea(ea)})


@app.get("/api/static/pseudo")
def static_pseudo(ea: int, max: int = 1200, any: int = 0):
    cap = builtins.max(16, builtins.min(int(max), 12000))
    return _guard(static.call, "pseudo", {"ea": _static_ea(ea), "max": cap, "any": bool(any)})


@app.get("/api/static/xrefs")
def static_xrefs(ea: int, dir: str = "to"):
    if str(dir or "").lower() not in ("to", "from"):
        raise HTTPException(status_code=400, detail="dir 只能是 to 或 from")
    return _guard(static.call, "xrefs", {"ea": _static_ea(ea), "dir": dir})


@app.get("/api/static/strings")
def static_strings(min_len: int = 4, max: int = 20000):
    cap = builtins.max(1, builtins.min(int(max), MAX_STATIC_STRINGS))
    min_cap = builtins.max(1, builtins.min(int(min_len), 256))
    return _guard(static.call, "strings", {"min_len": min_cap, "max": cap})


@app.get("/api/static/imports")
def static_imports():
    return _guard(static.call, "imports", {"max": MAX_STATIC_IMPORTS})


@app.get("/api/static/entries")
def static_entries():
    return _guard(static.call, "entries", {"max": MAX_STATIC_ENTRIES})


@app.get("/api/static/segments")
def static_segments():
    return _guard(static.call, "segments", {"max": MAX_STATIC_SEGMENTS})


@app.get("/api/static/hex")
def static_hex(ea: int, size: int = 512):
    cap = builtins.max(1, builtins.min(int(size), MAX_STATIC_CFG_BYTES))
    return _guard(static.call, "hex", {"ea": _static_ea(ea), "size": cap})


@app.get("/api/static/search")
def static_search(pattern: str, max: int = 200):
    if len(pattern or "") > 8 * 1024 or any(ord(ch) < 32 and ch not in "\t\r\n" for ch in (pattern or "")):
        raise HTTPException(status_code=413, detail="搜索模式过长或包含控制字符")
    return _guard(static.call, "search", {"pattern": pattern, "max": max})


@app.post("/api/static/rename")
def static_rename(req: RenameReq):
    if len(req.name or "") > 256 or any(ord(ch) < 32 for ch in (req.name or "")):
        raise HTTPException(status_code=413, detail="符号名过长或包含控制字符")
    return _guard(static.call, "rename", {"ea": _static_ea(req.ea), "name": req.name})


@app.post("/api/static/comment")
def static_comment(req: CommentReq):
    if len(req.text or "") > 8192 or any(ord(ch) < 9 for ch in (req.text or "")):
        raise HTTPException(status_code=413, detail="注释过长或包含控制字符")
    return _guard(static.call, "comment", {"ea": _static_ea(req.ea), "text": req.text})


@app.get("/api/static/names")
def static_names(max: int = 60000, filter: str = ""):
    cap = builtins.max(1, builtins.min(int(max), MAX_STATIC_FUNCTIONS))
    if len(filter or "") > 256:
        raise HTTPException(status_code=413, detail="名称过滤条件过长")
    return _guard(static.call, "names", {"max": cap, "filter": filter})


@app.get("/api/static/rel")
def static_rel(ea: int):
    return _guard(static.call, "func_rel", {"ea": _static_ea(ea)})


@app.get("/api/static/reverse")
def static_reverse(ea: Optional[int] = None, depth: int = 3,
                   max_nodes: int = 80, max_edges: int = 240):
    """Build a bounded, deterministic function dossier graph from worker facts.

    Ghidra remains the provider of observed function and call-reference facts.
    The graph IDs, limits, roles and serialization are TakeApart-owned logic so
    reports and the assistant can reuse one reviewable reverse-engineering view.
    """
    if not static.meta:
        raise HTTPException(status_code=400, detail="尚未打开文件")
    node_cap = max(1, min(int(max_nodes or 80), 500))
    edge_cap = max(1, min(int(max_edges or 240), 2000))
    depth_cap = max(0, min(int(depth or 3), 8))
    function_cap = min(MAX_STATIC_FUNCTIONS, max(64, node_cap * 8))
    function_reply = _guard(static.call, "functions", {"max": function_cap})
    if not isinstance(function_reply, dict):
        raise HTTPException(status_code=502, detail="静态引擎返回了无效函数列表")
    functions = function_reply.get("functions") or []
    if not isinstance(functions, list):
        raise HTTPException(status_code=502, detail="静态引擎返回了无效函数列表")
    functions = functions[:function_cap]
    by_ea = {}
    for row in functions:
        try:
            addr = reverse_core.parse_address(row.get("ea")) if isinstance(row, dict) else None
        except Exception:
            addr = None
        if addr is not None:
            by_ea[addr] = row
    root = reverse_core.parse_address(ea) if ea is not None else None
    if ea is not None and root is None:
        raise HTTPException(status_code=400, detail="根函数地址无效")
    if root is None:
        root = reverse_core.parse_address((static.meta or {}).get("entry"))
    if root not in by_ea and root is not None:
        for row in functions:
            start = reverse_core.parse_address(row.get("ea")) if isinstance(row, dict) else None
            end = reverse_core.parse_address(row.get("end")) if isinstance(row, dict) else None
            if start is not None and (end is None or start <= root < end):
                root = start
                break
    if root is None and functions:
        root = reverse_core.parse_address(functions[0].get("ea"))
    if root is None:
        return reverse_core.build_function_dossiers([], [], source=(static.meta or {}).get("path") or "")

    queue = [(root, 0)]
    visited = set()
    relations = []
    truncated = False
    deadline = time.monotonic() + 15.0
    while queue and len(visited) < node_cap and time.monotonic() < deadline:
        current, level = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)
        try:
            rel = _guard(static.call, "func_rel", {"ea": current})
        except Exception:
            continue
        if not isinstance(rel, dict):
            continue
        relations.append(rel)
        if level >= depth_cap:
            continue
        callees = rel.get("callees") or []
        if not isinstance(callees, (list, tuple)):
            continue
        for item in callees[:64]:
            endpoint = item.get("ea") if isinstance(item, dict) else item
            addr = reverse_core.parse_address(endpoint)
            if addr is not None and addr not in visited:
                queue.append((addr, level + 1))
        if len(visited) >= node_cap or time.monotonic() >= deadline:
            truncated = bool(queue)
    graph = reverse_core.build_function_dossiers(
        functions, relations, source=(static.meta or {}).get("path") or "",
        max_functions=function_cap, max_edges=edge_cap)
    graph["query"] = {"root_ea": f"0x{root:x}", "depth": depth_cap,
                       "relations_queried": len(relations),
                       "truncated": bool(truncated or graph.get("truncated"))}
    return graph


@app.post("/api/static/patch")
def static_patch(req: PatchReq):
    if not static.meta:
        raise HTTPException(status_code=404, detail="尚未打开文件")
    if static.busy():
        raise HTTPException(status_code=409, detail="静态引擎正在分析，请稍候")
    clean = re.sub(r"[^0-9a-fA-F]", "", req.bytes or "")
    if len(clean) == 0 or len(clean) % 2 or len(clean) // 2 > MAX_STATIC_PATCH_BYTES:
        raise HTTPException(status_code=413, detail="补丁必须是偶数长度十六进制，且不超过 1 MiB")
    return _guard(static.call, "patch", {"ea": _static_ea(req.ea), "bytes": clean, "file": req.file})


@app.post("/api/static/export_c")
def static_export_c(max: int = 2000):
    engine = static
    target = engine.meta
    if not target:
        raise HTTPException(status_code=404, detail="尚未打开文件")
    if engine.busy():
        raise HTTPException(status_code=409, detail="静态分析正在进行，请稍候")
    source_path = str(target.get("path") or "program")

    def check_target():
        # A reopened program can have the same path but a different analysis.
        if (static is not engine or engine.meta is not target or engine.busy()
                or str(target.get("path") or "program") != source_path):
            raise HTTPException(409, "静态目标已变化，已取消导出")

    cap = builtins.max(1, builtins.min(int(max), MAX_STATIC_FUNCTIONS))
    data = _guard(engine.call, "decompile_all", {"max": cap})
    check_target()
    if not isinstance(data, dict):
        raise HTTPException(status_code=502, detail="静态引擎返回了无效反编译导出")
    raw_items = data.get("items")
    if not isinstance(raw_items, list):
        raise HTTPException(status_code=502, detail="静态引擎返回了无效反编译函数列表")
    # A malformed worker response or a pathological sample must not turn the
    # export route into an unbounded string builder.  Keep each function block
    # bounded and enforce the same 16 MiB cap as the generic export endpoint.
    items = [row for row in raw_items[:cap] if isinstance(row, dict)]
    try:
        export_skipped = builtins.max(0, builtins.min(int(data.get("skipped", 0)), MAX_STATIC_FUNCTIONS))
    except (TypeError, ValueError, OverflowError):
        export_skipped = 0
    export_truncated = bool(data.get("truncated")) or len(items) < len(raw_items)
    stem = re.sub(r"[^0-9A-Za-z_.-]", "_", Path(source_path).stem).strip("._") or "program"
    outdir = DATA / "exports"
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / f"{stem}_decompiled.c"
    generated = time.strftime("%Y-%m-%d %H:%M:%S")
    blocks = []
    export_fallback = 0

    def header():
        return ("// TakeApart 反编译导出（Ghidra 反编译器；失败函数用启发式伪 C 兜底）\n"
                f"// 源文件: {source_path}\n"
                f"// 架构: {data.get('proc') or '未知'} / {data.get('bits') or '?'} 位\n"
                f"// 函数: 导出 {len(blocks)} 个；反编译失败回落伪 C {export_fallback} 个；"
                f"跳过库/跳板函数 {export_skipped} 个"
                + ("；已达上限，其余未导出" if export_truncated else "")
                + f"\n// 生成: {generated}\n\n").encode("utf-8", "replace")

    body_size = 0
    for it in items:
        tag = "Ghidra" if it.get("source") == "decompiler" else "启发式伪C"
        try:
            ea = int(it.get("ea") or 0)
        except (TypeError, ValueError, OverflowError):
            ea = 0
        name = str(it.get("name") or "subroutine")[:256]
        text = str(it.get("text") or "")[:256 * 1024]
        block = (
            "// ============================================================\n"
            f"// 0x{ea:X}  {name}  [{tag}]\n"
            "// ============================================================\n"
            f"{text}\n")
        encoded = (("\n" if blocks else "") + block).encode("utf-8", "replace")
        if body_size + len(encoded) > MAX_EXPORT_TEXT_BYTES:
            export_truncated = True
            break
        blocks.append(encoded)
        export_fallback += it.get("source") != "decompiler"
        body_size += len(encoded)

    # The truncation notice and decimal counters change the header length.
    # Drop only whole functions until the final UTF-8 file fits exactly.
    head = header()
    while len(head) + body_size > MAX_EXPORT_TEXT_BYTES:
        if not blocks:
            raise HTTPException(413, "反编译导出超过 16 MiB 上限")
        body_size -= len(blocks.pop())
        export_fallback -= items[len(blocks)].get("source") != "decompiler"
        export_truncated = True
        head = header()
    fd, temp_name = tempfile.mkstemp(prefix=out.name + ".", suffix=".part", dir=str(outdir))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(head)
            fh.writelines(blocks)
            fh.flush()
            os.fsync(fh.fileno())
        # Serialize only publication with open/close, never the RPC or fsync.
        transition = getattr(engine, "_transition", None)
        if transition is not None and not transition.acquire(False):
            raise HTTPException(409, "静态目标正在切换，已取消导出")
        try:
            check_target()
            os.replace(temp_name, out)
        finally:
            if transition is not None:
                transition.release()
    except Exception:
        try:
            os.remove(temp_name)
        except OSError:
            pass
        raise
    return {"path": str(out), "size": len(head) + body_size, "count": len(blocks),
            "fallback": export_fallback, "skipped": export_skipped,
            "truncated": export_truncated, "decompiler": bool(data.get("decompiler"))}


@app.post("/api/export")
def export_text(req: ExportReq):
    name = re.sub(r"[^0-9A-Za-z_.-]", "_", os.path.basename(req.name or "")).strip("._") or "export"
    if not req.text:
        raise HTTPException(status_code=400, detail="导出内容为空")
    if len(req.text.encode("utf-8", "replace")) > MAX_EXPORT_TEXT_BYTES:
        raise HTTPException(status_code=413, detail="导出内容超过 16 MiB 上限")
    outdir = DATA / "exports"
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / name
    fd, temp_name = tempfile.mkstemp(prefix=out.name + ".", suffix=".part", dir=str(outdir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(req.text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp_name, out)
    except Exception:
        try:
            os.remove(temp_name)
        except OSError:
            pass
        raise
    return {"path": str(out), "size": out.stat().st_size}


@app.get("/api/fs")
def fs_list(path: str = ""):
    if not path.strip():
        drives = [f"{c}:\\" for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]
        return {"path": "", "parent": "", "drives": drives, "dirs": [], "files": []}
    try:
        p = Path(path).expanduser()
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="目录路径无效") from exc
    if p.is_file():
        p = p.parent
    if not p.exists() or not p.is_dir():
        raise HTTPException(status_code=404, detail=f"目录不存在: {p}")
    dirs, files = [], []
    try:
        entries = []
        with os.scandir(p) as it:
            for entry in it:
                entries.append(entry)
                if len(entries) >= 1200:
                    break
    except PermissionError:
        raise HTTPException(status_code=403, detail="没有访问权限")
    entries.sort(key=lambda x: (x.is_file(follow_symlinks=False), x.name.lower()))
    for entry in entries:
        try:
            if entry.is_dir(follow_symlinks=False):
                dirs.append({"name": entry.name, "path": str(entry.path)})
            else:
                st = entry.stat(follow_symlinks=False)
                files.append({"name": entry.name, "path": str(entry.path), "size": st.st_size})
        except OSError:
            continue
        if len(dirs) + len(files) > 1200:
            break
    parent = str(p.parent) if p.parent != p else ""
    return {"path": str(p), "parent": parent, "drives": [], "dirs": dirs, "files": files}


# ----------------------------- debug -----------------------------

@app.get("/api/debug/state")
def debug_state(force: int = 0):
    snap = _guard(gdb.snapshot, bool(force))
    if bridge.remote and snap.get("remote") == bridge.remote:
        snap["probe_entry"] = bridge.entry
        proc = bridge.proc
        if proc is not None and proc.poll() is not None:
            snap["probe_error"] = "探针服务已退出，正在释放调试会话"
    elif bridge.fault and not snap.get("active"):
        snap["probe_fault"] = bridge.fault
    snap["delta"] = DELTA["value"]
    if snap.get("stopped") and not snap.get("exited") and DELTA["value"] is None:
        meta = static.meta
        # 同一停点只尝试解析一次，避免 900ms 轮询反复走 IDA IPC
        key = (snap.get("stop_seq"), meta.get("path") if meta else None)
        if not static.busy() and DELTA.get("key") != key:
            DELTA["key"] = key
            same = False
            if meta and snap.get("file"):
                try:
                    same = Path(meta.get("path", "")).name.lower() == Path(snap["file"]).name.lower()
                except Exception:
                    same = False
            if same:
                try:
                    runtime = _parse_addr(gdb.evaluate("&main"))
                    found = static.call("lookup", {"name": "main"})
                    DELTA["value"] = runtime - int(found["ea"])
                    snap["delta"] = DELTA["value"]
                except Exception:
                    pass
                if DELTA["value"] is None and snap.get("pid"):
                    try:
                        base = _module_base(int(snap["pid"]), Path(meta.get("path", "")).name)
                        if base is not None:
                            DELTA["value"] = base - int(meta.get("base") or 0)
                            snap["delta"] = DELTA["value"]
                    except Exception:
                        pass
                if DELTA["value"] is None and static.busy():
                    DELTA["key"] = None
    return snap


class ProbeReq(BaseModel):
    kind: str
    target: str
    adapter: str = "stlink"
    port: int = 3333
    speed: int = 1000
    path: str = ""


@app.get("/api/debug/probe")
def probe_info():
    try:
        mcus = hw.debug().get("mcu", []) if hw.path else []
    except RuntimeError:
        mcus = []
    return {"tools": probe.detect(), "gdb": _find_gdb_multiarch(),
            "targets": probe.suggestions(mcus), "remote": bridge.remote}


def _check_read_sensitive_guard(addr_raw, length: int, confirm_side_effect: bool):
    """Detect reads overlapping SVD/ChipKB read-sensitive MMIO registers."""
    parsed = None
    if isinstance(addr_raw, int) and not isinstance(addr_raw, bool):
        parsed = addr_raw
    elif isinstance(addr_raw, str):
        text = addr_raw.strip()
        if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|\d+)", text):
            try:
                parsed = int(text, 0)
            except ValueError:
                parsed = None
    if parsed is None or parsed < 0:
        return [], None
    with _hwmap_lock:
        hdata = _hwmap_state["data"]
    family_hint = ""
    if static.meta:
        family_hint = str(static.meta.get("proc") or "")
    hits = svd_dtb.find_read_sensitive_registers(hdata, parsed, length, family=family_hint)
    if hits and not confirm_side_effect:
        names = ", ".join(f"{h['name']}@{h['addr_hex']}({h.get('read_action') or 'side-effect'})" for h in hits[:4])
        resp = JSONResponse(
            status_code=409,
            content={
                "detail": f"目标地址命中具有读取副作用的硬件寄存器：{names}。读取可能清空 RX FIFO 或粘滞状态位；如确需读取请显式确认（confirm_side_effect=true）。",
                "error_code": "TA_READ_SENSITIVE_REGISTER",
                "requires_confirmation": True,
                "read_sensitive_registers": hits,
            },
        )
        return hits, resp
    return hits, None


def _check_write_side_effect_guard(addr_raw, length: int, confirm_side_effect: bool):
    """Require explicit confirmation before a known physical side-effect write."""
    parsed = debug_guards.parse_address(addr_raw)
    if parsed is None or parsed < 0:
        return [], None
    with _hwmap_lock:
        hdata = copy.deepcopy(_hwmap_state.get("data"))
    family_hint = str((static.meta or {}).get("proc") or "") if static.meta else ""
    board_pins = {}
    try:
        if hdata and getattr(hw, "path", ""):
            board_pins = svd_dtb.board_pins_for_hwmap(hdata, getattr(hw, "model", None))
    except Exception:
        board_pins = {}
    hits = debug_guards.find_write_side_effects(
        hdata, parsed, length, family=family_hint, board_pins=board_pins,
    )
    if hits and not confirm_side_effect:
        names = ", ".join(
            f"{h['name']}@{h['addr_hex']}({h['reason']})" for h in hits[:4]
        )
        resp = JSONResponse(
            status_code=409,
            content={
                "detail": f"目标地址命中可能改变硬件状态的寄存器：{names}。写入可能复位、电源切换、清除状态或触发安全器件动作；如确需写入请显式确认（confirm_side_effect=true）。",
                "error_code": "TA_WRITE_SIDE_EFFECT",
                "requires_confirmation": True,
                "write_side_effects": hits,
            },
        )
        return hits, resp
    return hits, None


@app.post("/api/auth/exchange")
def auth_exchange(req: AuthExchangeReq):
    tok = session_auth.redeem_bootstrap_code(req.code)
    if not tok:
        raise HTTPException(status_code=403, detail="一次性启动码无效、已使用或已过期")
    return {"token": tok}


@app.get("/api/chipkb")
def api_chipkb_manifest():
    return chip_kb.kb_manifest()


@app.post("/api/chipkb/reload")
def api_chipkb_reload():
    return chip_kb.reload_kb()


@app.get("/api/debug/probe/register")
def probe_register(addr: int, confirm_side_effect: bool = False):
    if not 0 <= addr <= 0xfffffffc or addr % 4:
        raise HTTPException(400, "请输入 4 字节对齐的 32 位地址")
    rs_hits, blocked = _check_read_sensitive_guard(addr, 4, confirm_side_effect)
    if blocked is not None:
        return blocked
    with bridge.lock, gdb._lock:
        if not bridge.proc or bridge.proc.poll() is not None or gdb.remote != bridge.remote:
            raise HTTPException(409, "探针已断开")
        if not gdb.stopped or gdb.running or gdb.exited:
            return {"value": None}
        data = _guard(gdb.mem_read, hex(addr), 4)
        if data["size"] != 4:
            raise HTTPException(502, "未读到完整的 32 位寄存器")
        out = {"value": "0x" + bytes.fromhex(data["hex"])[::-1].hex().upper()}
        if rs_hits:
            out["side_effect_warnings"] = rs_hits
        return out


@app.post("/api/debug/probe/cancel")
def probe_cancel():
    return {"cancelled": bridge.cancel()}


@app.post("/api/debug/probe")
def probe_connect(req: ProbeReq):
    # A state poll may observe GDB exit just before the server releases its port.
    if not bridge.lock.acquire(timeout=3.0):
        raise HTTPException(409, "正在处理另一个调试请求")
    try:
        try:
            snap = bridge.connect(gdb, _find_gdb_multiarch(), req)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except (RuntimeError, OSError) as exc:
            raise HTTPException(409, str(exc)) from exc
        _reset_delta()
        return snap
    finally:
        bridge.lock.release()


@app.post("/api/debug/load")
def debug_load(req: LoadReq):
    with bridge.lock:
        if bridge.proc:
            raise HTTPException(409, "请先结束硬件探针调试")
        return _debug_load(req)


def _debug_load(req):
    cfg = _load_settings()
    # 启动哪个 GDB 只由设置页决定（且服务端校验必须是 gdb 可执行文件），请求体不能指定；
    # 本地 x86/x64 用内置 gdb.exe，远程/跨架构目标按 arch/remote 切 gdb-multiarch。
    raw_path = str(req.path or "").strip().strip('"')
    if len(raw_path) > 4096:
        raise HTTPException(status_code=400, detail="调试目标路径过长")
    try:
        path_obj = Path(raw_path).expanduser().resolve()
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="调试目标路径无法解析") from exc
    path = str(path_obj)
    if not raw_path or not path_obj.is_file():
        raise HTTPException(status_code=404, detail=f"文件不存在: {req.path}")
    try:
        if path_obj.stat().st_size > MAX_STATIC_OPEN_BYTES:
            raise HTTPException(status_code=413, detail="调试目标超过 2 GiB 上限")
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"无法读取调试目标: {exc}") from exc
    arch = req.arch or _arch_from_meta(static.meta)
    remote = (cfg.get("remote", "") if req.remote is None else req.remote).strip()
    try:
        remote = validate_remote_target(remote)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    gdb_cmd = _gdb_for_target(cfg.get("gdb_cmd") or _detect_gdb(), arch, remote)
    _reset_delta()
    try:
        if gdb.active and getattr(gdb, "last_cmd", None) not in (None, gdb_cmd):
            gdb.stop_session()
        gdb.start(gdb_cmd)
        gdb.last_cmd = gdb_cmd
        gdb.load(path, remote, arch)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    if req.remote is not None:
        cfg["remote"] = remote
    _save_settings(cfg)
    return gdb.snapshot()


def _reject_unsafe_debug_expr(expr: str):
    """Block host-command and side-effect GDB expressions across all debug eval paths."""
    text = str(expr or "").strip()
    if len(text) > 8192:
        raise HTTPException(status_code=413, detail="调试表达式超过 8 KiB 上限")
    if re.search(r"(?i)(?:\$_shell\b|\bpython(?:-interactive)?\b|\bshell\b)", text):
        raise HTTPException(status_code=403, detail="调试表达式包含被禁止的主机命令能力")
    if expr_may_have_side_effects(text):
        raise HTTPException(status_code=403, detail="调试表达式可能修改目标或调用函数，直接接口已拒绝")
    return text


def _debug_guard(fn, *args, **kwargs):
    """Translate expected GDB session state and client argument errors to 4xx."""
    try:
        return fn(*args, **kwargs)
    except HTTPException:
        raise
    except TimeoutError as exc:
        raise HTTPException(status_code=408, detail=str(exc) or "调试命令超时") from exc
    except (ValueError, RuntimeError) as exc:
        msg = str(exc)
        if any(k in msg for k in ("GDB 未运行", "调试器未连接", "尚未加载", "先结束硬件探针", "正在运行")):
            raise HTTPException(status_code=409, detail=msg) from exc
        raise HTTPException(status_code=400, detail=msg) from exc


@app.post("/api/debug/run")
def debug_run(req: RunReq):
    if len(req.args or "") > 32768:
        raise HTTPException(status_code=413, detail="调试参数过长")
    cwd = _validate_debug_io_path(req.cwd, "工作目录") if req.cwd.strip() else ""
    stdin = _validate_debug_io_path(req.stdin, "stdin 文件") if req.stdin.strip() else ""
    return _debug_guard(gdb.run, req.args, cwd, stop_at_main=True, stdin_file=stdin)


@app.post("/api/debug/interrupt")
def debug_interrupt():
    return _debug_guard(gdb.interrupt)


@app.post("/api/debug/continue")
def debug_continue():
    return _debug_guard(gdb.cont)


@app.post("/api/debug/step/{mode}")
def debug_step(mode: str):
    if mode not in ("in", "over", "out", "stepi", "nexti"):
        raise HTTPException(status_code=400, detail="mode 必须是 in/over/out/stepi/nexti")
    return _debug_guard(gdb.step, mode)


@app.post("/api/debug/break")
def debug_break(req: BreakReq):
    return _debug_guard(gdb.break_insert, req.spec)


@app.delete("/api/debug/break/{number}")
def debug_break_delete(number: int):
    return _debug_guard(gdb.break_delete, number)


@app.post("/api/debug/break/condition")
def debug_break_condition(req: BreakCondReq):
    if str(req.cond or "").strip():
        _reject_unsafe_debug_expr(req.cond)
    return _debug_guard(gdb.break_condition, req.number, req.cond)


@app.post("/api/debug/break/enable")
def debug_break_enable(req: BreakEnableReq):
    return _debug_guard(gdb.break_enable, req.number, req.enabled)


@app.post("/api/debug/break/ignore")
def debug_break_ignore(req: BreakIgnoreReq):
    return _debug_guard(gdb.break_ignore, req.number, req.count)


@app.post("/api/debug/watch")
def debug_watch(req: WatchReq):
    _reject_unsafe_debug_expr(req.expr)
    return _debug_guard(gdb.break_watch, req.expr, req.kind)


@app.post("/api/debug/thread")
def debug_thread(req: ThreadReq):
    return _debug_guard(gdb.thread_select, req.id)


@app.post("/api/debug/frame")
def debug_frame(req: FrameReq):
    return _debug_guard(gdb.frame_select, req.level)


@app.post("/api/debug/disasm")
def debug_disasm(req: DisasmAtReq):
    addr_text = str(req.addr or "").strip()
    try:
        int(addr_text, 0)
    except ValueError:
        _reject_unsafe_debug_expr(addr_text)
    return _debug_guard(gdb.disasm_at, req.addr, req.count)


@app.post("/api/debug/decompile")
def debug_decompile(req: DebugDecompileReq):
    return _debug_guard(dbg_decomp.decompile, gdb, req.addr)


@app.get("/api/proc/list")
def proc_list():
    return _guard(lambda: {"processes": _list_processes()})


@app.post("/api/debug/attach")
def debug_attach(req: AttachReq):
    _reject_unsafe_attach_pid(req.pid)
    with bridge.lock:
        if bridge.proc:
            raise HTTPException(status_code=409, detail="请先结束硬件探针调试")
        return _debug_guard(gdb.attach_pid, req.pid)


@app.post("/api/debug/mem/read")
def debug_mem_read(req: MemReadReq):
    rs_hits, blocked = _check_read_sensitive_guard(req.addr, req.len, req.confirm_side_effect)
    if blocked is not None:
        return blocked
    res = _debug_guard(gdb.mem_read, req.addr, req.len)
    if rs_hits and isinstance(res, dict):
        res = dict(res)
        res["side_effect_warnings"] = rs_hits
    return res


@app.post("/api/debug/mem/write")
def debug_mem_write(req: MemWriteReq):
    hex_len = len(re.sub(r"[^0-9a-fA-F]", "", req.data or ""))
    if hex_len // 2 > MAX_MEM_WRITE_BYTES:
        raise HTTPException(status_code=413,
                            detail=f"单次内存写入不能超过 {MAX_MEM_WRITE_BYTES // 1024} KiB")
    side_effects, blocked = _check_write_side_effect_guard(
        req.addr, max(1, hex_len // 2), req.confirm_side_effect,
    )
    if blocked is not None:
        return blocked
    result = _debug_guard(gdb.mem_write, req.addr, req.data)
    if side_effects and isinstance(result, dict):
        result = dict(result)
        result["side_effect_warnings"] = side_effects
    return result


@app.post("/api/debug/reg/write")
def debug_reg_write(req: RegWriteReq):
    if debug_guards.register_name_requires_confirmation(req.name) and not req.confirm_side_effect:
        raise HTTPException(
            status_code=409,
            detail="写入 CPU 控制寄存器可能改变执行流或异常屏蔽，请显式确认（confirm_side_effect=true）",
            headers={"X-TakeApart-Error-Code": "TA_WRITE_SIDE_EFFECT"},
        )
    return _debug_guard(gdb.reg_write, req.name, req.value)


@app.post("/api/debug/eval")
def debug_eval(req: EvalReq):
    expr = _reject_unsafe_debug_expr(req.expr)
    return {"value": _debug_guard(gdb.evaluate, expr)}


@app.post("/api/debug/stop")
def debug_stop():
    bridge.cancel()
    try:
        with bridge.lock:
            try:
                return gdb.stop_session()
            finally:
                bridge.stop()
    finally:
        _reset_delta()
        # 动态反编译可能为另一个目标起过私有 Ghidra worker，调试结束时一并释放
        try:
            dbg_decomp.shutdown()
        except Exception:
            pass
        lifecycle.trim_process_memory()


# ----------------------------- emulator (qemu-user) -----------------------------

@app.get("/api/emu/status")
def emu_status():
    out = emu.status()
    out["install"] = emu_install.status()
    return out


@app.post("/api/emu/install-gdb")
def emu_install_gdb():
    try:
        return {"install": emu_install.start_install()}
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/emu/elf")
def emu_elf(path: str = ""):
    try:
        return elf_info(path)
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/emu/start")
def emu_start(req: EmuStartReq):
    try:
        return emu.start(req.elf, req.qemu, req.port, req.sysroot)
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/emu/stop")
def emu_stop():
    return emu.stop()


# ----------------------------- hardware -----------------------------

class HwOpenReq(BaseModel):
    path: str


class HwCrossReq(BaseModel):
    firmware: str = ""
    rootfs: str = ""


class HwSerialProbeReq(BaseModel):
    port: str = Field(..., min_length=2, max_length=110)
    baud: int = Field(115200, ge=serial_probe.MIN_BAUD, le=serial_probe.MAX_BAUD)
    username: str = Field("", max_length=64)
    password: str = Field("", max_length=128)
    include_dmesg: bool = False
    confirm_read_only: bool = False


class HwViewReq(BaseModel):
    view: str


@app.post("/api/hw/view")
def hw_view(req: HwViewReq):
    try:
        res = hw.select_view(req.view)
        _invalidate_hwmap_corr_cache()
        return res
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/hw/locate")
def hw_locate(designator: str = "", net: str = ""):
    try:
        return hw.locate(designator=designator, net=net)
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/hw/open")
def hw_open(req: HwOpenReq):
    res = _file_request(hw.open, req.path)
    _invalidate_hwmap_corr_cache()
    _sync_hwmap_overlay()
    return res


@app.get("/api/hw/state")
def hw_state():
    return hw.state()


@app.get("/api/hw/svg")
def hw_svg():
    try:
        return Response(content=hw.svg(), media_type="image/svg+xml")
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/api/hw/preview")
def hw_preview():
    try:
        return Response(content=hw.preview(), media_type="image/png")
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/hw/close")
def hw_close():
    hw.reset()
    _invalidate_hwmap_corr_cache()
    _sync_hwmap_overlay()
    _clear_pipeline_cache()
    agent._invalidate_tool_cache()
    lifecycle.trim_process_memory()
    return {"closed": True}


@app.get("/api/hw/debug")
def hw_debug():
    return _guard(hw.debug)


@app.post("/api/hw/serial-probe")
def hw_serial_probe(req: HwSerialProbeReq):
    """Collect fixed, read-only serial evidence and join it to the board map."""
    if not req.confirm_read_only:
        raise HTTPException(status_code=400, detail="请确认这是固定命令集的只读串口探测")
    try:
        result = serial_probe.probe(
            req.port, req.baud, username=req.username, password=req.password,
            include_dmesg=bool(req.include_dmesg),
        )
    except serial_probe.SerialProbeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    with _hwmap_lock:
        hdata = _hwmap_state.get("data")
    if hdata and hw.model:
        try:
            result["board_correlation"] = svd_dtb.correlate_with_board(hdata, hw.model, hw.debug())
        except Exception:
            result["board_correlation"] = {"available": False, "items": [], "summary": {}}
    else:
        result["board_correlation"] = {"available": False, "items": [], "summary": {},
                                        "note": "请先打开原理图并加载设备树，再执行串口探测以生成软硬关联"}
    result["credentials_persisted"] = False
    return result


@app.get("/api/hw/audit")
def hw_audit():
    try:
        return hw.audit()
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/hw/audit.md")
def hw_audit_md():
    try:
        text = hw.audit_markdown()
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return Response(
        content=text, media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-sch-audit.md"'})


@app.post("/api/hw/cross")
def hw_cross(req: HwCrossReq):
    try:
        return hw.cross(_canonical_path(req.firmware), _canonical_path(req.rootfs))
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/hw/cross.md")
def hw_cross_md(firmware: str = "", rootfs: str = ""):
    try:
        text = hw.cross_markdown(_canonical_path(firmware), _canonical_path(rootfs))
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return Response(
        content=text, media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-hw-cross.md"'})


@app.get("/api/hw/bom.csv")
def hw_bom():
    try:
        text = hw.bom_csv()
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return Response(
        content=text, media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-bom.csv"'})


# ----------------------------- 4-layer full-chain pipeline -----------------------------

def _execute_pipeline(req: PipelineReq, *, resumed_from="") -> dict:
    task_id = lifecycle.task_start("pipeline", "四层联动分析")
    try:
        report = pipeline.run_full_pipeline(
            hw_engine=hw,
            hwmap_state=_hwmap_snapshot(),
            static_engine=static,
            active_model_path=_current_model_path(),
            board_path=req.board,
            hwmap_path=req.hwmap,
            firmware_path=req.firmware,
            rootfs_path=req.rootfs,
            model_paths=list(req.models or []),
            address_space_override=req.address_space,
        )
        session_id = ""
        try:
            request_doc = req.model_dump() if hasattr(req, "model_dump") else req.dict()
            manifest = analysis_sessions.save(report, request=request_doc,
                                              resumed_from=resumed_from)
            session_id = str(manifest.get("session_id") or "")[:32]
        except Exception:
            # A manifest is a recovery aid. It must never turn a successful
            # analysis into an API failure when its application-data directory
            # is temporarily read-only or full.
            session_id = ""
        if session_id:
            report = dict(report)
            report["analysis_session"] = {"session_id": session_id, "format": 1}
            if resumed_from:
                report["analysis_session"]["resumed_from"] = resumed_from
        with _pipeline_lock:
            _pipeline_state["report"] = report
            _pipeline_state["session_id"] = session_id
        lifecycle.task_finish(task_id, "succeeded")
        return report
    except ValueError as exc:
        lifecycle.task_finish(task_id, "failed", error=type(exc).__name__)
        raise HTTPException(400, str(exc)) from exc
    except TimeoutError as exc:
        lifecycle.task_finish(task_id, "timeout", error="分析超时")
        raise
    except Exception as exc:
        lifecycle.task_finish(task_id, "failed", error=type(exc).__name__)
        raise


@app.post("/api/pipeline/run")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_run(req: PipelineReq):
    return _guard(_execute_pipeline, req)


@app.post("/api/pipeline/diff")
def pipeline_diff(req: PipelineDiffReq):
    """Compare two already-generated reports without opening their source files."""
    return _guard(version_diff.diff_reports, req.left, req.right, max_items=req.max_items)


@app.get("/api/pipeline/state")
def pipeline_get_state():
    with _pipeline_lock:
        rep = _pipeline_state["report"]
    if not rep:
        return {"available": False}
    out = dict(rep)
    out["available"] = True
    return out


@app.get("/api/pipeline/sessions")
def pipeline_sessions():
    return {"sessions": analysis_sessions.list()}


@app.get("/api/pipeline/sessions/{session_id}")
def pipeline_session_get(session_id: str):
    try:
        return analysis_sessions.load(session_id)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))


def _pipeline_resume_request(doc, *, allow_changed_inputs=False):
    """Rebuild a bounded pipeline request after verifying manifest identities."""
    raw = doc.get("request") if isinstance(doc, dict) else None
    if not isinstance(raw, dict):
        raise HTTPException(status_code=409, detail="分析会话没有可恢复的请求参数")
    fields = {}
    for key in ("board", "hwmap", "firmware", "rootfs"):
        value = raw.get(key, "")
        if not isinstance(value, str):
            value = ""
        value = _canonical_path(value) if value else ""
        if value and not (os.path.isfile(value) or os.path.isdir(value)):
            raise HTTPException(status_code=409, detail=f"恢复输入不存在: {key}")
        fields[key] = value
    models = []
    raw_models = raw.get("models") if isinstance(raw.get("models"), list) else []
    for item in raw_models[:12]:
        if not isinstance(item, str) or not item:
            continue
        path = _canonical_path(item)
        if not path or not os.path.isfile(path):
            raise HTTPException(status_code=409, detail="恢复模型输入不存在")
        models.append(path)
    fields["models"] = models

    changed = []
    sampled = []
    for row in (doc.get("inputs") if isinstance(doc.get("inputs"), list) else [])[:128]:
        if not isinstance(row, dict):
            continue
        original = row.get("path")
        if not isinstance(original, str) or not original:
            continue
        path = _canonical_path(original)
        expected = row.get("digest")
        if not path or not expected:
            continue
        if row.get("complete") is False:
            sampled.append(path)
        current = pipeline._source_identity(path)
        if not current or current.get("digest") != expected:
            changed.append(path or original)
    if (changed or sampled) and not allow_changed_inputs:
        raise HTTPException(status_code=409,
                            detail={"message": "恢复输入内容已变化，需要显式允许后重跑",
                                    "changed_inputs": changed[:16],
                                    "sampled_inputs": sampled[:16]})
    return PipelineReq(**fields), changed


def _extension_registry():
    """Build the small built-in read-only extension registry for this session."""
    roots = [DATA]
    candidates = []
    try:
        candidates.append((static.meta or {}).get("path"))
    except Exception:
        pass
    for owner in (hw,):
        candidates.append(getattr(owner, "path", ""))
    try:
        candidates.append((_hwmap_state.get("data") or {}).get("path"))
    except Exception:
        pass
    candidates.append(_current_model_path())
    for value in candidates:
        path = _canonical_path(value) if isinstance(value, str) and value else ""
        if not path:
            continue
        candidate = Path(path)
        roots.append(candidate if candidate.is_dir() else candidate.parent)
    unique = []
    seen = set()
    for root in roots:
        try:
            resolved = Path(root).resolve(strict=True)
        except (OSError, ValueError):
            continue
        key = os.path.normcase(str(resolved))
        if key not in seen:
            seen.add(key)
            unique.append(resolved)
    registry = ReadonlyExtensionRegistry(unique)

    def file_identity(source, sink):
        digest = hashlib.sha256()
        total = source.size
        limit = min(total, 64 * 1024 * 1024)
        offset = 0
        while offset < limit:
            chunk = source.read(offset, min(1024 * 1024, limit - offset))
            if not chunk:
                break
            digest.update(chunk)
            offset += len(chunk)
        sink.add({"evidence_id": "ext-file-identity", "name": source.name,
                  "size": total, "sha256": digest.hexdigest(),
                  "complete": offset == total,
                  "read_bytes": offset, "provenance": "observed"})

    def _read_text(source, limit=256 * 1024):
        """Read a small prefix for offline metadata adapters only."""
        size = min(source.size, limit)
        if size <= 0:
            return ""
        try:
            return source.read(0, size).decode("utf-8", "replace")
        except (OSError, UnicodeError, ExtensionError):
            return ""

    def chip_hint(source, sink):
        text = (_read_text(source) + " " + source.name)[:256 * 1024]
        seen = set()
        # Keep candidate extraction deliberately conservative.  chipdb performs
        # the authoritative family match and the extension only reports clues.
        for token in re.findall(r"[A-Za-z]{2,}[0-9][A-Za-z0-9-]{0,15}", text):
            profile = chipdb.lookup_mcu(token)
            if not profile:
                continue
            key = profile.get("matched_key") or token.upper()
            if key in seen:
                continue
            seen.add(key)
            sink.add({"evidence_id": "ext-chip-hint-" + key.lower(),
                      "candidate": token[:32], "matched_key": key,
                      "profile": profile, "provenance": "inferred",
                      "confidence": 0.72})
            if len(seen) >= 8:
                break
        if not seen:
            sink.add({"evidence_id": "ext-chip-hint-unknown",
                      "candidate": None, "provenance": "unknown",
                      "reason": "未从受限文本前缀或文件名识别芯片型号"})

    def probe_recommendation(source, sink):
        text = (_read_text(source) + " " + source.name)[:256 * 1024]
        seen = set()
        for token in re.findall(r"[A-Za-z]{2,}[0-9][A-Za-z0-9-]{0,15}", text):
            profile = chipdb.lookup_mcu(token)
            if not profile:
                continue
            key = profile.get("matched_key") or token.upper()
            if key in seen:
                continue
            seen.add(key)
            item = {"designator": "", "comment": token,
                    "pattern": token, "profile": profile}
            recs = probe.suggestions([item])
            recommendation = recs[0] if recs else {
                "label": token[:32], "chip": profile.get("family") or key,
                "openocd": "", "jlink": token[:32], "pyocd": token[:32],
                "manual_review": True,
                "reason": "该芯片档案没有安全的通用 OpenOCD 目标名"
            }
            sink.add({"evidence_id": "ext-probe-recommend-" + key.lower(),
                      "chip": profile, "recommendation": recommendation,
                      "provenance": "inferred", "confidence": 0.68})
            if len(seen) >= 8:
                break
        if not seen:
            sink.add({"evidence_id": "ext-probe-recommend-unknown",
                      "provenance": "unknown",
                      "reason": "未识别芯片，未自动生成探针命令"})

    def report_summary(source, sink):
        raw = source.read(0, min(source.size, 8 * 1024 * 1024))
        try:
            report = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError, TypeError, ExtensionError):
            sink.add({"evidence_id": "ext-report-summary-invalid",
                      "provenance": "unknown", "reason": "输入不是受支持的 UTF-8 JSON 报告"})
            return
        if not isinstance(report, dict):
            sink.add({"evidence_id": "ext-report-summary-invalid",
                      "provenance": "unknown", "reason": "报告顶层必须是对象"})
            return
        nodes = report.get("nodes") if isinstance(report.get("nodes"), list) else ()
        edges = report.get("edges") if isinstance(report.get("edges"), list) else ()
        sink.add({"evidence_id": "ext-report-summary",
                  "keys": sorted(str(key)[:64] for key in list(report)[:64]),
                  "node_count": min(len(nodes), 1000000),
                  "edge_count": min(len(edges), 1000000),
                  "truncated": len(raw) >= 8 * 1024 * 1024,
                  "provenance": "observed"})

    registry.register(ExtensionSpec(
        "file_identity", input_types=(), max_input_bytes=64 * 1024 * 1024,
        max_output_items=4, max_output_bytes=16 * 1024,
        evidence_kind="file_identity"), file_identity)
    registry.register(ExtensionSpec(
        "chip_hint", input_types=("bin", "img", "dts", "txt", "json", "sch", "kicad_sch", "kicad_pcb"),
        max_input_bytes=8 * 1024 * 1024, max_output_items=16,
        max_output_bytes=128 * 1024, evidence_kind="chip_hint"), chip_hint)
    registry.register(ExtensionSpec(
        "probe_recommendation", input_types=("bin", "img", "dts", "txt", "json", "sch", "kicad_sch", "kicad_pcb"),
        max_input_bytes=8 * 1024 * 1024, max_output_items=16,
        max_output_bytes=128 * 1024, evidence_kind="probe_recommendation"),
        probe_recommendation)
    registry.register(ExtensionSpec(
        "report_summary", input_types=("json",), max_input_bytes=8 * 1024 * 1024,
        max_output_items=4, max_output_bytes=32 * 1024,
        evidence_kind="report_summary"), report_summary)
    return registry


@app.get("/api/extensions")
def extensions_list():
    return {"extensions": _extension_registry().describe()}


def _extension_request_path(value):
    """Validate and canonicalize a read-only extension input at the API edge."""
    if not isinstance(value, str):
        raise HTTPException(status_code=400, detail="扩展输入路径必须是文本")
    raw = value.strip().strip('"')
    if not raw or len(raw) > 4096 or any(ord(ch) < 32 for ch in raw):
        raise HTTPException(status_code=400, detail="扩展输入路径无效或超过 4096 字符")
    canonical = _canonical_path(raw)
    if not canonical:
        raise HTTPException(status_code=400, detail="扩展输入路径无法解析")
    name = Path(canonical).name.casefold()
    if name in _EXTENSION_BLOCKED_NAMES or name.endswith(".tmp"):
        raise HTTPException(status_code=403, detail="扩展不能读取运行配置、令牌或临时文件")
    return canonical


@app.post("/api/extensions/{name}")
@_heavy_gate(_EXTENSION_HEAVY_GATE, "扩展分析并发已达上限，请稍候")
def extension_run(name: str, req: ExtensionRunReq):
    path = _extension_request_path(req.path)
    task_id = lifecycle.task_start("extension", "只读扩展 " + (name if isinstance(name, str) else ""))
    try:
        result = _extension_registry().run(name, path)
        lifecycle.task_finish(task_id, "succeeded")
        return result
    except ExtensionError as exc:
        lifecycle.task_finish(task_id, "failed", error="扩展执行失败")
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        lifecycle.task_finish(task_id, "failed", error=type(exc).__name__)
        raise


@app.post("/api/pipeline/sessions/{session_id}/resume")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_session_resume(session_id: str, req: PipelineResumeReq = PipelineResumeReq()):
    try:
        doc = analysis_sessions.load(session_id)
        resumed_id = str(doc.get("session_id") or "")[:32]
        pipeline_req, changed = _pipeline_resume_request(
            doc, allow_changed_inputs=bool(req.allow_changed_inputs))
        report = _guard(_execute_pipeline, pipeline_req, resumed_from=resumed_id)
        if changed:
            report = dict(report)
            report["analysis_session"] = dict(report.get("analysis_session") or {})
            report["analysis_session"]["changed_inputs"] = changed[:16]
        return report
    except HTTPException:
        raise
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))


def _get_or_run_pipeline(req: Optional[PipelineReq] = None) -> dict:
    if req is not None and (req.board or req.hwmap or req.firmware or req.rootfs or req.models):
        return _execute_pipeline(req)
    with _pipeline_lock:
        rep = _pipeline_state["report"]
    if rep is not None:
        return rep
    return _execute_pipeline(req or PipelineReq())


@app.get("/api/pipeline/sarif")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_sarif_get(board: str = "", hwmap: str = "", firmware: str = "", rootfs: str = "", model: str = ""):
    req = PipelineReq(board=board, hwmap=hwmap, firmware=firmware, rootfs=rootfs,
                      models=[model] if model.strip() else [])
    rep = _guard(_get_or_run_pipeline, req)
    sarif = pipeline.to_sarif(rep)
    return Response(
        content=json.dumps(sarif, ensure_ascii=False, indent=2),
        media_type="application/sarif+json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-fullstack-audit.sarif"'},
    )


@app.post("/api/pipeline/sarif")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_sarif_post(req: PipelineReq):
    rep = _guard(_get_or_run_pipeline, req)
    sarif = pipeline.to_sarif(rep)
    return Response(
        content=json.dumps(sarif, ensure_ascii=False, indent=2),
        media_type="application/sarif+json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-fullstack-audit.sarif"'},
    )


@app.get("/api/pipeline/report.md")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_md_get(board: str = "", hwmap: str = "", firmware: str = "", rootfs: str = "", model: str = ""):
    req = PipelineReq(board=board, hwmap=hwmap, firmware=firmware, rootfs=rootfs,
                      models=[model] if model.strip() else [])
    rep = _guard(_get_or_run_pipeline, req)
    text = pipeline.to_markdown(rep)
    return Response(
        content=text,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-fullstack-audit.md"'},
    )


@app.get("/api/evidence/schema")
def evidence_schema_get():
    return evidence_store.GRAPH_JSON_SCHEMA


@app.get("/api/static/mmio-index")
def static_mmio_index(family: str = ""):
    """Return the bidirectional Function <-> Peripheral/Register access fingerprint index."""
    with _pipeline_lock:
        rep = _pipeline_state["report"]
    if isinstance(rep, dict):
        pidx = ((rep.get("stages") or {}).get("firmware") or {}).get("peripheral_index")
        if isinstance(pidx, dict) and (pidx.get("accesses") or not static.meta):
            return pidx
    with _hwmap_lock:
        hdata = _hwmap_state["data"]
    board_pins = _collect_board_pins(hdata)
    static_mmio_res = None
    if static.meta and not static.busy():
        try:
            static_mmio_res = _guard(static.call, "mmio", {"family": family, "board_pins": board_pins})
        except HTTPException:
            static_mmio_res = None
    aspace = pipeline._address_space_snapshot(
        static.meta, source=(static.meta or {}).get("path") or ""
    ) if static.meta else None
    mmio_prof = None
    if not hdata and (family or (static.meta or {}).get("proc")):
        from . import mmio_db
        mmio_prof = mmio_db.profile_for(family or (static.meta or {}).get("proc") or "")
    return mmio_index.build_mmio_index(
        hwmap=hdata,
        mmio_profile=mmio_prof,
        board_pins=board_pins,
        static_mmio=static_mmio_res,
        address_space=aspace,
    )


@app.post("/api/evidence/verify")
def evidence_verify(req: EvidenceVerifyReq):
    """Update analyst/runtime verification status on a node in the active evidence graph."""
    allowed = {"unverified", "analyst_verified", "refuted", "confirmed_by_runtime"}
    status = str(req.verification_status or "").strip()
    if status not in allowed:
        raise HTTPException(status_code=400, detail=f"无效的核验状态：{status}")
    with _pipeline_lock:
        rep = _pipeline_state["report"]
        if not isinstance(rep, dict) or not isinstance(rep.get("evidence_graph"), dict):
            raise HTTPException(status_code=404, detail="当前没有已生成的证据图，请先运行全链路分析")
        res = evidence_graph.apply_verifications(
            rep["evidence_graph"],
            {req.evidence_id: {"status": status, "note": req.note, "actor": req.actor or "analyst"}},
        )
        if res["updated"] == 0:
            raise HTTPException(status_code=404, detail=f"未找到证据节点 {req.evidence_id}")
        node = next(
            (n for n in rep["evidence_graph"].get("nodes", []) if n.get("evidence_id") == req.evidence_id),
            None,
        )
    return {"ok": True, "updated": res["updated"], "node": node}


@app.post("/api/pipeline/address-space")
def pipeline_update_address_space(req: AddressSpaceUpdateReq):
    """Confirm or refute the active address-space assumption and recompute join confidence caps."""
    allowed = {"unverified", "analyst_verified", "refuted", "confirmed_by_runtime"}
    if req.verification_status not in allowed:
        raise HTTPException(status_code=400, detail=f"无效的地址空间状态：{req.verification_status}")
    with _pipeline_lock:
        rep = _pipeline_state["report"]
        if not isinstance(rep, dict):
            raise HTTPException(status_code=404, detail="当前没有全链路报告，请先运行全链路分析")
        fw = (rep.get("stages") or {}).get("firmware")
        if not isinstance(fw, dict):
            raise HTTPException(status_code=400, detail="当前报告不包含固件地址空间")
        cur_as = fw.get("address_space") if isinstance(fw.get("address_space"), dict) else {}
        merged_meta = {
            "path": cur_as.get("source") or fw.get("static_path") or fw.get("firmware_path") or "",
            "endianness": cur_as.get("endianness") or "unknown",
        }
        for key, target in (("load_base", "base"), ("entry", "entry")):
            raw_v = cur_as.get(key)
            if isinstance(raw_v, str) and raw_v.strip():
                try:
                    merged_meta[target] = int(raw_v.strip(), 0)
                except ValueError:
                    pass
        new_as = pipeline._address_space_snapshot(
            merged_meta,
            source=merged_meta["path"],
            override={
                "load_base": req.load_base or cur_as.get("load_base") or "",
                "runtime_base": req.runtime_base or cur_as.get("runtime_base") or "",
                "bus": req.bus or cur_as.get("bus") or "cpu-physical",
                "mapping_source": req.mapping_source or "analyst_confirmed",
                "verification_status": req.verification_status,
                "assumptions": req.assumptions,
            },
        )
        fw["address_space"] = new_as
        # Re-apply confidence caps across peripheral_index accesses and rebuild evidence_graph.
        pidx = fw.get("peripheral_index")
        if isinstance(pidx, dict):
            cap, cap_reason, as_status = mmio_index.address_space_confidence_cap(new_as)
            pidx["address_space_status"] = as_status
            pidx["confidence_cap"] = cap
            pidx["confidence_cap_reason"] = cap_reason
            for acc in (pidx.get("accesses") or ()):
                if not isinstance(acc, dict):
                    continue
                raw_c = acc.get("raw_confidence", acc.get("confidence", 0.78))
                eff_c, capped_c, r_c, _ = mmio_index.cap_confidence(raw_c, new_as)
                acc["confidence"] = eff_c
                acc["confidence_capped"] = capped_c
                acc["confidence_cap_reason"] = r_c
                acc["address_space_status"] = as_status
            for periph in (pidx.get("by_peripheral") or ()):
                for reg in (periph.get("registers") or ()):
                    for fn in (reg.get("functions") or ()):
                        eff_c, capped_c, _, _ = mmio_index.cap_confidence(fn.get("confidence", 0.78), new_as)
                        fn["confidence"] = eff_c
                        fn["confidence_capped"] = capped_c
        if isinstance(rep.get("summary"), dict):
            rep["summary"]["address_space_status"] = new_as["verification_status"]
        evidence_graph.attach(rep)
        snapshot = dict(rep)
    return {
        "ok": True,
        "address_space": new_as,
        "address_space_policy": (snapshot.get("evidence_graph") or {}).get("address_space_policy") or {},
        "report": snapshot,
    }


@app.get("/api/pipeline/evidence.json")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_evidence_json_get(board: str = "", hwmap: str = "", firmware: str = "", rootfs: str = "", model: str = ""):
    req = PipelineReq(board=board, hwmap=hwmap, firmware=firmware, rootfs=rootfs,
                      models=[model] if model.strip() else [])
    rep = _guard(_get_or_run_pipeline, req)
    artifact = evidence_store.export_json(rep)
    return Response(
        content=json.dumps(artifact, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-evidence-graph.json"'},
    )


@app.post("/api/pipeline/evidence.json")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_evidence_json_post(req: PipelineReq):
    rep = _guard(_get_or_run_pipeline, req)
    artifact = evidence_store.export_json(rep)
    return Response(
        content=json.dumps(artifact, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-evidence-graph.json"'},
    )


@app.post("/api/pipeline/evidence.sqlite")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_evidence_sqlite_post(req: EvidenceSqliteExportReq = EvidenceSqliteExportReq()):
    rep = _guard(_get_or_run_pipeline, None)
    stem = re.sub(r"[^0-9A-Za-z_.-]", "_", os.path.basename(req.name or "")).strip("._") or "takeapart-evidence"
    if not stem.lower().endswith(".sqlite"):
        stem += ".sqlite"
    outdir = DATA / "exports"
    outdir.mkdir(parents=True, exist_ok=True)
    dest = outdir / stem
    res = _guard(evidence_store.export_sqlite, rep, dest, run_label=req.label or "")
    return res


@app.post("/api/pipeline/report.md")
@_heavy_gate(_FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
def pipeline_md_post(req: PipelineReq):
    rep = _guard(_get_or_run_pipeline, req)
    text = pipeline.to_markdown(rep)
    return Response(
        content=text,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="takeapart-fullstack-audit.md"'},
    )


# ----------------------------- mcp -----------------------------

class McpStartReq(BaseModel):
    name: str


class McpCallReq(BaseModel):
    server: str
    tool: str
    arguments: Optional[dict] = None


@app.get("/api/mcp/status")
def mcp_status():
    return mcp.status()


@app.post("/api/mcp/start")
def mcp_start(req: McpStartReq):
    try:
        return mcp.start(req.name)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/mcp/stop")
def mcp_stop(req: McpStartReq):
    try:
        return mcp.stop(req.name)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/mcp/reload")
def mcp_reload():
    return mcp.reload()


@app.post("/api/mcp/call")
def mcp_call(req: McpCallReq):
    try:
        info = mcp.tool_info(req.server, req.tool)
        if info is None:
            raise RuntimeError("MCP 工具不存在或服务尚未启动")
        if not info.get("trusted_read_only"):
            raise RuntimeError("MCP 工具未被本地只读 allowlist 信任，必须通过分析助手审批后调用")
        return mcp.call(req.server, req.tool, req.arguments or {})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# ----------------------------- agent -----------------------------

class AgentChatReq(PopupTaskRequest):
    text: str
    addr: str = ""
    func: str = ""
    view: str = ""
    ws: str = ""
    hw_comp: str = ""
    hw_net: str = ""
    hw_view: str = ""
    fw_path: str = ""
    fw_dir: str = ""
    scope: str = "current_target"


class AgentConfigReq(BaseModel):
    provider: str = ""
    base_url: Optional[str] = None
    model: Optional[str] = None
    cli_cmd: Optional[str] = None
    api_key: str = ""
    clear_key: bool = False
    max_steps: Optional[int] = None
    request_timeout: Optional[int] = None
    confirm_writes: Optional[bool] = None
    share_full_results: Optional[bool] = None
    ack_disable_guard: bool = False
    ack_share_full_results: bool = False


class AgentTestReq(BaseModel):
    provider: str = ""
    base_url: Optional[str] = None
    model: Optional[str] = None
    cli_cmd: Optional[str] = None
    api_key: str = ""


class AgentApproveReq(BaseModel):
    id: str
    approve: bool = False


class AgentQuickReq(PopupTaskRequest):
    scope: str = "current_target"
    fw_path: str = ""
    fw_dir: str = ""


@app.get("/api/agent/state")
def agent_state(since: int = 0):
    return agent.state(since)


@app.get("/api/agent/skills")
def agent_skills(query: str = ""):
    """Expose the bounded self-owned reverse skill catalog and planner."""
    if len(query or "") > reverse_skills.MAX_QUERY_CHARS:
        raise HTTPException(status_code=413, detail="技能查询过长")
    if query.strip():
        return reverse_skills.plan(query, {
            "has_static": bool(static.meta),
            "has_hardware": bool(hw is not None and getattr(hw, "path", "")),
            "has_firmware": bool(agent._firmware_context.get("path") or
                                 agent._firmware_context.get("dir")),
        })
    return {"skills": reverse_skills.catalog(), "offline_only": True}


@app.get("/api/agent/config")
def agent_config_get():
    return {"config": agent.masked_config(), "brain": agent.brain_status()}


@app.post("/api/agent/config")
def agent_config_set(req: AgentConfigReq):
    patch = {}
    current_cfg = agent.load_config()
    current_provider = str(current_cfg.get("provider") or "openai")
    next_provider = req.provider or current_provider
    next_base = req.base_url if req.base_url is not None else current_cfg.get("base_url")
    if req.provider:
        if req.provider not in ("openai", "cli", "mock"):
            raise HTTPException(status_code=400, detail="provider 必须是 openai/cli/mock；内置 0.5B 本地模型已移除")
        patch["provider"] = req.provider
    # Full tool results are an explicit remote-data opt-in. A value enabled
    # for a local endpoint must not silently carry over when the provider or
    # its base URL changes to a remote OpenAI-compatible service.
    current_base = current_cfg.get("base_url")
    endpoint_changed = ((req.provider is not None and req.provider != current_provider)
                        or (req.base_url is not None
                            and req.base_url.strip() != str(current_base or "").strip()))
    if (endpoint_changed and next_provider == "openai" and not _is_local_base(next_base)
            and req.share_full_results is None
            and bool(current_cfg.get("share_full_results"))):
        patch["share_full_results"] = False
    if req.base_url is not None:
        patch["base_url"] = req.base_url.strip()
    if req.model is not None:
        patch["model"] = req.model.strip()
    if req.cli_cmd is not None:
        patch["cli_cmd"] = req.cli_cmd.strip()
    if req.api_key:
        patch["api_key"] = req.api_key.strip()
    if req.clear_key:
        patch["api_key"] = ""
    if req.max_steps is not None:
        patch["max_steps"] = max(1, min(int(req.max_steps), 40))
    if req.request_timeout is not None:
        patch["request_timeout"] = max(5, min(int(req.request_timeout), 600))
    if req.confirm_writes is not None:
        if not req.confirm_writes and not req.ack_disable_guard:
            raise HTTPException(
                status_code=400,
                detail="关闭写操作确认需要二次确认（请求体带 ack_disable_guard=true，界面里会弹出确认框）")
        patch["confirm_writes"] = bool(req.confirm_writes)
    if req.share_full_results is not None:
        effective_provider = req.provider or current_provider
        effective_base = req.base_url if req.base_url is not None else current_cfg.get("base_url")
        if (req.share_full_results and effective_provider == "openai"
                and not _is_local_base(effective_base)
                and not req.ack_share_full_results):
            raise HTTPException(
                status_code=400,
                detail="允许向远程模型发送完整工具结果需要二次确认（请求体带 ack_share_full_results=true）")
        patch["share_full_results"] = bool(req.share_full_results)
    try:
        agent.save_config(patch)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {"config": agent.masked_config(), "brain": agent.brain_status()}


@app.get("/api/agent/local")
def agent_local_status():
    raise HTTPException(status_code=410, detail="内置 0.5B 本地模型已移除，请配置云端 OpenAI 兼容接口")


@app.get("/api/agent/context")
def agent_context(scope: str = "current_target", fw_path: Optional[str] = None, fw_dir: Optional[str] = None):
    try:
        # When the UI supplies either query parameter, treat the pair as the
        # complete current selection. Explicit empty values clear stale state.
        # An old caller that omits both keeps its existing context.
        if fw_path is not None or fw_dir is not None:
            agent.set_firmware_context(fw_path or "", fw_dir or "")
        return agent.context_preview(scope)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/agent/local/prepare")
def agent_local_prepare():
    raise HTTPException(status_code=410, detail="内置 0.5B 本地模型已移除")


@app.post("/api/agent/local/stop")
def agent_local_stop():
    raise HTTPException(status_code=410, detail="内置 0.5B 本地模型已移除")


@app.post("/api/agent/test")
def agent_test(req: AgentTestReq):
    try:
        return agent.test_brain({"provider": req.provider or None,
                                 "base_url": req.base_url, "model": req.model,
                                 "cli_cmd": req.cli_cmd, "api_key": req.api_key})
    except Exception as e:
        return {"ok": False, "detail": str(e)}


@app.post("/api/agent/chat")
def agent_chat(req: AgentChatReq):
    if session_state.current_popup_role() == "observer":
        raise HTTPException(status_code=403, detail="观察者小窗仅可只读查看，不能发起对话任务")
    try:
        if len(req.text or "") > MAX_AGENT_TEXT:
            raise HTTPException(status_code=413, detail=f"助手消息不能超过 {MAX_AGENT_TEXT} 个字符")
        session_state.registry.touch_workspace("agent")
        return agent.chat(req.text, {
            "addr": req.addr, "func": req.func, "view": req.view,
            "ws": req.ws, "hw_comp": req.hw_comp, "hw_net": req.hw_net,
            "hw_view": req.hw_view, "fw_path": req.fw_path, "fw_dir": req.fw_dir,
            "scope": req.scope,
        }, popup_task=req.popup_task)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/agent/quick")
def agent_quick(req: Optional[AgentQuickReq] = None):
    if session_state.current_popup_role() == "observer":
        raise HTTPException(status_code=403, detail="观察者小窗仅可只读查看，不能执行快速剖析")
    provided = req is not None
    req = req or AgentQuickReq()
    task_id = session_state.registry.begin_task(
        "agent", "agent_quick", popup_task=req.popup_task, target_path=req.fw_path or "",
    )
    try:
        if provided:
            agent.set_firmware_context(req.fw_path, req.fw_dir)
        res = agent.quick_overview(req.scope, popup_task=req.popup_task)
        session_state.registry.finish_task(task_id, "succeeded")
        return res
    except InterruptedError as e:
        session_state.registry.finish_task(task_id, "cancelled", error_code="TA_ERR_TASK_CANCELLED")
        raise HTTPException(status_code=409, detail=str(e) or "快速剖析已取消") from e
    except HTTPException as e:
        session_state.registry.finish_task(
            task_id, "failed", error_code=errors.error_code_for(e.status_code, e.detail),
        )
        raise
    except Exception as e:
        msg = str(e)
        code = 409 if "小窗" in msg else 400
        session_state.registry.finish_task(task_id, "failed", error_code=errors.error_code_for(code, msg))
        raise HTTPException(status_code=code, detail=msg)


@app.post("/api/agent/approve")
def agent_approve(req: AgentApproveReq):
    try:
        return agent.approve(req.id, req.approve)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/ui/popup-reserve")
def popup_reserve(req: Optional[PopupReserveReq] = None):
    req = req or PopupReserveReq()
    eff_role = session_state.current_popup_role()
    role = "observer" if eff_role == "observer" else (req.role or "owner")
    try:
        task = popup_tasks.reserve(
            role=role,
            owner_id=req.owner_id or session_state.current_session_id(),
            kind=req.kind,
        )
        return {"popup_task": task, "role": role}
    except RuntimeError as exc:
        status = 403 if "观察者" in str(exc) else 429
        raise HTTPException(status_code=status, detail=str(exc)) from exc


@app.post("/api/ui/popup-launch")
def popup_launch_create(req: PopupLaunchReq):
    try:
        ticket = popup_tasks.create_launch_ticket(
            req.kind, req.path, role=req.role, session_id=session_state.current_session_id(),
        )
        return {"launch_id": ticket, "expires_in": popup_tasks.LAUNCH_TICKET_TTL}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/ui/popup-launch/{launch_id}")
def popup_launch_consume(launch_id: str):
    data = popup_tasks.consume_launch_ticket(launch_id)
    if data is None:
        raise HTTPException(status_code=404, detail="小窗启动票据无效或已过期")
    return data


@app.post("/api/ui/popup-heartbeat")
def popup_heartbeat(req: PopupStopReq):
    return {"active": popup_tasks.renew(req.popup_task)}


def _expire_popup_tasks():
    for task in popup_tasks.expire():
        agent.stop(popup_task=task)
        _model_runner_stop(wait=0, popup_task=task)


@app.post("/api/ui/popup-stop")
def popup_stop(req: PopupStopReq):
    # Never fall back to a global stop or evict shared analysis caches.
    task = req.popup_task
    agent_res = agent.stop(popup_task=task)
    model_res = _model_runner_stop(popup_task=task)
    cancelled_lease = popup_tasks.cancel(task)
    return {
        **agent_res,
        **model_res,
        "cancelled": bool(cancelled_lease or agent_res.get("stopping") or model_res.get("stopped")),
    }


@app.post("/api/agent/stop")
def agent_stop():
    return agent.stop()


@app.post("/api/agent/reset")
def agent_reset():
    try:
        return agent.reset()
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/agent/export")
def agent_export():
    try:
        return agent.export_markdown()
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/agent/sessions/clear")
def agent_sessions_clear():
    return agent.clear_sessions()


# ----------------------------- device projects -----------------------------

@app.get("/api/projects")
def projects_list():
    return projects.list()


@app.post("/api/projects")
def projects_create(req: ProjectCreateReq):
    try:
        return projects.create(req.name)
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/projects/{pid}")
def projects_get(pid: str):
    try:
        return projects.get(pid)
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/projects/{pid}")
def projects_update(pid: str, req: ProjectUpdateReq):
    try:
        return projects.update(pid, req.model_dump(exclude_unset=True))
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/projects/{pid}/attach")
def projects_attach(pid: str, req: ProjectAttachReq):
    try:
        return projects.attach(pid, req.kind, req.path)
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.delete("/api/projects/{pid}")
def projects_delete(pid: str):
    try:
        return projects.delete(pid)
    except RuntimeError as e:
        raise HTTPException(status_code=404, detail=str(e))


# ----------------------------- multi-window UI sync bus -----------------------------

_ui_bus_lock = threading.Lock()
_UI_BUS = {
    "ctx_seq": 0,
    "context": {},
    "cmd_seq": 0,
    "commands": [],
}


class UiContextReq(BaseModel):
    ws: str = ""
    addr: str = ""
    func: str = ""
    view: str = ""
    hw_comp: str = ""
    hw_net: str = ""
    hw_view: str = ""
    fw_path: str = ""
    fw_dir: str = ""
    model_path: str = ""


class UiCommandReq(BaseModel):
    action: str
    payload: dict = {}


@app.get("/api/ui/sync")
def ui_sync_get(since_cmd: int = 0):
    with _ui_bus_lock:
        cmds = [c for c in _UI_BUS["commands"] if c["seq"] > int(since_cmd)]
        return {
            "session_id": session_state.current_session_id(),
            "popup_role": session_state.current_popup_role(),
            "ctx_seq": _UI_BUS["ctx_seq"],
            "context": dict(_UI_BUS["context"]),
            "cmd_seq": _UI_BUS["cmd_seq"],
            "commands": cmds,
        }


@app.post("/api/ui/context")
def ui_context_set(req: UiContextReq):
    if session_state.current_popup_role() == "observer":
        raise HTTPException(status_code=403, detail="观察者小窗不能修改主窗口上下文")
    with _ui_bus_lock:
        _UI_BUS["ctx_seq"] += 1
        ctx = req.model_dump()
        ctx["source_session"] = session_state.current_session_id()
        _UI_BUS["context"] = ctx
        return {"ctx_seq": _UI_BUS["ctx_seq"], "session_id": ctx["source_session"]}


@app.post("/api/ui/command")
def ui_command_push(req: UiCommandReq):
    act = str(req.action or "").strip()
    if not act:
        raise HTTPException(status_code=400, detail="缺少 action")
    if len(act) > 160 or len(json.dumps(req.payload or {}, ensure_ascii=False)) > MAX_UI_PAYLOAD_BYTES:
        raise HTTPException(status_code=413, detail="UI 命令负载超过上限")
    with _ui_bus_lock:
        _UI_BUS["cmd_seq"] += 1
        item = {"seq": _UI_BUS["cmd_seq"], "action": act, "payload": dict(req.payload or {})}
        _UI_BUS["commands"].append(item)
        if len(_UI_BUS["commands"]) > 40:
            _UI_BUS["commands"] = _UI_BUS["commands"][-40:]
        return item
