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
from . import capabilities
from .routes.schemas import (
    OpenReq, FwScanReq, FwExtractReq, FwDeepReq, FwDiffReq,
    PopupTaskRequest, PopupReserveReq, PopupLaunchReq, PopupStopReq,
    ModelOpenReq, ModelEditReq, ModelPatchReq, ModelSelfTestReq,
    ModelTestCfgReq, ModelRunReq, SaveReq, RenameReq, CommentReq,
    LoadReq, RunReq, EmuStartReq, ProjectCreateReq, ProjectUpdateReq,
    PipelineReq, EvidenceVerifyReq, AddressSpaceUpdateReq,
    EvidenceSqliteExportReq, AuthExchangeReq, PipelineResumeReq,
    ExtensionRunReq, PipelineDiffReq, ProjectAttachReq, BreakReq,
    MemReadReq, MemWriteReq, RegWriteReq, EvalReq, SettingsReq,
    PatchReq, ExportReq, BreakCondReq, BreakEnableReq, BreakIgnoreReq,
    WatchReq, ThreadReq, FrameReq, DisasmAtReq, DebugDecompileReq,
    AttachReq, FwOffsetReq, FwStringsReq, HwMapLoadReq, HwMapCorrelateReq,
    ProbeReq, HwOpenReq, HwCrossReq, HwSerialProbeReq, HwViewReq,
    McpStartReq, McpCallReq, AgentChatReq, AgentConfigReq, AgentTestReq,
    AgentApproveReq, AgentQuickReq, UiContextReq, UiCommandReq,
)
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



# ----------------------------- model shared state & path helpers -----------------------------

_model_cache = {}
MODEL_TEST_PATH = DATA / "model_test.json"
_ui_bus_lock = threading.Lock()
_UI_BUS = {
    "ctx_seq": 0,
    "context": {},
    "cmd_seq": 0,
    "commands": [],
}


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



# ----------------------------- modular domain route registrations -----------------------------
import sys as _sys
from .routes import (
    agent_routes as _agent_routes,
    debug_routes as _debug_routes,
    evidence_routes as _evidence_routes,
    hardware_routes as _hardware_routes,
    model_routes as _model_routes,
    static_fw_routes as _static_fw_routes,
)

_srv_mod = _sys.modules[__name__]
for _reg_mod in (
    _static_fw_routes,
    _model_routes,
    _debug_routes,
    _hardware_routes,
    _evidence_routes,
    _agent_routes,
):
    globals().update(_reg_mod.register(app, _srv_mod))
