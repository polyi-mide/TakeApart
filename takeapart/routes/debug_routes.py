"""Dynamic debugging, hardware probe, emulator, auth exchange, and ChipKB routes."""

from __future__ import annotations

import copy
import re
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import JSONResponse

from .schemas import (
    AttachReq,
    AuthExchangeReq,
    BreakCondReq,
    BreakEnableReq,
    BreakIgnoreReq,
    BreakReq,
    DebugDecompileReq,
    DisasmAtReq,
    EmuStartReq,
    EvalReq,
    FrameReq,
    LoadReq,
    MemReadReq,
    MemWriteReq,
    ProbeReq,
    RegWriteReq,
    RunReq,
    ThreadReq,
    WatchReq,
)


def register(app, srv) -> dict:
    """Register debug, probe, emulator, auth, and ChipKB routes."""

    @app.get("/api/debug/state")
    def debug_state(force: int = 0):
        snap = srv._guard(srv.gdb.snapshot, bool(force))
        if srv.bridge.remote and snap.get("remote") == srv.bridge.remote:
            snap["probe_entry"] = srv.bridge.entry
            proc = srv.bridge.proc
            if proc is not None and proc.poll() is not None:
                snap["probe_error"] = "探针服务已退出，正在释放调试会话"
        elif srv.bridge.fault and not snap.get("active"):
            snap["probe_fault"] = srv.bridge.fault
        snap["delta"] = srv.DELTA["value"]
        if snap.get("stopped") and not snap.get("exited") and srv.DELTA["value"] is None:
            meta = srv.static.meta
            key = (snap.get("stop_seq"), meta.get("path") if meta else None)
            if not srv.static.busy() and srv.DELTA.get("key") != key:
                srv.DELTA["key"] = key
                same = False
                if meta and snap.get("file"):
                    try:
                        same = Path(meta.get("path", "")).name.lower() == Path(snap["file"]).name.lower()
                    except Exception:
                        same = False
                if same:
                    try:
                        runtime = srv._parse_addr(srv.gdb.evaluate("&main"))
                        found = srv.static.call("lookup", {"name": "main"})
                        srv.DELTA["value"] = runtime - int(found["ea"])
                        snap["delta"] = srv.DELTA["value"]
                    except Exception:
                        pass
                    if srv.DELTA["value"] is None and snap.get("pid"):
                        try:
                            base = srv._module_base(int(snap["pid"]), Path(meta.get("path", "")).name)
                            if base is not None:
                                srv.DELTA["value"] = base - int(meta.get("base") or 0)
                                snap["delta"] = srv.DELTA["value"]
                        except Exception:
                            pass
                    if srv.DELTA["value"] is None and srv.static.busy():
                        srv.DELTA["key"] = None
        return snap

    @app.get("/api/debug/probe")
    def probe_info():
        try:
            mcus = srv.hw.debug().get("mcu", []) if srv.hw.path else []
        except RuntimeError:
            mcus = []
        return {
            "tools": srv.probe.detect(),
            "gdb": srv._find_gdb_multiarch(),
            "targets": srv.probe.suggestions(mcus),
            "remote": srv.bridge.remote,
        }

    def _check_read_sensitive_guard(addr_raw, length: int, confirm_side_effect: bool):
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
        with srv._hwmap_lock:
            hdata = srv._hwmap_state["data"]
        family_hint = str((srv.static.meta or {}).get("proc") or "") if srv.static.meta else ""
        hits = srv.svd_dtb.find_read_sensitive_registers(hdata, parsed, length, family=family_hint)
        if hits and not confirm_side_effect:
            names = ", ".join(
                f"{h['name']}@{h['addr_hex']}({h.get('read_action') or 'side-effect'})"
                for h in hits[:4]
            )
            resp = JSONResponse(
                status_code=409,
                content={
                    "detail": (
                        f"目标地址命中具有读取副作用的硬件寄存器：{names}。"
                        "读取可能清空 RX FIFO 或粘滞状态位；如确需读取请显式确认（confirm_side_effect=true）。"
                    ),
                    "error_code": "TA_READ_SENSITIVE_REGISTER",
                    "requires_confirmation": True,
                    "read_sensitive_registers": hits,
                },
            )
            return hits, resp
        return hits, None

    def _check_write_side_effect_guard(addr_raw, length: int, confirm_side_effect: bool,
                                       write_data: str = ""):
        parsed = srv.debug_guards.parse_address(addr_raw)
        if parsed is None or parsed < 0:
            return [], None
        with srv._hwmap_lock:
            hdata = copy.deepcopy(srv._hwmap_state.get("data"))
        family_hint = str((srv.static.meta or {}).get("proc") or "") if srv.static.meta else ""
        hw_model = getattr(srv.hw, "model", None) if getattr(srv.hw, "path", "") else None
        board_pins = {}
        try:
            if hw_model:
                board_pins = srv.svd_dtb.board_pins_for_hwmap(hdata, hw_model)
        except Exception:
            board_pins = {}
        hits = srv.debug_guards.find_write_side_effects(
            hdata, parsed, length,
            family=family_hint,
            board_pins=board_pins,
            write_data=write_data,
            hw_model=hw_model,
        )
        if hits and not confirm_side_effect:
            names = ", ".join(
                f"{h['name']}@{h['addr_hex']}({h['reason']})" for h in hits[:4]
            )
            trace_notes = [
                h.get("physical_summary") for h in hits[:3] if h.get("physical_summary")
            ]
            extra = f" 物理去向：{'；'.join(trace_notes)}。" if trace_notes else ""
            resp = JSONResponse(
                status_code=409,
                content={
                    "detail": (
                        f"目标地址命中可能改变硬件状态的寄存器：{names}。{extra}"
                        "写入可能复位、电源切换、清除状态或触发安全器件动作；如确需写入请显式确认（confirm_side_effect=true）。"
                    ),
                    "error_code": "TA_WRITE_SIDE_EFFECT",
                    "requires_confirmation": True,
                    "write_side_effects": hits,
                },
            )
            return hits, resp
        return hits, None

    @app.post("/api/auth/exchange")
    def auth_exchange(req: AuthExchangeReq):
        tok = srv.session_auth.redeem_bootstrap_code(req.code)
        if not tok:
            raise HTTPException(status_code=403, detail="一次性启动码无效、已使用或已过期")
        return {"token": tok}

    @app.get("/api/chipkb")
    def api_chipkb_manifest():
        return srv.chip_kb.kb_manifest()

    @app.post("/api/chipkb/reload")
    def api_chipkb_reload():
        return srv.chip_kb.reload_kb()

    @app.get("/api/debug/probe/register")
    def probe_register(addr: int, confirm_side_effect: bool = False):
        if not 0 <= addr <= 0xfffffffc or addr % 4:
            raise HTTPException(400, "请输入 4 字节对齐的 32 位地址")
        rs_hits, blocked = srv._check_read_sensitive_guard(addr, 4, confirm_side_effect)
        if blocked is not None:
            return blocked
        with srv.bridge.lock, srv.gdb._lock:
            if not srv.bridge.proc or srv.bridge.proc.poll() is not None or srv.gdb.remote != srv.bridge.remote:
                raise HTTPException(409, "探针已断开")
            if not srv.gdb.stopped or srv.gdb.running or srv.gdb.exited:
                return {"value": None}
            data = srv._guard(srv.gdb.mem_read, hex(addr), 4)
            if data["size"] != 4:
                raise HTTPException(502, "未读到完整的 32 位寄存器")
            out = {"value": "0x" + bytes.fromhex(data["hex"])[::-1].hex().upper()}
            if rs_hits:
                out["side_effect_warnings"] = rs_hits
            return out

    @app.post("/api/debug/probe/cancel")
    def probe_cancel():
        return {"cancelled": srv.bridge.cancel()}

    @app.post("/api/debug/probe")
    def probe_connect(req: ProbeReq):
        if not srv.bridge.lock.acquire(timeout=3.0):
            raise HTTPException(409, "正在处理另一个调试请求")
        try:
            try:
                snap = srv.bridge.connect(srv.gdb, srv._find_gdb_multiarch(), req)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            except (RuntimeError, OSError) as exc:
                raise HTTPException(409, str(exc)) from exc
            srv._reset_delta()
            return snap
        finally:
            srv.bridge.lock.release()

    def _debug_load(req):
        cfg = srv._load_settings()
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
            if path_obj.stat().st_size > srv.MAX_STATIC_OPEN_BYTES:
                raise HTTPException(status_code=413, detail="调试目标超过 2 GiB 上限")
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"无法读取调试目标: {exc}") from exc
        arch = req.arch or srv._arch_from_meta(srv.static.meta)
        remote = (cfg.get("remote", "") if req.remote is None else req.remote).strip()
        try:
            remote = srv.validate_remote_target(remote)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        gdb_cmd = srv._gdb_for_target(cfg.get("gdb_cmd") or srv._detect_gdb(), arch, remote)
        srv._reset_delta()
        try:
            if srv.gdb.active and getattr(srv.gdb, "last_cmd", None) not in (None, gdb_cmd):
                srv.gdb.stop_session()
            srv.gdb.start(gdb_cmd)
            srv.gdb.last_cmd = gdb_cmd
            srv.gdb.load(path, remote, arch)
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
        if req.remote is not None:
            cfg["remote"] = remote
        srv._save_settings(cfg)
        return srv.gdb.snapshot()

    @app.post("/api/debug/load")
    def debug_load(req: LoadReq):
        with srv.bridge.lock:
            if srv.bridge.proc:
                raise HTTPException(409, "请先结束硬件探针调试")
            return srv._debug_load(req)

    def _reject_unsafe_debug_expr(expr: str):
        text = str(expr or "").strip()
        if len(text) > 8192:
            raise HTTPException(status_code=413, detail="调试表达式超过 8 KiB 上限")
        if re.search(r"(?i)(?:\$_shell\b|\bpython(?:-interactive)?\b|\bshell\b)", text):
            raise HTTPException(status_code=403, detail="调试表达式包含被禁止的主机命令能力")
        if srv.expr_may_have_side_effects(text):
            raise HTTPException(status_code=403, detail="调试表达式可能修改目标或调用函数，直接接口已拒绝")
        return text

    def _debug_guard(fn, *args, **kwargs):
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
        cwd = srv._validate_debug_io_path(req.cwd, "工作目录") if req.cwd.strip() else ""
        stdin = srv._validate_debug_io_path(req.stdin, "stdin 文件") if req.stdin.strip() else ""
        return _debug_guard(srv.gdb.run, req.args, cwd, stop_at_main=True, stdin_file=stdin)

    @app.post("/api/debug/interrupt")
    def debug_interrupt():
        return _debug_guard(srv.gdb.interrupt)

    @app.post("/api/debug/continue")
    def debug_continue():
        return _debug_guard(srv.gdb.cont)

    @app.post("/api/debug/step/{mode}")
    def debug_step(mode: str):
        if mode not in ("in", "over", "out", "stepi", "nexti"):
            raise HTTPException(status_code=400, detail="mode 必须是 in/over/out/stepi/nexti")
        return _debug_guard(srv.gdb.step, mode)

    @app.post("/api/debug/break")
    def debug_break(req: BreakReq):
        return _debug_guard(srv.gdb.break_insert, req.spec)

    @app.delete("/api/debug/break/{number}")
    def debug_break_delete(number: int):
        return _debug_guard(srv.gdb.break_delete, number)

    @app.post("/api/debug/break/condition")
    def debug_break_condition(req: BreakCondReq):
        if str(req.cond or "").strip():
            _reject_unsafe_debug_expr(req.cond)
        return _debug_guard(srv.gdb.break_condition, req.number, req.cond)

    @app.post("/api/debug/break/enable")
    def debug_break_enable(req: BreakEnableReq):
        return _debug_guard(srv.gdb.break_enable, req.number, req.enabled)

    @app.post("/api/debug/break/ignore")
    def debug_break_ignore(req: BreakIgnoreReq):
        return _debug_guard(srv.gdb.break_ignore, req.number, req.count)

    @app.post("/api/debug/watch")
    def debug_watch(req: WatchReq):
        _reject_unsafe_debug_expr(req.expr)
        return _debug_guard(srv.gdb.break_watch, req.expr, req.kind)

    @app.post("/api/debug/thread")
    def debug_thread(req: ThreadReq):
        return _debug_guard(srv.gdb.thread_select, req.id)

    @app.post("/api/debug/frame")
    def debug_frame(req: FrameReq):
        return _debug_guard(srv.gdb.frame_select, req.level)

    @app.post("/api/debug/disasm")
    def debug_disasm(req: DisasmAtReq):
        addr_text = str(req.addr or "").strip()
        try:
            int(addr_text, 0)
        except ValueError:
            _reject_unsafe_debug_expr(addr_text)
        return _debug_guard(srv.gdb.disasm_at, req.addr, req.count)

    @app.post("/api/debug/decompile")
    def debug_decompile(req: DebugDecompileReq):
        return _debug_guard(srv.dbg_decomp.decompile, srv.gdb, req.addr)

    @app.get("/api/proc/list")
    def proc_list():
        return srv._guard(lambda: {"processes": srv._list_processes()})

    @app.post("/api/debug/attach")
    def debug_attach(req: AttachReq):
        srv._reject_unsafe_attach_pid(req.pid)
        with srv.bridge.lock:
            if srv.bridge.proc:
                raise HTTPException(status_code=409, detail="请先结束硬件探针调试")
            return _debug_guard(srv.gdb.attach_pid, req.pid)

    @app.post("/api/debug/mem/read")
    def debug_mem_read(req: MemReadReq):
        rs_hits, blocked = srv._check_read_sensitive_guard(req.addr, req.len, req.confirm_side_effect)
        if blocked is not None:
            return blocked
        res = _debug_guard(srv.gdb.mem_read, req.addr, req.len)
        if rs_hits and isinstance(res, dict):
            res = dict(res)
            res["side_effect_warnings"] = rs_hits
        return res

    @app.post("/api/debug/mem/write")
    def debug_mem_write(req: MemWriteReq):
        hex_len = len(re.sub(r"[^0-9a-fA-F]", "", req.data or ""))
        if hex_len // 2 > srv.MAX_MEM_WRITE_BYTES:
            raise HTTPException(status_code=413,
                                detail=f"单次内存写入不能超过 {srv.MAX_MEM_WRITE_BYTES // 1024} KiB")
        side_effects, blocked = srv._check_write_side_effect_guard(
            req.addr, max(1, hex_len // 2), req.confirm_side_effect, write_data=req.data or "",
        )
        if blocked is not None:
            return blocked
        result = _debug_guard(srv.gdb.mem_write, req.addr, req.data)
        if side_effects and isinstance(result, dict):
            result = dict(result)
            result["side_effect_warnings"] = side_effects
        return result

    @app.post("/api/debug/reg/write")
    def debug_reg_write(req: RegWriteReq):
        if srv.debug_guards.register_name_requires_confirmation(req.name) and not req.confirm_side_effect:
            raise HTTPException(
                status_code=409,
                detail="写入 CPU 控制寄存器可能改变执行流或异常屏蔽，请显式确认（confirm_side_effect=true）",
                headers={"X-TakeApart-Error-Code": "TA_WRITE_SIDE_EFFECT"},
            )
        return _debug_guard(srv.gdb.reg_write, req.name, req.value)

    @app.post("/api/debug/eval")
    def debug_eval(req: EvalReq):
        expr = _reject_unsafe_debug_expr(req.expr)
        return {"value": _debug_guard(srv.gdb.evaluate, expr)}

    @app.post("/api/debug/stop")
    def debug_stop():
        srv.bridge.cancel()
        try:
            with srv.bridge.lock:
                try:
                    return srv.gdb.stop_session()
                finally:
                    srv.bridge.stop()
        finally:
            srv._reset_delta()
            try:
                srv.dbg_decomp.shutdown()
            except Exception:
                pass
            srv.lifecycle.trim_process_memory()

    # ----------------------------- emulator (qemu-user) -----------------------------

    @app.get("/api/emu/status")
    def emu_status():
        out = srv.emu.status()
        out["install"] = srv.emu_install.status()
        return out

    @app.post("/api/emu/install-gdb")
    def emu_install_gdb():
        try:
            return {"install": srv.emu_install.start_install()}
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/emu/elf")
    def emu_elf(path: str = ""):
        try:
            return srv.elf_info(path)
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/emu/start")
    def emu_start(req: EmuStartReq):
        try:
            return srv.emu.start(req.elf, req.qemu, req.port, req.sysroot)
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/emu/stop")
    def emu_stop():
        return srv.emu.stop()

    return {
        "_check_read_sensitive_guard": _check_read_sensitive_guard,
        "_check_write_side_effect_guard": _check_write_side_effect_guard,
        "_debug_load": _debug_load,
        "_reject_unsafe_debug_expr": _reject_unsafe_debug_expr,
        "_debug_guard": _debug_guard,
        "debug_state": debug_state,
        "probe_info": probe_info,
        "auth_exchange": auth_exchange,
        "api_chipkb_manifest": api_chipkb_manifest,
        "api_chipkb_reload": api_chipkb_reload,
        "probe_register": probe_register,
        "probe_cancel": probe_cancel,
        "probe_connect": probe_connect,
        "debug_load": debug_load,
        "debug_run": debug_run,
        "debug_interrupt": debug_interrupt,
        "debug_continue": debug_continue,
        "debug_step": debug_step,
        "debug_break": debug_break,
        "debug_break_delete": debug_break_delete,
        "debug_break_condition": debug_break_condition,
        "debug_break_enable": debug_break_enable,
        "debug_break_ignore": debug_break_ignore,
        "debug_watch": debug_watch,
        "debug_thread": debug_thread,
        "debug_frame": debug_frame,
        "debug_disasm": debug_disasm,
        "debug_decompile": debug_decompile,
        "proc_list": proc_list,
        "debug_attach": debug_attach,
        "debug_mem_read": debug_mem_read,
        "debug_mem_write": debug_mem_write,
        "debug_reg_write": debug_reg_write,
        "debug_eval": debug_eval,
        "debug_stop": debug_stop,
        "emu_status": emu_status,
        "emu_install_gdb": emu_install_gdb,
        "emu_elf": emu_elf,
        "emu_start": emu_start,
        "emu_stop": emu_stop,
    }
