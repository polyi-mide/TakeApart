"""MCP, Agent assistant, popup task leases, device projects, and UI sync bus routes."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import HTTPException

from .schemas import (
    AgentApproveReq,
    AgentChatReq,
    AgentConfigReq,
    AgentQuickReq,
    AgentTestReq,
    McpCallReq,
    McpStartReq,
    PopupLaunchReq,
    PopupReserveReq,
    PopupStopReq,
    ProjectAttachReq,
    ProjectCreateReq,
    ProjectUpdateReq,
    UiCommandReq,
    UiContextReq,
)


def register(app, srv) -> dict:
    """Register ``/api/mcp/*``, ``/api/agent/*``, ``/api/ui/*``, and ``/api/projects/*``."""

    @app.get("/api/mcp/status")
    def mcp_status():
        return srv.mcp.status()

    @app.post("/api/mcp/start")
    def mcp_start(req: McpStartReq):
        try:
            return srv.mcp.start(req.name)
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/mcp/stop")
    def mcp_stop(req: McpStartReq):
        try:
            return srv.mcp.stop(req.name)
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/mcp/reload")
    def mcp_reload():
        return srv.mcp.reload()

    @app.post("/api/mcp/call")
    def mcp_call(req: McpCallReq):
        try:
            info = srv.mcp.tool_info(req.server, req.tool)
            if info is None:
                raise RuntimeError("MCP 工具不存在或服务尚未启动")
            if not info.get("trusted_read_only"):
                raise RuntimeError("MCP 工具未被本地只读 allowlist 信任，必须通过分析助手审批后调用")
            return srv.mcp.call(req.server, req.tool, req.arguments or {})
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/agent/state")
    def agent_state(since: int = 0):
        return srv.agent.state(since)

    @app.get("/api/agent/skills")
    def agent_skills(query: str = ""):
        if len(query or "") > srv.reverse_skills.MAX_QUERY_CHARS:
            raise HTTPException(status_code=413, detail="技能查询过长")
        if query.strip():
            return srv.reverse_skills.plan(query, {
                "has_static": bool(srv.static.meta),
                "has_hardware": bool(srv.hw is not None and getattr(srv.hw, "path", "")),
                "has_firmware": bool(srv.agent._firmware_context.get("path")
                                     or srv.agent._firmware_context.get("dir")),
            })
        return {"skills": srv.reverse_skills.catalog(), "offline_only": True}

    @app.get("/api/agent/config")
    def agent_config_get():
        return {"config": srv.agent.masked_config(), "brain": srv.agent.brain_status()}

    @app.post("/api/agent/config")
    def agent_config_set(req: AgentConfigReq):
        patch = {}
        current_cfg = srv.agent.load_config()
        current_provider = str(current_cfg.get("provider") or "openai")
        next_provider = req.provider or current_provider
        next_base = req.base_url if req.base_url is not None else current_cfg.get("base_url")
        if req.provider:
            if req.provider not in ("openai", "cli", "mock"):
                raise HTTPException(status_code=400, detail="provider 必须是 openai/cli/mock；内置 0.5B 本地模型已移除")
            patch["provider"] = req.provider
        current_base = current_cfg.get("base_url")
        endpoint_changed = (
            (req.provider is not None and req.provider != current_provider)
            or (req.base_url is not None and req.base_url.strip() != str(current_base or "").strip())
        )
        if (endpoint_changed and next_provider == "openai" and not srv._is_local_base(next_base)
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
                    detail="关闭写操作确认需要二次确认（请求体带 ack_disable_guard=true，界面里会弹出确认框）",
                )
            patch["confirm_writes"] = bool(req.confirm_writes)
        if req.share_full_results is not None:
            effective_provider = req.provider or current_provider
            effective_base = req.base_url if req.base_url is not None else current_cfg.get("base_url")
            if (req.share_full_results and effective_provider == "openai"
                    and not srv._is_local_base(effective_base)
                    and not req.ack_share_full_results):
                raise HTTPException(
                    status_code=400,
                    detail="允许向远程模型发送完整工具结果需要二次确认（请求体带 ack_share_full_results=true）",
                )
            patch["share_full_results"] = bool(req.share_full_results)
        try:
            srv.agent.save_config(patch)
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
        return {"config": srv.agent.masked_config(), "brain": srv.agent.brain_status()}

    @app.get("/api/agent/local")
    def agent_local_status():
        raise HTTPException(status_code=410, detail="内置 0.5B 本地模型已移除，请配置云端 OpenAI 兼容接口")

    @app.get("/api/agent/context")
    def agent_context(scope: str = "current_target", fw_path: Optional[str] = None, fw_dir: Optional[str] = None):
        try:
            if fw_path is not None or fw_dir is not None:
                srv.agent.set_firmware_context(fw_path or "", fw_dir or "")
            return srv.agent.context_preview(scope)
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
            return srv.agent.test_brain({
                "provider": req.provider or None,
                "base_url": req.base_url, "model": req.model,
                "cli_cmd": req.cli_cmd, "api_key": req.api_key,
            })
        except Exception as e:
            return {"ok": False, "detail": str(e)}

    @app.post("/api/agent/chat")
    def agent_chat(req: AgentChatReq):
        if srv.session_state.current_popup_role() == "observer":
            raise HTTPException(status_code=403, detail="观察者小窗仅可只读查看，不能发起对话任务")
        try:
            if len(req.text or "") > srv.MAX_AGENT_TEXT:
                raise HTTPException(status_code=413, detail=f"助手消息不能超过 {srv.MAX_AGENT_TEXT} 个字符")
            srv.session_state.registry.touch_workspace("agent")
            return srv.agent.chat(req.text, {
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
        if srv.session_state.current_popup_role() == "observer":
            raise HTTPException(status_code=403, detail="观察者小窗仅可只读查看，不能执行快速剖析")
        provided = req is not None
        req = req or AgentQuickReq()
        task_id = srv.session_state.registry.begin_task(
            "agent", "agent_quick", popup_task=req.popup_task, target_path=req.fw_path or "",
        )
        try:
            if provided:
                srv.agent.set_firmware_context(req.fw_path, req.fw_dir)
            res = srv.agent.quick_overview(req.scope, popup_task=req.popup_task)
            srv.session_state.registry.finish_task(task_id, "succeeded")
            return res
        except InterruptedError as e:
            srv.session_state.registry.finish_task(task_id, "cancelled", error_code="TA_ERR_TASK_CANCELLED")
            raise HTTPException(status_code=409, detail=str(e) or "快速剖析已取消") from e
        except HTTPException as e:
            srv.session_state.registry.finish_task(
                task_id, "failed", error_code=srv.errors.error_code_for(e.status_code, e.detail),
            )
            raise
        except Exception as e:
            msg = str(e)
            code = 409 if "小窗" in msg else 400
            srv.session_state.registry.finish_task(
                task_id, "failed", error_code=srv.errors.error_code_for(code, msg),
            )
            raise HTTPException(status_code=code, detail=msg)

    @app.post("/api/agent/approve")
    def agent_approve(req: AgentApproveReq):
        try:
            return srv.agent.approve(req.id, req.approve)
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/ui/popup-reserve")
    def popup_reserve(req: Optional[PopupReserveReq] = None):
        req = req or PopupReserveReq()
        eff_role = srv.session_state.current_popup_role()
        role = "observer" if eff_role == "observer" else (req.role or "owner")
        try:
            task = srv.popup_tasks.reserve(
                role=role,
                owner_id=req.owner_id or srv.session_state.current_session_id(),
                kind=req.kind,
            )
            return {"popup_task": task, "role": role}
        except RuntimeError as exc:
            status = 403 if "观察者" in str(exc) else 429
            raise HTTPException(status_code=status, detail=str(exc)) from exc

    @app.post("/api/ui/popup-launch")
    def popup_launch_create(req: PopupLaunchReq):
        try:
            ticket = srv.popup_tasks.create_launch_ticket(
                req.kind, req.path, role=req.role, session_id=srv.session_state.current_session_id(),
            )
            return {"launch_id": ticket, "expires_in": srv.popup_tasks.LAUNCH_TICKET_TTL}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/ui/popup-launch/{launch_id}")
    def popup_launch_consume(launch_id: str):
        data = srv.popup_tasks.consume_launch_ticket(launch_id)
        if data is None:
            raise HTTPException(status_code=404, detail="小窗启动票据无效或已过期")
        return data

    @app.post("/api/ui/popup-heartbeat")
    def popup_heartbeat(req: PopupStopReq):
        return {"active": srv.popup_tasks.renew(req.popup_task)}

    def _expire_popup_tasks():
        for task in srv.popup_tasks.expire():
            srv.agent.stop(popup_task=task)
            srv._model_runner_stop(wait=0, popup_task=task)

    @app.post("/api/ui/popup-stop")
    def popup_stop(req: PopupStopReq):
        task = req.popup_task
        agent_res = srv.agent.stop(popup_task=task)
        model_res = srv._model_runner_stop(popup_task=task)
        cancelled_lease = srv.popup_tasks.cancel(task)
        return {
            **agent_res,
            **model_res,
            "cancelled": bool(cancelled_lease or agent_res.get("stopping") or model_res.get("stopped")),
        }

    @app.post("/api/agent/stop")
    def agent_stop():
        return srv.agent.stop()

    @app.post("/api/agent/reset")
    def agent_reset():
        try:
            return srv.agent.reset()
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/agent/export")
    def agent_export():
        try:
            return srv.agent.export_markdown()
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/agent/sessions/clear")
    def agent_sessions_clear():
        return srv.agent.clear_sessions()

    @app.get("/api/projects")
    def projects_list():
        return srv.projects.list()

    @app.post("/api/projects")
    def projects_create(req: ProjectCreateReq):
        try:
            return srv.projects.create(req.name)
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/projects/{pid}")
    def projects_get(pid: str):
        try:
            return srv.projects.get(pid)
        except RuntimeError as e:
            raise HTTPException(status_code=404, detail=str(e))

    @app.post("/api/projects/{pid}")
    def projects_update(pid: str, req: ProjectUpdateReq):
        try:
            return srv.projects.update(pid, req.model_dump(exclude_unset=True))
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/projects/{pid}/attach")
    def projects_attach(pid: str, req: ProjectAttachReq):
        try:
            return srv.projects.attach(pid, req.kind, req.path)
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.delete("/api/projects/{pid}")
    def projects_delete(pid: str):
        try:
            return srv.projects.delete(pid)
        except RuntimeError as e:
            raise HTTPException(status_code=404, detail=str(e))

    @app.get("/api/ui/sync")
    def ui_sync_get(since_cmd: int = 0):
        with srv._ui_bus_lock:
            cmds = [c for c in srv._UI_BUS["commands"] if c["seq"] > int(since_cmd)]
            return {
                "session_id": srv.session_state.current_session_id(),
                "popup_role": srv.session_state.current_popup_role(),
                "ctx_seq": srv._UI_BUS["ctx_seq"],
                "context": dict(srv._UI_BUS["context"]),
                "cmd_seq": srv._UI_BUS["cmd_seq"],
                "commands": cmds,
            }

    @app.post("/api/ui/context")
    def ui_context_set(req: UiContextReq):
        if srv.session_state.current_popup_role() == "observer":
            raise HTTPException(status_code=403, detail="观察者小窗不能修改主窗口上下文")
        with srv._ui_bus_lock:
            srv._UI_BUS["ctx_seq"] += 1
            ctx = req.model_dump()
            ctx["source_session"] = srv.session_state.current_session_id()
            srv._UI_BUS["context"] = ctx
            return {"ctx_seq": srv._UI_BUS["ctx_seq"], "session_id": ctx["source_session"]}

    @app.post("/api/ui/command")
    def ui_command_push(req: UiCommandReq):
        act = str(req.action or "").strip()
        if not act:
            raise HTTPException(status_code=400, detail="缺少 action")
        if len(act) > 160 or len(json.dumps(req.payload or {}, ensure_ascii=False)) > srv.MAX_UI_PAYLOAD_BYTES:
            raise HTTPException(status_code=413, detail="UI 命令负载超过上限")
        with srv._ui_bus_lock:
            srv._UI_BUS["cmd_seq"] += 1
            item = {"seq": srv._UI_BUS["cmd_seq"], "action": act, "payload": dict(req.payload or {})}
            srv._UI_BUS["commands"].append(item)
            if len(srv._UI_BUS["commands"]) > 40:
                srv._UI_BUS["commands"] = srv._UI_BUS["commands"][-40:]
            return item

    return {
        "_expire_popup_tasks": _expire_popup_tasks,
        "mcp_status": mcp_status,
        "mcp_start": mcp_start,
        "mcp_stop": mcp_stop,
        "mcp_reload": mcp_reload,
        "mcp_call": mcp_call,
        "agent_state": agent_state,
        "agent_skills": agent_skills,
        "agent_config_get": agent_config_get,
        "agent_config_set": agent_config_set,
        "agent_local_status": agent_local_status,
        "agent_context": agent_context,
        "agent_local_prepare": agent_local_prepare,
        "agent_local_stop": agent_local_stop,
        "agent_test": agent_test,
        "agent_chat": agent_chat,
        "agent_quick": agent_quick,
        "agent_approve": agent_approve,
        "popup_reserve": popup_reserve,
        "popup_launch_create": popup_launch_create,
        "popup_launch_consume": popup_launch_consume,
        "popup_heartbeat": popup_heartbeat,
        "popup_stop": popup_stop,
        "agent_stop": agent_stop,
        "agent_reset": agent_reset,
        "agent_export": agent_export,
        "agent_sessions_clear": agent_sessions_clear,
        "projects_list": projects_list,
        "projects_create": projects_create,
        "projects_get": projects_get,
        "projects_update": projects_update,
        "projects_attach": projects_attach,
        "projects_delete": projects_delete,
        "ui_sync_get": ui_sync_get,
        "ui_context_set": ui_context_set,
        "ui_command_push": ui_command_push,
    }
