"""Hardware CAD (Altium / KiCad / PDF) and DTB/SVD hardware-map routes."""

from __future__ import annotations

from fastapi import HTTPException
from fastapi.responses import Response

from .schemas import (
    HwCrossReq,
    HwMapCorrelateReq,
    HwMapLoadReq,
    HwOpenReq,
    HwSerialProbeReq,
    HwViewReq,
)


def register(app, srv) -> dict:
    """Register ``/api/hw/*`` and ``/api/hwmap/*`` routes."""

    @app.post("/api/hwmap/load")
    def hwmap_load(req: HwMapLoadReq):
        src = srv._require_file(req.path)
        try:
            return srv._hwmap_load_and_apply(src, offset=int(req.offset or 0), apply_static=bool(req.apply_static))
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"加载设备树/SVD 失败: {e}")

    @app.post("/api/hwmap/correlate")
    def hwmap_correlate(req: HwMapCorrelateReq):
        """Read-only SVD <-> DTB/DTSI physical base-address cross-check."""
        if req.path_a.strip() or req.path_b.strip():
            if not (req.path_a.strip() and req.path_b.strip()):
                raise HTTPException(status_code=400, detail="请同时提供 SVD 与设备树（.dtb/.dts/.dtsi）两份文件路径")
            src_a = srv._require_file(req.path_a)
            src_b = srv._require_file(req.path_b)
            try:
                map_a = srv.svd_dtb.load_hw_map(src_a, offset=int(req.offset_a or 0))
                map_b = srv.svd_dtb.load_hw_map(src_b, offset=int(req.offset_b or 0))
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"加载设备树/SVD 失败: {e}")
            pair = srv.svd_dtb.correlate_svd_dt(map_a, map_b)
            if not pair:
                raise HTTPException(status_code=400, detail="需要一份 CMSIS-SVD (.svd) 与一份设备树 (.dtb/.dts/.dtsi) 才能执行基址核对")
            return pair
        with srv._hwmap_lock:
            pair = srv.svd_dtb.correlate_svd_dt(srv._hwmap_state.get("svd_peer"), srv._hwmap_state.get("dt_peer"))
        if not pair:
            raise HTTPException(status_code=400, detail="尚未同时加载 SVD 与设备树；请传入两份路径，或先后通过 /api/hwmap/load 加载")
        return pair

    @app.get("/api/hwmap/state")
    def hwmap_state():
        with srv._hwmap_lock:
            hdata = srv._hwmap_state["data"]
            if hdata and srv.static.meta and not srv._hwmap_state["applied_static_path"] and srv.static.hwmap_overlay:
                srv._hwmap_state["applied_static_path"] = str((srv.static.meta or {}).get("path") or "")
        return srv._hwmap_snapshot()

    @app.post("/api/hwmap/apply")
    def hwmap_apply():
        if not srv.static.meta:
            raise HTTPException(status_code=400, detail="尚未打开静态分析目标；请先打开固件/ELF，或直接加载设备树后打开目标自动注入")
        if srv.static.busy():
            raise HTTPException(status_code=409, detail="静态引擎正在分析，请稍候")
        payload = srv._sync_hwmap_overlay()
        if not payload:
            raise HTTPException(status_code=400, detail="尚未加载设备树 (.dtb/.dts) 或 SVD (.svd)")
        inject_res = srv._guard(srv.static.call, "apply_hwmap", payload)
        with srv._hwmap_lock:
            srv._hwmap_state["applied_static_path"] = str((srv.static.meta or {}).get("path") or "")
            srv._hwmap_state["last_apply"] = inject_res
        srv.agent._invalidate_tool_cache()
        return srv._hwmap_snapshot(inject_res)

    @app.post("/api/hwmap/close")
    def hwmap_close():
        with srv._hwmap_lock:
            srv._hwmap_state["data"] = None
            srv._hwmap_state["dt_peer"] = None
            srv._hwmap_state["svd_peer"] = None
            srv._hwmap_state["applied_static_path"] = ""
            srv._hwmap_state["last_apply"] = None
            srv._hwmap_state["corr_cache"] = None
        srv.static.hwmap_overlay = None
        srv._clear_pipeline_cache()
        srv.agent._invalidate_tool_cache()
        srv.lifecycle.trim_process_memory()
        return {"closed": True}

    @app.post("/api/hw/view")
    def hw_view(req: HwViewReq):
        try:
            res = srv.hw.select_view(req.view)
            srv._invalidate_hwmap_corr_cache()
            return res
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/hw/locate")
    def hw_locate(designator: str = "", net: str = ""):
        try:
            return srv.hw.locate(designator=designator, net=net)
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/hw/open")
    def hw_open(req: HwOpenReq):
        res = srv._file_request(srv.hw.open, req.path)
        srv._invalidate_hwmap_corr_cache()
        srv._sync_hwmap_overlay()
        return res

    @app.get("/api/hw/state")
    def hw_state():
        return srv.hw.state()

    @app.get("/api/hw/svg")
    def hw_svg():
        try:
            return Response(content=srv.hw.svg(), media_type="image/svg+xml")
        except RuntimeError as e:
            raise HTTPException(status_code=404, detail=str(e))

    @app.get("/api/hw/preview")
    def hw_preview():
        try:
            return Response(content=srv.hw.preview(), media_type="image/png")
        except RuntimeError as e:
            raise HTTPException(status_code=404, detail=str(e))

    @app.post("/api/hw/close")
    def hw_close():
        srv.hw.reset()
        srv._invalidate_hwmap_corr_cache()
        srv._sync_hwmap_overlay()
        srv._clear_pipeline_cache()
        srv.agent._invalidate_tool_cache()
        srv.lifecycle.trim_process_memory()
        return {"closed": True}

    @app.get("/api/hw/debug")
    def hw_debug():
        return srv._guard(srv.hw.debug)

    @app.post("/api/hw/serial-probe")
    def hw_serial_probe(req: HwSerialProbeReq):
        if not req.confirm_read_only:
            raise HTTPException(status_code=400, detail="请确认这是固定命令集的只读串口探测")
        try:
            result = srv.serial_probe.probe(
                req.port, req.baud, username=req.username, password=req.password,
                include_dmesg=bool(req.include_dmesg),
            )
        except srv.serial_probe.SerialProbeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        with srv._hwmap_lock:
            hdata = srv._hwmap_state.get("data")
        if hdata and srv.hw.model:
            try:
                result["board_correlation"] = srv.svd_dtb.correlate_with_board(hdata, srv.hw.model, srv.hw.debug())
            except Exception:
                result["board_correlation"] = {"available": False, "items": [], "summary": {}}
        else:
            result["board_correlation"] = {
                "available": False, "items": [], "summary": {},
                "note": "请先打开原理图并加载设备树，再执行串口探测以生成软硬关联",
            }
        result["credentials_persisted"] = False
        return result

    @app.get("/api/hw/audit")
    def hw_audit():
        try:
            return srv.hw.audit()
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/hw/audit.md")
    def hw_audit_md():
        try:
            text = srv.hw.audit_markdown()
        except RuntimeError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return Response(
            content=text, media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-sch-audit.md"'},
        )

    @app.post("/api/hw/cross")
    def hw_cross(req: HwCrossReq):
        try:
            return srv.hw.cross(srv._canonical_path(req.firmware), srv._canonical_path(req.rootfs))
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/hw/cross.md")
    def hw_cross_md(firmware: str = "", rootfs: str = ""):
        try:
            text = srv.hw.cross_markdown(srv._canonical_path(firmware), srv._canonical_path(rootfs))
        except RuntimeError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return Response(
            content=text, media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-hw-cross.md"'},
        )

    @app.get("/api/hw/bom.csv")
    def hw_bom():
        try:
            text = srv.hw.bom_csv()
        except RuntimeError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return Response(
            content=text, media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-bom.csv"'},
        )

    return {
        "hwmap_load": hwmap_load,
        "hwmap_correlate": hwmap_correlate,
        "hwmap_state": hwmap_state,
        "hwmap_apply": hwmap_apply,
        "hwmap_close": hwmap_close,
        "hw_view": hw_view,
        "hw_locate": hw_locate,
        "hw_open": hw_open,
        "hw_state": hw_state,
        "hw_svg": hw_svg,
        "hw_preview": hw_preview,
        "hw_close": hw_close,
        "hw_debug": hw_debug,
        "hw_serial_probe": hw_serial_probe,
        "hw_audit": hw_audit,
        "hw_audit_md": hw_audit_md,
        "hw_cross": hw_cross,
        "hw_cross_md": hw_cross_md,
        "hw_bom": hw_bom,
    }
