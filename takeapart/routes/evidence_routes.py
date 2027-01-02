"""4-layer pipeline, evidence graph, schema/capabilities, and read-only extension routes."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Optional

from fastapi import HTTPException
from fastapi.responses import Response

from .schemas import (
    AddressSpaceUpdateReq,
    EvidenceSqliteExportReq,
    EvidenceVerifyReq,
    ExtensionRunReq,
    PipelineDiffReq,
    PipelineReq,
    PipelineResumeReq,
)


def register(app, srv) -> dict:
    """Register ``/api/pipeline/*``, ``/api/evidence/*``, ``/api/extensions/*``, and ``/api/capabilities``."""

    def _execute_pipeline(req: PipelineReq, *, resumed_from="") -> dict:
        task_id = srv.lifecycle.task_start("pipeline", "四层联动分析")
        try:
            kwargs = {
                "hw_engine": srv.hw,
                "hwmap_state": srv._hwmap_snapshot(),
                "static_engine": srv.static,
                "active_model_path": srv._current_model_path(),
                "board_path": req.board,
                "hwmap_path": req.hwmap,
                "firmware_path": req.firmware,
                "rootfs_path": req.rootfs,
                "model_paths": list(req.models or []),
                "address_space_override": req.address_space,
            }
            if getattr(req, "reg_table", ""):
                kwargs["user_reg_table_path"] = req.reg_table
            report = srv.pipeline.run_full_pipeline(**kwargs)
            session_id = ""
            try:
                request_doc = req.model_dump() if hasattr(req, "model_dump") else req.dict()
                manifest = srv.analysis_sessions.save(report, request=request_doc,
                                                      resumed_from=resumed_from)
                session_id = str(manifest.get("session_id") or "")[:32]
            except Exception:
                session_id = ""
            if session_id:
                report = dict(report)
                report["analysis_session"] = {"session_id": session_id, "format": 1}
                if resumed_from:
                    report["analysis_session"]["resumed_from"] = resumed_from
            with srv._pipeline_lock:
                srv._pipeline_state["report"] = report
                srv._pipeline_state["session_id"] = session_id
            srv.lifecycle.task_finish(task_id, "succeeded")
            return report
        except ValueError as exc:
            srv.lifecycle.task_finish(task_id, "failed", error=type(exc).__name__)
            raise HTTPException(400, str(exc)) from exc
        except TimeoutError:
            srv.lifecycle.task_finish(task_id, "timeout", error="分析超时")
            raise
        except Exception as exc:
            srv.lifecycle.task_finish(task_id, "failed", error=type(exc).__name__)
            raise

    @app.get("/api/capabilities")
    def api_capabilities():
        """Expose tiered capability maturity & schema negotiation metadata."""
        data = srv.capabilities.get_capability_matrix()
        data["schema_negotiation"] = srv.evidence_store.schema_negotiation()
        return data

    @app.post("/api/pipeline/run")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_run(req: PipelineReq):
        return srv._guard(srv._execute_pipeline, req)

    @app.post("/api/pipeline/diff")
    def pipeline_diff(req: PipelineDiffReq):
        return srv._guard(srv.version_diff.diff_reports, req.left, req.right, max_items=req.max_items)

    @app.get("/api/pipeline/state")
    def pipeline_get_state():
        with srv._pipeline_lock:
            rep = srv._pipeline_state["report"]
        if not rep:
            return {"available": False}
        out = dict(rep)
        out["available"] = True
        return out

    @app.get("/api/pipeline/sessions")
    def pipeline_sessions():
        return {"sessions": srv.analysis_sessions.list()}

    @app.get("/api/pipeline/sessions/{session_id}")
    def pipeline_session_get(session_id: str):
        try:
            return srv.analysis_sessions.load(session_id)
        except (FileNotFoundError, ValueError, OSError) as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    def _pipeline_resume_request(doc, *, allow_changed_inputs=False):
        raw = doc.get("request") if isinstance(doc, dict) else None
        if not isinstance(raw, dict):
            raise HTTPException(status_code=409, detail="分析会话没有可恢复的请求参数")
        fields = {}
        for key in ("board", "hwmap", "firmware", "rootfs", "reg_table"):
            value = raw.get(key, "")
            if not isinstance(value, str):
                value = ""
            value = srv._canonical_path(value) if value else ""
            if value and not (os.path.isfile(value) or os.path.isdir(value)):
                raise HTTPException(status_code=409, detail=f"恢复输入不存在: {key}")
            fields[key] = value
        if isinstance(raw.get("address_space"), dict):
            fields["address_space"] = dict(raw["address_space"])
        models = []
        raw_models = raw.get("models") if isinstance(raw.get("models"), list) else []
        for item in raw_models[:12]:
            if not isinstance(item, str) or not item:
                continue
            path = srv._canonical_path(item)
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
            path = srv._canonical_path(original)
            expected = row.get("digest")
            if not path or not expected:
                continue
            if row.get("complete") is False:
                sampled.append(path)
            current = srv.pipeline._source_identity(path)
            if not current or current.get("digest") != expected:
                changed.append(path or original)
        if (changed or sampled) and not allow_changed_inputs:
            raise HTTPException(
                status_code=409,
                detail={
                    "message": ("检测到会话输入变化，另有输入仅做了抽样校验。" if changed and sampled
                                else "检测到会话输入变化。" if changed
                                else "输入仅做了抽样校验，无法确认完整内容是否一致。"),
                    "changed_inputs": changed[:16],
                    "sampled_inputs": sampled[:16],
                },
            )
        return PipelineReq(**fields), changed

    def _extension_registry():
        roots = [srv.DATA]
        candidates = []
        try:
            candidates.append((srv.static.meta or {}).get("path"))
        except Exception:
            pass
        candidates.append(getattr(srv.hw, "path", ""))
        try:
            candidates.append((srv._hwmap_state.get("data") or {}).get("path"))
        except Exception:
            pass
        candidates.append(srv._current_model_path())
        for value in candidates:
            path = srv._canonical_path(value) if isinstance(value, str) and value else ""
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
        registry = srv.ReadonlyExtensionRegistry(unique)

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
            sink.add({
                "evidence_id": "ext-file-identity", "name": source.name,
                "size": total, "sha256": digest.hexdigest(),
                "complete": offset == total,
                "read_bytes": offset, "provenance": "observed",
            })

        def _read_text(source, limit=256 * 1024):
            size = min(source.size, limit)
            if size <= 0:
                return ""
            try:
                return source.read(0, size).decode("utf-8", "replace")
            except (OSError, UnicodeError, srv.ExtensionError):
                return ""

        def chip_hint(source, sink):
            text = (_read_text(source) + " " + source.name)[:256 * 1024]
            seen_k = set()
            for token in re.findall(r"[A-Za-z]{2,}[0-9][A-Za-z0-9-]{0,15}", text):
                profile = srv.chipdb.lookup_mcu(token)
                if not profile:
                    continue
                key = profile.get("matched_key") or token.upper()
                if key in seen_k:
                    continue
                seen_k.add(key)
                sink.add({
                    "evidence_id": "ext-chip-hint-" + key.lower(),
                    "candidate": token[:32], "matched_key": key,
                    "profile": profile, "provenance": "inferred",
                    "confidence": 0.72,
                })
                if len(seen_k) >= 8:
                    break
            if not seen_k:
                sink.add({
                    "evidence_id": "ext-chip-hint-unknown",
                    "candidate": None, "provenance": "unknown",
                    "reason": "未从受限文本前缀或文件名识别芯片型号",
                })

        def probe_recommendation(source, sink):
            text = (_read_text(source) + " " + source.name)[:256 * 1024]
            seen_k = set()
            for token in re.findall(r"[A-Za-z]{2,}[0-9][A-Za-z0-9-]{0,15}", text):
                profile = srv.chipdb.lookup_mcu(token)
                if not profile:
                    continue
                key = profile.get("matched_key") or token.upper()
                if key in seen_k:
                    continue
                seen_k.add(key)
                item = {"designator": "", "comment": token,
                        "pattern": token, "profile": profile}
                recs = srv.probe.suggestions([item])
                recommendation = recs[0] if recs else {
                    "label": token[:32], "chip": profile.get("family") or key,
                    "openocd": "", "jlink": token[:32], "pyocd": token[:32],
                    "manual_review": True,
                    "reason": "该芯片档案没有安全的通用 OpenOCD 目标名",
                }
                sink.add({
                    "evidence_id": "ext-probe-recommend-" + key.lower(),
                    "chip": profile, "recommendation": recommendation,
                    "provenance": "inferred", "confidence": 0.68,
                })
                if len(seen_k) >= 8:
                    break
            if not seen_k:
                sink.add({
                    "evidence_id": "ext-probe-recommend-unknown",
                    "provenance": "unknown",
                    "reason": "未识别芯片，未自动生成探针命令",
                })

        def report_summary(source, sink):
            raw = source.read(0, min(source.size, 8 * 1024 * 1024))
            try:
                report = json.loads(raw.decode("utf-8"))
            except (UnicodeError, ValueError, TypeError, srv.ExtensionError):
                sink.add({
                    "evidence_id": "ext-report-summary-invalid",
                    "provenance": "unknown", "reason": "输入不是受支持的 UTF-8 JSON 报告",
                })
                return
            if not isinstance(report, dict):
                sink.add({
                    "evidence_id": "ext-report-summary-invalid",
                    "provenance": "unknown", "reason": "报告顶层必须是对象",
                })
                return
            nodes = report.get("nodes") if isinstance(report.get("nodes"), list) else ()
            edges = report.get("edges") if isinstance(report.get("edges"), list) else ()
            sink.add({
                "evidence_id": "ext-report-summary",
                "keys": sorted(str(key)[:64] for key in list(report)[:64]),
                "node_count": min(len(nodes), 1000000),
                "edge_count": min(len(edges), 1000000),
                "truncated": len(raw) >= 8 * 1024 * 1024,
                "provenance": "observed",
            })

        registry.register(srv.ExtensionSpec(
            "file_identity", input_types=(), max_input_bytes=64 * 1024 * 1024,
            max_output_items=4, max_output_bytes=16 * 1024,
            evidence_kind="file_identity"), file_identity)
        registry.register(srv.ExtensionSpec(
            "chip_hint", input_types=("bin", "img", "dts", "txt", "json", "sch", "kicad_sch", "kicad_pcb"),
            max_input_bytes=8 * 1024 * 1024, max_output_items=16,
            max_output_bytes=128 * 1024, evidence_kind="chip_hint"), chip_hint)
        registry.register(srv.ExtensionSpec(
            "probe_recommendation", input_types=("bin", "img", "dts", "txt", "json", "sch", "kicad_sch", "kicad_pcb"),
            max_input_bytes=8 * 1024 * 1024, max_output_items=16,
            max_output_bytes=128 * 1024, evidence_kind="probe_recommendation"),
            probe_recommendation)
        registry.register(srv.ExtensionSpec(
            "report_summary", input_types=("json",), max_input_bytes=8 * 1024 * 1024,
            max_output_items=4, max_output_bytes=32 * 1024,
            evidence_kind="report_summary"), report_summary)
        return registry

    @app.get("/api/extensions")
    def extensions_list():
        return {"extensions": srv._extension_registry().describe()}

    def _extension_request_path(value):
        if not isinstance(value, str):
            raise HTTPException(status_code=400, detail="扩展输入路径必须是文本")
        raw = value.strip().strip('"')
        if not raw or len(raw) > 4096 or any(ord(ch) < 32 for ch in raw):
            raise HTTPException(status_code=400, detail="扩展输入路径无效或超过 4096 字符")
        canonical = srv._canonical_path(raw)
        if not canonical:
            raise HTTPException(status_code=400, detail="扩展输入路径无法解析")
        name = Path(canonical).name.casefold()
        if name in srv._EXTENSION_BLOCKED_NAMES or name.endswith(".tmp"):
            raise HTTPException(status_code=403, detail="扩展不能读取运行配置、令牌或临时文件")
        return canonical

    @app.post("/api/extensions/{name}")
    @srv._heavy_gate(srv._EXTENSION_HEAVY_GATE, "扩展分析并发已达上限，请稍候")
    def extension_run(name: str, req: ExtensionRunReq):
        path = _extension_request_path(req.path)
        task_id = srv.lifecycle.task_start("extension", "只读扩展 " + (name if isinstance(name, str) else ""))
        try:
            result = srv._extension_registry().run(name, path)
            srv.lifecycle.task_finish(task_id, "succeeded")
            return result
        except srv.ExtensionError as exc:
            srv.lifecycle.task_finish(task_id, "failed", error="扩展执行失败")
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            srv.lifecycle.task_finish(task_id, "failed", error=type(exc).__name__)
            raise

    @app.post("/api/pipeline/sessions/{session_id}/resume")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_session_resume(session_id: str, req: PipelineResumeReq = PipelineResumeReq()):
        try:
            doc = srv.analysis_sessions.load(session_id)
            resumed_id = str(doc.get("session_id") or "")[:32]
            pipeline_req, changed = srv._pipeline_resume_request(
                doc, allow_changed_inputs=bool(req.allow_changed_inputs))
            sampled = [
                srv._canonical_path(row.get("path"))
                for row in (doc.get("inputs") if isinstance(doc.get("inputs"), list) else [])[:128]
                if isinstance(row, dict) and row.get("complete") is False and isinstance(row.get("path"), str)
            ]
            sampled = [p for p in sampled if p]
            report = srv._guard(srv._execute_pipeline, pipeline_req, resumed_from=resumed_id)
            if changed or sampled:
                report = dict(report)
                report["analysis_session"] = dict(report.get("analysis_session") or {})
                if changed:
                    report["analysis_session"]["changed_inputs"] = changed[:16]
                if sampled:
                    report["analysis_session"]["sampled_inputs"] = sampled[:16]
            return report
        except HTTPException:
            raise
        except (FileNotFoundError, ValueError, OSError) as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    def _get_or_run_pipeline(req: Optional[PipelineReq] = None) -> dict:
        if req is not None and (req.board or req.hwmap or req.firmware or req.rootfs or req.models):
            return srv._execute_pipeline(req)
        with srv._pipeline_lock:
            rep = srv._pipeline_state["report"]
        if rep is not None:
            return rep
        return srv._execute_pipeline(req or PipelineReq())

    @app.get("/api/pipeline/sarif")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_sarif_get(board: str = "", hwmap: str = "", firmware: str = "", rootfs: str = "", model: str = ""):
        req = PipelineReq(board=board, hwmap=hwmap, firmware=firmware, rootfs=rootfs,
                          models=[model] if model.strip() else [])
        rep = srv._guard(_get_or_run_pipeline, req)
        sarif = srv.pipeline.to_sarif(rep)
        return Response(
            content=json.dumps(sarif, ensure_ascii=False, indent=2),
            media_type="application/sarif+json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-fullstack-audit.sarif"'},
        )

    @app.post("/api/pipeline/sarif")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_sarif_post(req: PipelineReq):
        rep = srv._guard(_get_or_run_pipeline, req)
        sarif = srv.pipeline.to_sarif(rep)
        return Response(
            content=json.dumps(sarif, ensure_ascii=False, indent=2),
            media_type="application/sarif+json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-fullstack-audit.sarif"'},
        )

    @app.get("/api/pipeline/report.md")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_md_get(board: str = "", hwmap: str = "", firmware: str = "", rootfs: str = "", model: str = ""):
        req = PipelineReq(board=board, hwmap=hwmap, firmware=firmware, rootfs=rootfs,
                          models=[model] if model.strip() else [])
        rep = srv._guard(_get_or_run_pipeline, req)
        text = srv.pipeline.to_markdown(rep)
        return Response(
            content=text,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-fullstack-audit.md"'},
        )

    @app.get("/api/evidence/schema")
    def evidence_schema_get():
        return srv.evidence_store.GRAPH_JSON_SCHEMA

    @app.get("/api/static/mmio-index")
    def static_mmio_index(family: str = ""):
        with srv._pipeline_lock:
            rep = srv._pipeline_state["report"]
        if isinstance(rep, dict):
            pidx = ((rep.get("stages") or {}).get("firmware") or {}).get("peripheral_index")
            if isinstance(pidx, dict) and (pidx.get("accesses") or not srv.static.meta):
                return pidx
        with srv._hwmap_lock:
            hdata = srv._hwmap_state["data"]
        board_pins = srv._collect_board_pins(hdata)
        static_mmio_res = None
        if srv.static.meta and not srv.static.busy():
            try:
                static_mmio_res = srv._guard(srv.static.call, "mmio", {"family": family, "board_pins": board_pins})
            except HTTPException:
                static_mmio_res = None
        aspace = srv.pipeline._address_space_snapshot(
            srv.static.meta, source=(srv.static.meta or {}).get("path") or ""
        ) if srv.static.meta else None
        mmio_prof = None
        if not hdata and (family or (srv.static.meta or {}).get("proc")):
            from .. import mmio_db
            mmio_prof = mmio_db.profile_for(family or (srv.static.meta or {}).get("proc") or "")
        return srv.mmio_index.build_mmio_index(
            hwmap=hdata,
            mmio_profile=mmio_prof,
            board_pins=board_pins,
            static_mmio=static_mmio_res,
            address_space=aspace,
        )

    @app.post("/api/evidence/verify")
    def evidence_verify(req: EvidenceVerifyReq):
        allowed = {"unverified", "analyst_verified", "refuted", "confirmed_by_runtime"}
        status = str(req.verification_status or "").strip()
        if status not in allowed:
            raise HTTPException(status_code=400, detail=f"无效的核验状态：{status}")
        with srv._pipeline_lock:
            rep = srv._pipeline_state["report"]
            if not isinstance(rep, dict) or not isinstance(rep.get("evidence_graph"), dict):
                raise HTTPException(status_code=404, detail="当前没有已生成的证据图，请先运行全链路分析")
            res = srv.evidence_graph.apply_verifications(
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
        allowed = {"unverified", "analyst_verified", "refuted", "confirmed_by_runtime"}
        if req.verification_status not in allowed:
            raise HTTPException(status_code=400, detail=f"无效的地址空间状态：{req.verification_status}")
        with srv._pipeline_lock:
            rep = srv._pipeline_state["report"]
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
            new_as = srv.pipeline._address_space_snapshot(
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
            pidx = fw.get("peripheral_index")
            if isinstance(pidx, dict):
                cap, cap_reason, as_status = srv.mmio_index.address_space_confidence_cap(new_as)
                pidx["address_space_status"] = as_status
                pidx["confidence_cap"] = cap
                pidx["confidence_cap_reason"] = cap_reason
                for acc in (pidx.get("accesses") or ()):
                    if not isinstance(acc, dict):
                        continue
                    raw_c = acc.get("raw_confidence", acc.get("confidence", 0.78))
                    eff_c, capped_c, r_c, _ = srv.mmio_index.cap_confidence(raw_c, new_as)
                    acc["confidence"] = eff_c
                    acc["confidence_capped"] = capped_c
                    acc["confidence_cap_reason"] = r_c
                    acc["address_space_status"] = as_status
                for periph in (pidx.get("by_peripheral") or ()):
                    for reg in (periph.get("registers") or ()):
                        for fn in (reg.get("functions") or ()):
                            eff_c, capped_c, _, _ = srv.mmio_index.cap_confidence(fn.get("confidence", 0.78), new_as)
                            fn["confidence"] = eff_c
                            fn["confidence_capped"] = capped_c
            if isinstance(rep.get("summary"), dict):
                rep["summary"]["address_space_status"] = new_as["verification_status"]
            srv.evidence_graph.attach(rep)
            snapshot = dict(rep)
        return {
            "ok": True,
            "address_space": new_as,
            "address_space_policy": (snapshot.get("evidence_graph") or {}).get("address_space_policy") or {},
            "report": snapshot,
        }

    @app.get("/api/pipeline/evidence.json")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_evidence_json_get(board: str = "", hwmap: str = "", firmware: str = "", rootfs: str = "", model: str = ""):
        req = PipelineReq(board=board, hwmap=hwmap, firmware=firmware, rootfs=rootfs,
                          models=[model] if model.strip() else [])
        rep = srv._guard(_get_or_run_pipeline, req)
        artifact = srv.evidence_store.export_json(rep)
        return Response(
            content=json.dumps(artifact, ensure_ascii=False, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-evidence-graph.json"'},
        )

    @app.post("/api/pipeline/evidence.json")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_evidence_json_post(req: PipelineReq):
        rep = srv._guard(_get_or_run_pipeline, req)
        artifact = srv.evidence_store.export_json(rep)
        return Response(
            content=json.dumps(artifact, ensure_ascii=False, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-evidence-graph.json"'},
        )

    @app.post("/api/pipeline/evidence.sqlite")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_evidence_sqlite_post(req: EvidenceSqliteExportReq = EvidenceSqliteExportReq()):
        rep = srv._guard(_get_or_run_pipeline, None)
        stem = re.sub(r"[^0-9A-Za-z_.-]", "_", os.path.basename(req.name or "")).strip("._") or "takeapart-evidence"
        if not stem.lower().endswith(".sqlite"):
            stem += ".sqlite"
        outdir = srv.DATA / "exports"
        outdir.mkdir(parents=True, exist_ok=True)
        dest = outdir / stem
        return srv._guard(srv.evidence_store.export_sqlite, rep, dest, run_label=req.label or "")

    @app.post("/api/pipeline/report.md")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件或全链路分析任务正在运行，请稍候")
    def pipeline_md_post(req: PipelineReq):
        rep = srv._guard(_get_or_run_pipeline, req)
        text = srv.pipeline.to_markdown(rep)
        return Response(
            content=text,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="takeapart-fullstack-audit.md"'},
        )

    return {
        "_execute_pipeline": _execute_pipeline,
        "_pipeline_resume_request": _pipeline_resume_request,
        "_extension_registry": _extension_registry,
        "_extension_request_path": _extension_request_path,
        "_get_or_run_pipeline": _get_or_run_pipeline,
        "api_capabilities": api_capabilities,
        "pipeline_run": pipeline_run,
        "pipeline_diff": pipeline_diff,
        "pipeline_get_state": pipeline_get_state,
        "pipeline_sessions": pipeline_sessions,
        "pipeline_session_get": pipeline_session_get,
        "extensions_list": extensions_list,
        "extension_run": extension_run,
        "pipeline_session_resume": pipeline_session_resume,
        "pipeline_sarif_get": pipeline_sarif_get,
        "pipeline_sarif_post": pipeline_sarif_post,
        "pipeline_md_get": pipeline_md_get,
        "evidence_schema_get": evidence_schema_get,
        "static_mmio_index": static_mmio_index,
        "evidence_verify": evidence_verify,
        "pipeline_update_address_space": pipeline_update_address_space,
        "pipeline_evidence_json_get": pipeline_evidence_json_get,
        "pipeline_evidence_json_post": pipeline_evidence_json_post,
        "pipeline_evidence_sqlite_post": pipeline_evidence_sqlite_post,
        "pipeline_md_post": pipeline_md_post,
    }
