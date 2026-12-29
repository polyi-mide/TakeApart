"""四层分析结果的稳定证据图。

证据图只引用已经产生的分析结果，不主动读取文件，也不执行外部命令。节点 ID
由层、来源路径和定位标签规范化后哈希得到，因此同一份输入在重复运行时会得到
相同的 ID。自然语言链路仍然保留，UI 和报告可以用 evidence_id 回到原始证据。
"""

from __future__ import annotations

import hashlib
import itertools
import math
import ntpath
import os
import posixpath
import re

MAX_NODES = 600
MAX_EDGES = 800
MAX_LOCATIONS_PER_FINDING = 128
_ADDR_RE = re.compile(r"(?<![0-9A-Za-z_])0x[0-9a-fA-F]{1,16}(?![0-9a-fA-F])")


def _bounded_rows(value, cap):
    """Return at most ``cap`` iterable rows, treating scalar/mapping input as empty."""
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return ()
    try:
        return itertools.islice(iter(value), max(0, int(cap)))
    except (TypeError, ValueError, OverflowError):
        return ()


def _mapping(value):
    """Return a mapping payload or an empty mapping for hostile JSON shapes."""
    return value if isinstance(value, dict) else {}


def _norm_path(value: str) -> str:
    raw = str(value or "").strip()
    text = raw.replace("\\", "/")
    if not text:
        return ""
    # The full normalized source is part of the internal key.  Keeping only
    # the basename made two different ``rootfs.img`` or ``main`` sources
    # collide, which could merge unrelated evidence nodes.  Displayed paths
    # remain unchanged, so this only affects the opaque ID material.
    try:
        if re.match(r"^[A-Za-z]:/", text) or "\\" in raw:
            text = ntpath.normpath(raw).replace("\\", "/")
        elif text.startswith("/"):
            text = posixpath.normpath(text)
        else:
            text = posixpath.normpath(text)
    except Exception:
        pass
    return text.casefold()


def _identity_token(value):
    """Return a bounded content identity when a pipeline supplied one.

    Direct callers may omit identities and retain historical path-based IDs.
    Pipeline reports can provide a SHA-256 digest, allowing IDs to survive a
    directory move while the displayed source path remains navigable.
    """
    if isinstance(value, dict):
        digest = str(value.get("digest") or value.get("sha256") or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{32,128}", digest):
            algorithm = str(value.get("algorithm") or "sha256").strip().lower()[:16]
            complete = "full" if value.get("complete", True) else "sampled"
            return f"{algorithm}:{digest}:{complete}"
        return ""
    text = str(value or "").strip().lower()
    return text[:180] if re.fullmatch(r"[a-z0-9_.:-]{8,180}", text) else ""


def _node_id(layer: str, path: str, label: str, source_identity="") -> str:
    identity = _identity_token(source_identity)
    source_key = f"identity:{identity}" if identity else f"path:{_norm_path(path)}"
    key = "|".join((str(layer or "").strip().lower(), source_key,
                    str(label or "").strip().lower()))
    digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]
    safe_layer = re.sub(r"[^a-z0-9_]+", "_", str(layer or "evidence").lower()).strip("_") or "evidence"
    return f"ev-{safe_layer}-{digest}"


def _confidence(hop: dict, layer_index: int) -> float:
    raw = hop.get("confidence")
    try:
        value = float(raw)
        if math.isfinite(value) and 0 <= value <= 1:
            return round(value, 3)
    except (TypeError, ValueError):
        pass
    # 直接带 action 的跳转有明确定位，纯文本描述属于推断。
    value = 0.9 if isinstance(hop.get("action"), dict) and hop.get("action") else 0.68
    if layer_index > 0:
        value -= min(0.12, layer_index * 0.02)
    return round(value, 3)


def _safe_confidence(value, default=0.68) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        number = float(default)
    if not math.isfinite(number):
        number = float(default)
    return round(max(0.0, min(1.0, number)), 3)


_PROVENANCE_ALIASES = {
    "observed": "observed", "direct": "observed", "measured": "observed",
    "locator": "observed", "observed_locator": "observed",
    "provider": "provider", "parsed": "provider", "declared": "provider",
    "imported": "provider", "parser": "provider",
    "inferred": "inferred", "derived": "inferred", "heuristic": "inferred",
    "linked": "inferred", "related": "inferred",
    "unknown": "unknown", "unresolved": "unknown", "unsupported": "unknown",
    "partial": "unknown",
}


def _provenance(value=None, *, confidence=None, default="inferred") -> str:
    """Normalize untrusted provenance labels to four reviewable categories."""
    raw = str(value or "").strip()
    key = raw.casefold().replace("-", "_").replace(" ", "_")
    if not key:
        try:
            if confidence is not None and float(confidence) < 0.4:
                return "unknown"
        except (TypeError, ValueError, OverflowError):
            pass
        return default if default in {"observed", "provider", "inferred", "unknown"} else "inferred"
    if key in _PROVENANCE_ALIASES:
        return _PROVENANCE_ALIASES[key]
    return "unknown"


def _edge_provenance(relation, explicit=None, confidence=None) -> str:
    if explicit:
        return _provenance(explicit, confidence=confidence, default="inferred")
    rel = str(relation or "").strip().casefold()
    if rel.endswith("unknown") or rel in {"cfg_dataflow_unknown", "cfg_unknown"}:
        return "unknown"
    if rel.startswith("cfg_") or rel in {"contains", "contains_partition", "routes", "declares"}:
        return "observed"
    if rel in {"mmio_xref", "references", "contains_function"}:
        return "provider"
    return "inferred"


def build(report: dict) -> dict:
    """从 pipeline report 生成 bounded graph，并回填 hops/locations 的 evidence_id。"""
    if not isinstance(report, dict):
        return {"version": 1, "id_scheme": "sha256(layer|normalized_full_source|label)[:16]",
                "nodes": [], "edges": [], "truncated": False}
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    source_identities = _mapping(report.get("source_identities"))

    def identity_for(path, extra=None):
        extra = extra if isinstance(extra, dict) else {}
        explicit = extra.get("source_identity") or extra.get("identity")
        if explicit:
            return explicit
        wanted = _norm_path(path)
        if not wanted:
            return ""
        for key, value in source_identities.items():
            if _norm_path(key) == wanted:
                return value
        return ""

    def add_node(layer, path, label, *, confidence=None, extra=None, provenance=None,
                 source_identity=None):
        label = str(label or "").strip()[:400]
        path = str(path or "").strip()[:1024]
        layer = str(layer or "unknown").strip()[:64] or "unknown"
        if not label and not path:
            return ""
        extra_map = extra if isinstance(extra, dict) else {}
        identity = source_identity if source_identity is not None else identity_for(path, extra_map)
        eid = _node_id(layer, path, label, identity)
        if eid not in nodes and len(nodes) < MAX_NODES:
            addr = _ADDR_RE.search(label)
            node_provenance = _provenance(
                provenance if provenance is not None else (
                    extra_map.get("provenance") or extra_map.get("evidence_type")
                    or extra_map.get("source_kind")
                ),
                confidence=confidence,
                default="inferred",
            )
            nodes[eid] = {
                "evidence_id": eid,
                "layer": layer,
                "source_path": path,
                "source_name": os.path.basename(path.replace("\\", "/")) if path else "",
                "label": label,
                "address": addr.group(0) if addr else "",
                "confidence": _safe_confidence(confidence),
                "confidence_basis": "direct locator" if _safe_confidence(confidence) >= 0.8 else "derived link",
                "provenance": node_provenance,
            }
            identity_token = _identity_token(identity)
            if identity_token:
                nodes[eid]["source_identity"] = identity_token
                legacy = _node_id(layer, path, label)
                if legacy != eid:
                    nodes[eid]["legacy_evidence_id"] = legacy
            if isinstance(extra, dict):
                # Keep locator metadata alongside the opaque id.  These fields
                # are intentionally selected and scalar/bounded by the caller
                # so graph export cannot accidentally duplicate a full stage.
                for key in (
                    "offset", "partition", "designator", "net", "node",
                    "address", "base", "peripheral", "register", "format",
                    "size", "stage", "status", "source_evidence_id",
                ):
                    if key not in extra or extra[key] in (None, ""):
                        continue
                    value = extra[key]
                    # ``extra`` often comes from report hops.  Treat it as
                    # untrusted JSON and keep only bounded scalar values so a
                    # hostile report cannot smuggle a huge string, NaN or an
                    # arbitrary nested object into every graph node.
                    if isinstance(value, str):
                        value = value.replace("\x00", "")[:1024]
                    elif isinstance(value, bool):
                        pass
                    elif isinstance(value, int):
                        value = max(-(1 << 64), min(value, (1 << 64) - 1))
                    elif isinstance(value, float):
                        if not math.isfinite(value):
                            continue
                    else:
                        continue
                    nodes[eid][key] = value
        return eid if eid in nodes else ""

    def add_edge(source, target, relation, *, confidence=None, chain_id="", provenance=None):
        if not source or not target or source == target or len(edges) >= MAX_EDGES:
            return
        relation = str(relation or "related").strip()[:120] or "related"
        key = (source, target, relation)
        if key in edges:
            return
        confidence = confidence if confidence is not None else min(
            nodes.get(source, {}).get("confidence", 0.68),
            nodes.get(target, {}).get("confidence", 0.68),
        )
        edges[key] = {
            "source": source,
            "target": target,
            "relation": relation,
            "confidence": _safe_confidence(confidence),
            "provenance": _edge_provenance(relation, provenance, confidence),
        }
        if chain_id:
            edges[key]["chain_id"] = str(chain_id)[:120]

    # Reserve the durable layer and firmware-container anchors before free-form
    # chains and findings consume the bounded node budget.  Reports are
    # untrusted input and can contain hundreds of unique narrative hops.  If
    # those are accepted first, an otherwise valid report could reach
    # MAX_NODES and silently lose every stage/partition locator that the UI
    # needs to navigate back to the source.  The regular construction below
    # calls add_node again and therefore reuses these deterministic IDs.
    reserved_stages = _mapping(report.get("stages"))
    _reserved_labels = {
        "hardware": "硬件板图",
        "hwmap": "设备树/SVD",
        "firmware": "固件/二进制",
        "models": "端侧模型",
    }
    for _stage_name, _stage in reserved_stages.items():
        if (_stage_name not in _reserved_labels or not isinstance(_stage, dict)
                or not _stage.get("present")):
            continue
        _path = _stage.get("path") or _stage.get("firmware_path") or _stage.get("static_path") or ""
        _label = _stage.get("name") or _stage.get("title") or _reserved_labels[_stage_name]
        add_node(_stage_name, _path, f"{_reserved_labels[_stage_name]}: {_label}",
                 confidence=0.95, extra={"stage": _stage_name}, provenance="provider")
    _reserved_fw = reserved_stages.get("firmware")
    if isinstance(_reserved_fw, dict):
        _fw_path = _reserved_fw.get("firmware_path") or _reserved_fw.get("static_path") or ""
        for _part in _bounded_rows(_reserved_fw.get("partitions"), 32):
            if not isinstance(_part, dict):
                continue
            _name = str(_part.get("name") or "partition").strip()[:160]
            try:
                _offset = int(_part.get("offset") or 0)
                _size = int(_part.get("size") or 0)
            except (TypeError, ValueError, OverflowError):
                continue
            add_node(
                "firmware", _fw_path,
                f"分区 {_name} @ 0x{max(0, _offset):x}", confidence=0.94,
                extra={"partition": _name, "offset": max(0, _offset),
                       "size": max(0, _size), "format": _part.get("format") or ""},
                provenance="provider",
            )

    for chain in _bounded_rows(report.get("chains"), 80):
        if not isinstance(chain, dict):
            continue
        previous = ""
        hops = _bounded_rows(chain.get("hops"), 8)
        for index, hop in enumerate(hops):
            if not isinstance(hop, dict):
                continue
            layer = hop.get("layer") or "unknown"
            action = hop.get("action") if isinstance(hop.get("action"), dict) else {}
            path = action.get("path") or hop.get("path") or ""
            label = hop.get("label") or hop.get("detail") or layer
            hop_confidence = _confidence(hop, index)
            hop_provenance = hop.get("provenance") or hop.get("evidence_type")
            if not hop_provenance:
                hop_provenance = "observed" if action else "inferred"
            eid = add_node(layer, path, label, confidence=hop_confidence, extra=hop,
                           provenance=hop_provenance)
            if not eid:
                continue
            hop["evidence_id"] = eid
            if previous and len(edges) < MAX_EDGES:
                add_edge(previous, eid, "causal", chain_id=chain.get("id") or "")
            previous = eid

    for finding in _bounded_rows(report.get("findings"), MAX_EDGES):
        if not isinstance(finding, dict):
            continue
        for loc in _bounded_rows(finding.get("locations"), MAX_LOCATIONS_PER_FINDING):
            if not isinstance(loc, dict):
                continue
            eid = add_node(loc.get("layer") or "unknown", loc.get("path") or "",
                           loc.get("label") or loc.get("path") or "evidence", confidence=0.82,
                           extra=loc, provenance=loc.get("provenance") or "provider")
            if eid:
                loc["evidence_id"] = eid

    # Add bounded first-class anchors for the four layers.  These anchors are
    # deliberately derived from the report payload, so they remain an
    # independent, reviewable index rather than a copy of any third-party
    # reverse-engineering implementation.
    stages = _mapping(report.get("stages"))
    stage_nodes = {}
    stage_labels = {
        "hardware": "硬件板图",
        "hwmap": "设备树/SVD",
        "firmware": "固件/二进制",
        "models": "端侧模型",
    }
    for stage_name, stage in stages.items():
        if stage_name not in stage_labels or not isinstance(stage, dict) or not stage.get("present"):
            continue
        path = stage.get("path") or stage.get("firmware_path") or stage.get("static_path") or ""
        label = stage.get("name") or stage.get("title") or stage_labels[stage_name]
        stage_nodes[stage_name] = add_node(
            stage_name, path, f"{stage_labels[stage_name]}: {label}",
            confidence=0.95, extra={"stage": stage_name}, provenance="provider",
        )

    hw = stages.get("hardware") if isinstance(stages.get("hardware"), dict) else {}
    board_id = stage_nodes.get("hardware", "")
    for pin in _bounded_rows(hw.get("pin_map"), 80):
        if not isinstance(pin, dict):
            continue
        periph = str(pin.get("peripheral") or "").strip()
        periph_id = add_node("hardware", hw.get("path") or "", periph or "板图接口",
                             confidence=0.82, extra={"peripheral": periph})
        add_edge(board_id, periph_id, "contains")
        for net in _bounded_rows(pin.get("nets"), 8):
            net_name = str(net or "").strip()
            if not net_name:
                continue
            net_id = add_node("hardware", hw.get("path") or "", f"网络 {net_name}",
                              confidence=0.84, extra={"net": net_name})
            add_edge(periph_id, net_id, "routes")

    hm = stages.get("hwmap") if isinstance(stages.get("hwmap"), dict) else {}
    hwmap_id = stage_nodes.get("hwmap", "")
    hwmap_path = hm.get("path") or ""
    periph_ids = {}
    for periph in _bounded_rows(hm.get("peripherals"), 120):
        if not isinstance(periph, dict):
            continue
        name = str(periph.get("name") or "peripheral").strip()
        node = str(periph.get("node") or "").strip()
        base = str(periph.get("base") or "").strip()
        label = f"{name}"
        if base:
            label += f" @ {base}"
        pid = add_node("hwmap", hwmap_path, label, confidence=0.9,
                       extra={"node": node, "base": base})
        periph_ids[name.casefold()] = pid
        add_edge(hwmap_id, pid, "declares")

    # Board-correlation records expose the designator -> net -> DT node chain.
    for item in _bounded_rows(hm.get("correlation_items"), 120):
        if not isinstance(item, dict):
            continue
        comp_ids = []
        for comp in _bounded_rows(item.get("components"), 12):
            cid = add_node("hardware", hw.get("path") or "", f"器件 {comp}",
                           confidence=0.86, extra={"designator": comp})
            comp_ids.append(cid)
            add_edge(board_id, cid, "contains")
        net_ids = []
        for net in _bounded_rows(item.get("nets"), 12):
            nid = add_node("hardware", hw.get("path") or "", f"网络 {net}",
                           confidence=0.86, extra={"net": net})
            net_ids.append(nid)
            add_edge(board_id, nid, "contains")
        for cid in comp_ids:
            for nid in net_ids:
                add_edge(cid, nid, "connected")
        text = f"{item.get('dt_side') or ''} {item.get('board_side') or ''}".casefold()
        for name, pid in periph_ids.items():
            if name and name in text:
                for nid in net_ids:
                    add_edge(nid, pid, "maps_to", confidence=0.78)

    fw = stages.get("firmware") if isinstance(stages.get("firmware"), dict) else {}
    fw_id = stage_nodes.get("firmware", "")
    static_path = fw.get("static_path") or fw.get("firmware_path") or ""
    partition_ids = {}
    for part in _bounded_rows(fw.get("partitions"), 32):
        if not isinstance(part, dict):
            continue
        name = str(part.get("name") or "partition").strip()[:160]
        try:
            offset = int(part.get("offset") or 0)
            size = int(part.get("size") or 0)
        except (TypeError, ValueError, OverflowError):
            continue
        label = f"分区 {name} @ 0x{max(0, offset):x}"
        pid = add_node(
            "firmware", fw.get("firmware_path") or static_path, label,
            confidence=0.94,
            extra={"partition": name, "offset": max(0, offset),
                   "size": max(0, size), "format": part.get("format") or ""},
        )
        if pid:
            partition_ids[name.casefold()] = pid
            add_edge(fw_id, pid, "contains_partition", confidence=0.94)

    def _partition_for_path(source_path):
        source_name = os.path.basename(str(source_path or "").replace("\\", "/")).casefold()
        if not source_name:
            return ""
        for name, pid in partition_ids.items():
            bare = name.rsplit(".", 1)[0]
            if source_name == name or source_name == bare or source_name.startswith(bare + "."):
                return pid
        return ""

    for mmio in _bounded_rows(fw.get("mmio_items"), 120):
        if not isinstance(mmio, dict):
            continue
        reg = str(mmio.get("register") or "MMIO").strip()
        addr = str(mmio.get("mmio_hex") or "").strip()
        rid = add_node("firmware", static_path, f"{reg} {addr}".strip(),
                       confidence=0.88, extra={"address": addr, "register": reg})
        add_edge(fw_id, rid, "references")
        for fn in _bounded_rows(mmio.get("functions"), 8):
            if not isinstance(fn, dict):
                continue
            name = str(fn.get("name") or "subroutine").strip()
            ea = fn.get("ea")
            ea_text = f"0x{int(ea):x}" if isinstance(ea, int) else str(ea or "")
            fid = add_node("firmware", static_path, f"函数 {name} {ea_text}".strip(),
                           confidence=0.92, extra={"address": ea_text})
            add_edge(rid, fid, "mmio_xref", confidence=0.86)
            add_edge(_partition_for_path(static_path), fid, "contains_function", confidence=0.82)

    # The independent CFG decoder adds a reviewable second hop below each
    # MMIO-referenced function.  Block IDs and edge IDs come from cfg_core,
    # while graph IDs remain owned by this module so exports use one namespace.
    for anchor in _bounded_rows(fw.get("cfg_anchors"), 12):
        if not isinstance(anchor, dict):
            continue
        name = str(anchor.get("function_name") or "subroutine").strip()[:160]
        ea = anchor.get("function_ea")
        try:
            ea_text = f"0x{int(ea):x}" if ea is not None else ""
        except (TypeError, ValueError, OverflowError):
            ea_text = str(ea or "")[:40]
        fid = add_node("firmware", static_path, f"函数 {name} {ea_text}".strip(),
                       confidence=0.92, extra={"address": ea_text, "stage": "function"})
        add_edge(_partition_for_path(static_path), fid, "contains_function", confidence=0.82)
        block_ids = {}
        for block in _bounded_rows(anchor.get("blocks"), 128):
            if not isinstance(block, dict):
                continue
            start = block.get("start")
            end = block.get("end")
            try:
                start_text = f"0x{int(start):x}" if start is not None else "?"
                end_text = f"0x{int(end):x}" if end is not None else "?"
            except (TypeError, ValueError, OverflowError):
                start_text, end_text = str(start or "?")[:40], str(end or "?")[:40]
            label = f"CFG 基本块 {start_text}-{end_text}"
            raw_id = str(block.get("evidence_id") or "")[:80]
            bid = add_node(
                "firmware", static_path, label,
                confidence=block.get("confidence") if isinstance(block.get("confidence"), (int, float)) else 0.7,
                extra={"address": start_text, "stage": "cfg",
                       "source_evidence_id": raw_id},
            )
            if raw_id and bid:
                block_ids[raw_id] = bid
            add_edge(fid, bid, "cfg_contains", confidence=0.78)
        for edge in _bounded_rows(anchor.get("edges"), 256):
            if not isinstance(edge, dict):
                continue
            src = block_ids.get(str(edge.get("source") or "")[:80])
            dst = block_ids.get(str(edge.get("target") or "")[:80])
            if not src or not dst:
                continue
            kind = str(edge.get("kind") or "flow")[:40]
            confidence = edge.get("confidence") if isinstance(edge.get("confidence"), (int, float)) else 0.6
            add_edge(src, dst, f"cfg_{kind}", confidence=confidence)
        instruction_blocks = {}
        for block in _bounded_rows(anchor.get("blocks"), 128):
            if not isinstance(block, dict):
                continue
            bid = block_ids.get(str(block.get("evidence_id") or "")[:80])
            if not bid:
                continue
            for instruction_id in _bounded_rows(block.get("instructions"), 128):
                instruction_blocks[str(instruction_id)[:80]] = bid
        dataflow = _mapping(anchor.get("dataflow"))
        for link in _bounded_rows(dataflow.get("links"), 256):
            if not isinstance(link, dict):
                continue
            source_block = instruction_blocks.get(str(link.get("source") or "")[:80])
            target_block = instruction_blocks.get(str(link.get("target") or "")[:80])
            register = str(link.get("register") or "reg")[:32]
            definition = str(link.get("definition_address") or "?")[:40]
            use = str(link.get("use_address") or "?")[:40]
            fact = add_node(
                "firmware", static_path,
                f"数据流 {register} {definition}->{use}",
                confidence=link.get("confidence") if isinstance(link.get("confidence"), (int, float)) else 0.5,
                extra={"address": use, "stage": "dataflow", "register": register,
                       "source_evidence_id": str(link.get("evidence_id") or "")[:80]},
            )
            if source_block and fact:
                add_edge(source_block, fact, "cfg_dataflow_def", confidence=link.get("confidence", 0.5))
            if fact and target_block:
                add_edge(fact, target_block, "cfg_dataflow_use", confidence=link.get("confidence", 0.5))
        for item in _bounded_rows(dataflow.get("unknown"), 32):
            if not isinstance(item, dict):
                continue
            target_block = instruction_blocks.get(str(item.get("use") or "")[:80])
            if not target_block:
                continue
            register = str(item.get("register") or "reg")[:32]
            address = str(item.get("address") or "?")[:40]
            unknown_flow = add_node(
                "firmware", static_path, f"数据流未解析 {register} @ {address}",
                confidence=0.28, extra={"address": address, "stage": "dataflow",
                                       "register": register,
                                       "source_evidence_id": str(item.get("evidence_id") or "")[:80]},
                provenance="unknown",
            )
            add_edge(target_block, unknown_flow, "cfg_dataflow_unknown", confidence=0.28)
        if not anchor.get("decoder_available") and fid:
            reason = str(anchor.get("reason") or "自研解码器不可用")[:120]
            unknown = add_node("firmware", static_path, f"CFG 未解析 {ea_text}: {reason}",
                               confidence=0.35, extra={"address": ea_text, "stage": "cfg"},
                               provenance="unknown")
            add_edge(fid, unknown, "cfg_unknown", confidence=0.35)

    model_stage = stages.get("models") if isinstance(stages.get("models"), dict) else {}
    for model in _bounded_rows(model_stage.get("items"), 80):
        if not isinstance(model, dict):
            continue
        mid = add_node("models", model.get("path") or "", model.get("name") or model.get("format") or "model",
                       confidence=0.9, extra={"format": model.get("format") or ""},
                       provenance="provider")
        add_edge(stage_nodes.get("models", ""), mid, "contains")

    graph = {
        "version": 1,
        "id_scheme": "sha256(layer|source_identity_or_normalized_full_source|label)[:16]",
        "legacy_id_scheme": "sha256(layer|normalized_full_source|label)[:16]",
        "provenance_schema": ["observed", "provider", "inferred", "unknown"],
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "truncated": len(nodes) >= MAX_NODES or len(edges) >= MAX_EDGES,
    }
    return graph


def attach(report: dict) -> dict:
    """就地附加证据图并返回 report，供 API、Markdown 和 SARIF 共用。"""
    if not isinstance(report, dict):
        return report
    report["evidence_graph"] = build(report)
    return report


_DIFF_NODE_FIELDS = (
    "evidence_id", "layer", "source_path", "source_name", "label", "address",
    "confidence", "confidence_basis", "provenance", "offset", "partition",
    "designator", "net", "node", "base", "peripheral", "register", "format",
    "size", "stage", "status", "source_evidence_id",
)
_DIFF_EDGE_FIELDS = ("source", "target", "relation", "confidence", "provenance", "chain_id")


def _diff_scalar(value, *, limit=1024):
    """Return a bounded JSON scalar for a diff payload."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return max(-(1 << 64), min(value, (1 << 64) - 1))
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return value.replace("\x00", "")[:limit]
    return None


def _diff_record(item, fields):
    if not isinstance(item, dict):
        return {}
    record = {}
    for field in fields:
        if field not in item:
            continue
        value = _diff_scalar(item.get(field))
        if value is not None and value != "":
            record[field] = value
    return record


def _diff_graph_payload(value):
    """Accept a graph or report and return a bounded graph-shaped mapping."""
    if not isinstance(value, dict):
        return {}
    graph = value.get("evidence_graph")
    return graph if isinstance(graph, dict) else value


def _index_diff_rows(graph, field, key_fn, cap):
    indexed = {}
    for row in _bounded_rows(graph.get(field), cap):
        if not isinstance(row, dict):
            continue
        key = key_fn(row)
        if not key or key in indexed:
            continue
        indexed[key] = row
    return indexed


def diff(left, right, *, max_items=256):
    """Compare two bounded evidence graphs without reading source files.

    ``left`` and ``right`` may be graph payloads or full pipeline reports.  The
    result contains only selected scalar locator fields, so hostile reports
    cannot make a version comparison duplicate arbitrary nested data.  Nodes
    and edges are matched by their stable IDs and endpoints respectively.
    """
    try:
        cap = max(1, min(int(max_items), 1000))
    except (TypeError, ValueError, OverflowError):
        cap = 256
    left_graph = _diff_graph_payload(left)
    right_graph = _diff_graph_payload(right)
    left_nodes = _index_diff_rows(left_graph, "nodes", lambda row: str(row.get("evidence_id") or "")[:160], MAX_NODES)
    right_nodes = _index_diff_rows(right_graph, "nodes", lambda row: str(row.get("evidence_id") or "")[:160], MAX_NODES)

    def edge_key(row):
        source = str(row.get("source") or "")[:160]
        target = str(row.get("target") or "")[:160]
        relation = str(row.get("relation") or "related")[:120]
        return "|".join((source, target, relation)) if source and target else ""

    left_edges = _index_diff_rows(left_graph, "edges", edge_key, MAX_EDGES)
    right_edges = _index_diff_rows(right_graph, "edges", edge_key, MAX_EDGES)

    def compare_rows(before, after, fields):
        before_record = _diff_record(before, fields)
        after_record = _diff_record(after, fields)
        changed = [field for field in fields
                   if before_record.get(field) != after_record.get(field)
                   and (field in before_record or field in after_record)]
        return before_record, after_record, changed

    result = {
        "version": 1,
        "left_version": _diff_scalar(left_graph.get("version"), limit=32),
        "right_version": _diff_scalar(right_graph.get("version"), limit=32),
        "nodes": {"added": [], "removed": [], "changed": []},
        "edges": {"added": [], "removed": [], "changed": []},
        "summary": {"nodes_added": 0, "nodes_removed": 0, "nodes_changed": 0,
                    "edges_added": 0, "edges_removed": 0, "edges_changed": 0},
        "truncated": False,
    }

    def append(bucket, item):
        if sum(len(rows) for section in result["nodes"].values() for rows in [section]) + \
                sum(len(rows) for section in result["edges"].values() for rows in [section]) >= cap:
            result["truncated"] = True
            return
        bucket.append(item)

    for key in sorted(set(right_nodes) - set(left_nodes)):
        append(result["nodes"]["added"], _diff_record(right_nodes[key], _DIFF_NODE_FIELDS))
    for key in sorted(set(left_nodes) - set(right_nodes)):
        append(result["nodes"]["removed"], _diff_record(left_nodes[key], _DIFF_NODE_FIELDS))
    for key in sorted(set(left_nodes) & set(right_nodes)):
        before, after, changed = compare_rows(left_nodes[key], right_nodes[key], _DIFF_NODE_FIELDS)
        if changed:
            append(result["nodes"]["changed"], {"evidence_id": key, "fields": changed,
                                                  "before": before, "after": after})

    for key in sorted(set(right_edges) - set(left_edges)):
        append(result["edges"]["added"], _diff_record(right_edges[key], _DIFF_EDGE_FIELDS))
    for key in sorted(set(left_edges) - set(right_edges)):
        append(result["edges"]["removed"], _diff_record(left_edges[key], _DIFF_EDGE_FIELDS))
    for key in sorted(set(left_edges) & set(right_edges)):
        before, after, changed = compare_rows(left_edges[key], right_edges[key], _DIFF_EDGE_FIELDS)
        if changed:
            append(result["edges"]["changed"], {"edge_key": key[:420], "fields": changed,
                                                  "before": before, "after": after})

    result["summary"] = {
        "nodes_added": len(result["nodes"]["added"]),
        "nodes_removed": len(result["nodes"]["removed"]),
        "nodes_changed": len(result["nodes"]["changed"]),
        "edges_added": len(result["edges"]["added"]),
        "edges_removed": len(result["edges"]["removed"]),
        "edges_changed": len(result["edges"]["changed"]),
    }
    return result

