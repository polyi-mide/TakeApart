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
import time
from . import mmio_index
from .safe_text import (safe_text as _bounded_safe_text,
                        safe_int as _safe_int_value, safe_float as _safe_float_value)

MAX_NODES = 600
MAX_EDGES = 800
MAX_LOCATIONS_PER_FINDING = 128
_ADDR_RE = re.compile(r"(?<![0-9A-Za-z_])0x[0-9a-fA-F]{1,16}(?![0-9a-fA-F])")


def _safe_text(value, limit=1024):
    """Convert hostile report scalars without letting ``__str__`` escape."""
    try:
        cap = _safe_int_value(limit, 1024, minimum=0)
    except Exception:
        cap = 1024
    return _bounded_safe_text(value, cap, clean=True)


def _bounded_rows(value, cap):
    """Return at most ``cap`` iterable rows, treating scalar/mapping input as empty."""
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return iter(())
    try:
        limit = _safe_int_value(cap, 0, minimum=0)
        iterator = iter(value)
    except Exception:
        return iter(())

    def safe_rows():
        # ``islice`` is lazy, so exceptions from a hostile generator used to
        # escape the boundary later, while the graph was being built.  Consume
        # only the bounded prefix and turn any iterator failure into a clean
        # end-of-input marker.
        for _ in range(limit):
            try:
                yield next(iterator)
            except StopIteration:
                return
            except Exception:
                return

    return safe_rows()


def _bounded_rows_with_flag(value, cap):
    """Return bounded rows plus whether another row was dropped.

    ``islice`` deliberately hides overflow, which made the graph report
    ``truncated: false`` after silently dropping narrative chains.  The
    pipeline uses JSON lists, but this helper also handles one-shot iterators
    without materialising an untrusted collection.
    """
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return (), False
    try:
        limit = _safe_int_value(cap, 0, minimum=0)
        iterator = iter(value)
    except Exception:
        # A non-iterable or broken iterator is incomplete untrusted input.
        return (), True
    rows = []
    for _ in range(limit):
        try:
            rows.append(next(iterator))
        except StopIteration:
            return rows, False
        except Exception:
            # We cannot know whether more rows exist after an iterator error.
            # Mark the result incomplete so callers never present it as an
            # exhaustive graph.
            return rows, True
    try:
        next(iterator)
    except StopIteration:
        return rows, False
    except Exception:
        return rows, True
    return rows, True


def _mapping(value):
    """Return a mapping payload or an empty mapping for hostile JSON shapes."""
    return value if isinstance(value, dict) else {}


def _norm_path(value: str) -> str:
    raw = _safe_text(value).strip()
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
        digest = _safe_text(value.get("digest") or value.get("sha256"), 128).strip().lower()
        if re.fullmatch(r"[0-9a-f]{32,128}", digest):
            algorithm = _safe_text(value.get("algorithm") or "sha256", 16).strip().lower()
            complete = "full" if value.get("complete", True) else "sampled"
            return f"{algorithm}:{digest}:{complete}"
        return ""
    text = _safe_text(value, 180).strip().lower()
    return text[:180] if re.fullmatch(r"[a-z0-9_.:-]{8,180}", text) else ""


def _semantic_key(layer: str, label: str, extra: dict | None = None) -> str:
    """Compute an address- and file-hash-independent semantic alignment key for cross-version diff."""
    lay = _safe_text(layer, 64).strip().lower() or "evidence"
    ex = extra if isinstance(extra, dict) else {}
    periph = _safe_text(ex.get("peripheral"), 80).strip().upper()
    reg = _safe_text(ex.get("register"), 120).strip().upper()
    if reg:
        return f"{lay}::reg::{reg}"
    if periph and lay in ("hwmap", "hardware", "firmware"):
        net = _safe_text(ex.get("net"), 120).strip().upper()
        if net:
            return f"{lay}::pin::{periph}::{net}"
        return f"{lay}::periph::{periph}"
    # Strip raw hex addresses, offsets, and versioned file stems so a 2-byte NOP shift
    # does not trigger 100% false-positive node churn.
    norm_lbl = _safe_text(label, 240).strip().lower()
    norm_lbl = re.sub(r"@\s*0x[0-9a-f]+", "@<addr>", norm_lbl)
    norm_lbl = re.sub(r"\b0x[0-9a-f]+\b", "<addr>", norm_lbl)
    norm_lbl = re.sub(r"\s+", " ", norm_lbl).strip()
    return f"{lay}::lbl::{norm_lbl[:180]}"


def _node_id(layer: str, path: str, label: str, source_identity="") -> str:
    identity = _identity_token(source_identity)
    source_key = f"identity:{identity}" if identity else f"path:{_norm_path(path)}"
    key = "|".join((_safe_text(layer, 64).strip().lower(), source_key,
                    _safe_text(label, 400).strip().lower()))
    digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]
    safe_layer = re.sub(r"[^a-z0-9_]+", "_", _safe_text(layer, 64).lower()).strip("_") or "evidence"
    return f"ev-{safe_layer}-{digest}"


def _confidence(hop: dict, layer_index: int) -> float:
    raw = hop.get("confidence")
    value = _safe_float_value(raw, None, minimum=0.0, maximum=1.0)
    if value is not None:
        return round(value, 3)
    # 直接带 action 的跳转有明确定位，纯文本描述属于推断。
    value = 0.9 if isinstance(hop.get("action"), dict) and hop.get("action") else 0.68
    if layer_index > 0:
        value -= min(0.12, layer_index * 0.02)
    return round(value, 3)


def _safe_confidence(value, default=0.68) -> float:
    number = _safe_float_value(value, _safe_float_value(default, 0.68,
                                                        minimum=0.0, maximum=1.0),
                               minimum=0.0, maximum=1.0)
    return round(number if number is not None else 0.68, 3)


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
    raw = _safe_text(value, 80).strip()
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
    rel = _safe_text(relation, 120).strip().casefold()
    if rel.endswith("unknown") or rel in {"cfg_dataflow_unknown", "cfg_unknown"}:
        return "unknown"
    # CFG edges come from the bounded decoder and reaching-definition pass.
    # They are reviewable derived evidence, not a direct runtime observation.
    # Marking every ``cfg_*`` relation as observed made the UI overstate an
    # inferred control-flow result as if it had been measured from the target.
    if rel.startswith("cfg_"):
        return "inferred"
    if rel in {"contains", "contains_partition", "routes", "declares", "declares_register"}:
        return "observed"
    if rel in {"mmio_xref", "references", "contains_function"}:
        return "provider"
    if rel.startswith("mmio_"):
        return "inferred"
    return "inferred"


def build(report: dict) -> dict:
    """从 pipeline report 生成 bounded graph，并回填 hops/locations 的 evidence_id。"""
    if not isinstance(report, dict):
        return {"version": 1, "schema_version": "1.1",
                "id_scheme": "sha256(layer|normalized_full_source|label)[:16]",
                "provenance_schema": ["observed", "provider", "inferred", "unknown"],
                "verification_schema": ["unverified", "analyst_verified", "refuted", "confirmed_by_runtime"],
                "address_space": {}, "coverage": {},
                "nodes": [], "edges": [], "truncated": False}
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    node_budget_hit = False
    edge_budget_hit = False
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
        nonlocal node_budget_hit
        label = _safe_text(label, 400).strip()
        path = _safe_text(path, 1024).strip()
        layer = _safe_text(layer or "unknown", 64).strip() or "unknown"
        if not label and not path:
            return ""
        extra_map = extra if isinstance(extra, dict) else {}
        identity = source_identity if source_identity is not None else identity_for(path, extra_map)
        eid = _node_id(layer, path, label, identity)
        if eid not in nodes and len(nodes) >= MAX_NODES:
            node_budget_hit = True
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
            raw_verification = _safe_text(extra_map.get("verification_status"), 48).strip()
            verification = raw_verification if raw_verification in {
                "unverified", "analyst_verified", "refuted", "confirmed_by_runtime",
            } else "unverified"
            nodes[eid] = {
                "evidence_id": eid,
                "semantic_key": _semantic_key(layer, label, extra_map),
                "layer": layer,
                "source_path": path,
                "source_name": os.path.basename(path.replace("\\", "/")) if path else "",
                "label": label,
                "address": addr.group(0) if addr else "",
                "confidence": _safe_confidence(confidence),
                "confidence_basis": "direct locator" if _safe_confidence(confidence) >= 0.8 else "derived link",
                "provenance": node_provenance,
                "verification_status": verification,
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
                    "validation_status", "source_offset", "source_size",
                    "next_scan_offset", "next_scan_size", "verification_status",
                    "confidence_capped", "confidence_cap_reason",
                    "read_sensitive", "read_action", "access_type",
                    "insn_ea", "svd_defined", "catalog_source", "unknown_reason",
                    "verified_by", "verified_at", "verification_note",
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

    def add_edge(source, target, relation, *, confidence=None, chain_id="", provenance=None,
                 confidence_capped=False, confidence_cap_reason=""):
        nonlocal edge_budget_hit
        if not source or not target or source == target:
            return
        relation = _safe_text(relation or "related", 120).strip() or "related"
        key = (source, target, relation)
        if key in edges:
            return
        if len(edges) >= MAX_EDGES:
            edge_budget_hit = True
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
        if confidence_capped:
            edges[key]["confidence_capped"] = True
            if confidence_cap_reason:
                edges[key]["confidence_cap_reason"] = _safe_text(confidence_cap_reason, 240)
        if chain_id:
            edges[key]["chain_id"] = _safe_text(chain_id, 120)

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
        _path = _safe_text(_stage.get("path") or _stage.get("firmware_path")
                           or _stage.get("static_path"), 1024)
        _label = _safe_text(_stage.get("name") or _stage.get("title")
                            or _reserved_labels[_stage_name], 240)
        add_node(_stage_name, _path, f"{_reserved_labels[_stage_name]}: {_label}",
                 confidence=0.95, extra={"stage": _stage_name}, provenance="provider")
    _reserved_fw = reserved_stages.get("firmware")
    if isinstance(_reserved_fw, dict):
        _fw_path = _reserved_fw.get("firmware_path") or _reserved_fw.get("static_path") or ""
        for _part in _bounded_rows(_reserved_fw.get("partitions"), 32):
            if not isinstance(_part, dict):
                continue
            _name = _safe_text(_part.get("name") or "partition", 160).strip()
            try:
                _offset = _safe_int_value(_part.get("offset"), 0, minimum=0)
                _size = _safe_int_value(_part.get("size"), 0, minimum=0)
                if _offset is None or _size is None:
                    continue
            except Exception:
                continue
            add_node(
                "firmware", _fw_path,
                f"分区 {_name} @ 0x{max(0, _offset):x}", confidence=0.94,
                extra={"partition": _name, "offset": max(0, _offset),
                       "size": max(0, _size), "format": _part.get("format") or "",
                       "validation_status": _part.get("validation_status") or "not_provided",
                       "source_offset": _part.get("source_offset", _offset),
                       "source_size": _part.get("source_size", _size),
                       "next_scan_offset": _part.get("next_scan_offset", _offset),
                       "next_scan_size": _part.get("next_scan_size", _size)},
                provenance="provider",
            )

    chains, chains_truncated = _bounded_rows_with_flag(report.get("chains"), 80)
    for chain in chains:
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

    findings, findings_truncated = _bounded_rows_with_flag(report.get("findings"), MAX_EDGES)
    for finding in findings:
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
        periph = _safe_text(pin.get("peripheral"), 160).strip()
        periph_id = add_node("hardware", hw.get("path") or "", periph or "板图接口",
                             confidence=0.82, extra={"peripheral": periph})
        add_edge(board_id, periph_id, "contains")
        for net in _bounded_rows(pin.get("nets"), 8):
            net_name = _safe_text(net, 160).strip()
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
        name = _safe_text(periph.get("name") or "peripheral", 160).strip()
        node = _safe_text(periph.get("node"), 240).strip()
        base = _safe_text(periph.get("base"), 80).strip()
        label = f"{name}"
        if base:
            label += f" @ {base}"
        pid = add_node("hwmap", hwmap_path, label, confidence=0.9,
                       extra={"node": node, "base": base})
        periph_ids[name.casefold()] = pid
        add_edge(hwmap_id, pid, "declares")
        # Keep pinctrl references and decoded pin names as first-class,
        # reviewable nodes.  A plain list on the peripheral record is easy to
        # lose in a report diff and gives the UI no cross-layer hop to follow.
        for ref in _bounded_rows(periph.get("pinctrl"), 4):
            ref_text = _safe_text(ref, 160).strip()
            if not ref_text:
                continue
            pinctrl_id = add_node("hwmap", hwmap_path, f"pinctrl {ref_text}",
                                  confidence=0.86,
                                  extra={"node": ref_text, "stage": "pinctrl"},
                                  provenance="provider")
            add_edge(pid, pinctrl_id, "configures", confidence=0.84)
        for pin in _bounded_rows(periph.get("pins"), 16):
            pin_text = _safe_text(pin, 160).strip()
            if not pin_text:
                continue
            pin_id = add_node("hwmap", hwmap_path, f"引脚 {pin_text}",
                              confidence=0.82,
                              extra={"node": pin_text, "stage": "pin"},
                              provenance="provider")
            add_edge(pid, pin_id, "routes_pin", confidence=0.8)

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
    address_space = _mapping(fw.get("address_space"))
    as_cap, as_cap_reason, as_status = mmio_index.address_space_confidence_cap(address_space)
    mmio_ver_default = "refuted" if as_status == "refuted" else "unverified"
    partition_ids = {}
    for part in _bounded_rows(fw.get("partitions"), 32):
        if not isinstance(part, dict):
            continue
        name = _safe_text(part.get("name") or "partition", 160).strip()
        try:
            offset = _safe_int_value(part.get("offset"), 0, minimum=0)
            size = _safe_int_value(part.get("size"), 0, minimum=0)
            if offset is None or size is None:
                continue
        except Exception:
            continue
        label = f"分区 {name} @ 0x{max(0, offset):x}"
        pid = add_node(
            "firmware", fw.get("firmware_path") or static_path, label,
            confidence=0.94,
            extra={"partition": name, "offset": max(0, offset),
                   "size": max(0, size), "format": part.get("format") or "",
                   "validation_status": part.get("validation_status") or "not_provided",
                   "source_offset": part.get("source_offset", offset),
                   "source_size": part.get("source_size", size),
                   "next_scan_offset": part.get("next_scan_offset", offset),
                   "next_scan_size": part.get("next_scan_size", size)},
        )
        if pid:
            partition_ids[name.casefold()] = pid
            add_edge(fw_id, pid, "contains_partition", confidence=0.94)

    def _partition_for_path(source_path):
        source_name = os.path.basename(_safe_text(source_path, 1024).replace("\\", "/")).casefold()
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
        reg = _safe_text(mmio.get("register") or "MMIO", 160).strip()
        addr = _safe_text(mmio.get("mmio_hex"), 80).strip()
        pname = _safe_text(mmio.get("peripheral"), 120).strip() or reg.split("_", 1)[0]
        reg_conf, reg_capped, reg_reason, _ = mmio_index.cap_confidence(0.88, address_space)
        rid = add_node("firmware", static_path, f"{reg} {addr}".strip(),
                       confidence=reg_conf,
                       extra={"address": addr, "register": reg, "peripheral": pname,
                              "confidence_capped": reg_capped,
                              "confidence_cap_reason": reg_reason,
                              "verification_status": mmio_ver_default})
        add_edge(fw_id, rid, "references", confidence=reg_conf,
                 confidence_capped=reg_capped, confidence_cap_reason=reg_reason)
        pid_hw = periph_ids.get(pname.casefold())
        if pid_hw and rid:
            add_edge(pid_hw, rid, "declares_register", confidence=reg_conf,
                     provenance="provider", confidence_capped=reg_capped,
                     confidence_cap_reason=reg_reason)
        for fn in _bounded_rows(mmio.get("functions"), 8):
            if not isinstance(fn, dict):
                continue
            name = _safe_text(fn.get("name") or "subroutine", 160).strip()
            ea = fn.get("ea")
            parsed_ea = _safe_int_value(ea, None, minimum=0)
            ea_text = f"0x{parsed_ea:x}" if parsed_ea is not None else _safe_text(ea, 80)
            fn_conf, fn_capped, fn_reason, _ = mmio_index.cap_confidence(0.92, address_space)
            xref_conf, xref_capped, xref_reason, _ = mmio_index.cap_confidence(0.86, address_space)
            fid = add_node("firmware", static_path, f"函数 {name} {ea_text}".strip(),
                           confidence=fn_conf,
                           extra={"address": ea_text, "confidence_capped": fn_capped,
                                  "confidence_cap_reason": fn_reason,
                                  "verification_status": mmio_ver_default})
            add_edge(rid, fid, "mmio_xref", confidence=xref_conf,
                     confidence_capped=xref_capped, confidence_cap_reason=xref_reason)
            add_edge(_partition_for_path(static_path), fid, "contains_function", confidence=0.82)

    # Bidirectional peripheral access fingerprint index (Function <-> Peripheral/Register)
    pindex = _mapping(fw.get("peripheral_index"))
    for acc in _bounded_rows(pindex.get("accesses"), 240):
        if not isinstance(acc, dict):
            continue
        pname = _safe_text(acc.get("peripheral"), 120).strip()
        reg_lbl = _safe_text(acc.get("register") or acc.get("register_symbol") or "MMIO", 160).strip()
        mmio_hex = _safe_text(acc.get("mmio_hex"), 80).strip()
        atype = _safe_text(acc.get("access_type") or "xref", 32).strip().lower()
        raw_c = acc.get("raw_confidence") if isinstance(acc.get("raw_confidence"), (int, float)) else acc.get("confidence", 0.78)
        eff_c, capped_c, reason_c, _ = mmio_index.cap_confidence(raw_c, address_space)
        acc_prov = _provenance(acc.get("provenance"), confidence=eff_c, default="inferred")
        rid = add_node(
            "firmware", static_path, f"{reg_lbl} {mmio_hex}".strip(),
            confidence=eff_c,
            extra={
                "address": mmio_hex, "register": reg_lbl, "peripheral": pname,
                "stage": "mmio_index", "access_type": atype,
                "read_sensitive": bool(acc.get("read_sensitive")),
                "read_action": _safe_text(acc.get("read_action"), 48),
                "svd_defined": bool(acc.get("svd_defined")),
                "confidence_capped": capped_c, "confidence_cap_reason": reason_c,
                "verification_status": mmio_ver_default,
            },
            provenance=acc_prov,
        )
        add_edge(fw_id, rid, "references", confidence=eff_c,
                 confidence_capped=capped_c, confidence_cap_reason=reason_c)
        pid_hw = periph_ids.get(pname.casefold())
        if pid_hw and rid:
            add_edge(pid_hw, rid, "declares_register", confidence=eff_c,
                     provenance="provider", confidence_capped=capped_c,
                     confidence_cap_reason=reason_c)
        fn_name = _safe_text(acc.get("function_name") or "subroutine", 160).strip()
        fn_ea_hex = _safe_text(acc.get("function_ea_hex"), 64).strip()
        if not fn_ea_hex:
            fea_int = _safe_int_value(acc.get("function_ea"), None, minimum=0)
            fn_ea_hex = f"0x{fea_int:x}" if fea_int is not None else ""
        insn_ea_hex = _safe_text(acc.get("insn_ea_hex"), 64).strip()
        fid = add_node(
            "firmware", static_path, f"函数 {fn_name} {fn_ea_hex}".strip(),
            confidence=eff_c,
            extra={
                "address": fn_ea_hex, "insn_ea": insn_ea_hex, "stage": "function",
                "confidence_capped": capped_c, "confidence_cap_reason": reason_c,
                "verification_status": mmio_ver_default,
            },
            provenance=acc_prov,
        )
        if fid and rid:
            rel = f"mmio_{atype}" if atype in {"read", "write", "address_ref", "xref"} else "mmio_xref"
            add_edge(fid, rid, rel, confidence=eff_c, provenance=acc_prov,
                     confidence_capped=capped_c, confidence_cap_reason=reason_c)
            add_edge(_partition_for_path(static_path), fid, "contains_function", confidence=0.82)

    # The function index is intentionally separate from MMIO xrefs.  A
    # function can be relevant to a peripheral through a call chain even when
    # the current decoder did not recover a direct register access.  Keeping a
    # bounded index makes that uncertainty explicit and gives the UI a stable
    # function-level target for later cross-layer enrichment.
    for fn in _bounded_rows(fw.get("function_index"), 256):
        if not isinstance(fn, dict):
            continue
        name = _safe_text(fn.get("name") or "subroutine", 160).strip()
        try:
            ea = _safe_int_value(fn.get("ea"), None, minimum=0)
            if ea is None:
                raise ValueError("invalid address")
            ea_text = f"0x{ea:x}"
        except Exception:
            continue
        size = fn.get("size")
        fid = add_node(
            "firmware", static_path, f"函数索引 {name} {ea_text}",
            confidence=0.9,
            extra={"address": ea_text, "size": size, "stage": "function_index"},
            provenance="provider",
        )
        add_edge(fw_id, fid, "contains_function", confidence=0.9)
        add_edge(_partition_for_path(static_path), fid, "contains_function", confidence=0.82)

    # The independent CFG decoder adds a reviewable second hop below each
    # MMIO-referenced function.  Block IDs and edge IDs come from cfg_core,
    # while graph IDs remain owned by this module so exports use one namespace.
    # CFG anchors are a high-value reverse-engineering input.  They used to be
    # consumed through the silent bounded iterator, which meant a report with
    # more functions/blocks than the graph budget could look complete even
    # though the tail had been dropped.  Keep the bounded prefix, but retain an
    # explicit truncation bit for the graph and session manifest.
    cfg_anchors, cfg_anchors_truncated = _bounded_rows_with_flag(fw.get("cfg_anchors"), 12)
    cfg_blocks_truncated = False
    cfg_edges_truncated = False
    cfg_dataflow_truncated = False
    for anchor in cfg_anchors:
        if not isinstance(anchor, dict):
            continue
        name = _safe_text(anchor.get("function_name") or "subroutine", 160).strip()
        ea = anchor.get("function_ea")
        try:
            parsed_ea = _safe_int_value(ea, None, minimum=0)
            ea_text = f"0x{parsed_ea:x}" if parsed_ea is not None else ""
        except Exception:
            ea_text = _safe_text(ea, 40)
        fid = add_node("firmware", static_path, f"函数 {name} {ea_text}".strip(),
                       confidence=0.92, extra={"address": ea_text, "stage": "function"})
        add_edge(_partition_for_path(static_path), fid, "contains_function", confidence=0.82)
        block_ids = {}
        blocks, blocks_truncated = _bounded_rows_with_flag(anchor.get("blocks"), 128)
        cfg_blocks_truncated = cfg_blocks_truncated or blocks_truncated
        for block in blocks:
            if not isinstance(block, dict):
                continue
            start = block.get("start")
            end = block.get("end")
            try:
                parsed_start = _safe_int_value(start, None, minimum=0)
                parsed_end = _safe_int_value(end, None, minimum=0)
                start_text = f"0x{parsed_start:x}" if parsed_start is not None else "?"
                end_text = f"0x{parsed_end:x}" if parsed_end is not None else "?"
            except Exception:
                start_text, end_text = _safe_text(start or "?", 40), _safe_text(end or "?", 40)
            label = f"CFG 基本块 {start_text}-{end_text}"
            raw_id = _safe_text(block.get("evidence_id"), 80)
            bid = add_node(
                "firmware", static_path, label,
                confidence=block.get("confidence") if isinstance(block.get("confidence"), (int, float)) else 0.7,
                extra={"address": start_text, "stage": "cfg",
                       "source_evidence_id": raw_id},
            )
            if raw_id and bid:
                block_ids[raw_id] = bid
            add_edge(fid, bid, "cfg_contains", confidence=0.78)
        edges_for_anchor, edges_truncated = _bounded_rows_with_flag(anchor.get("edges"), 256)
        cfg_edges_truncated = cfg_edges_truncated or edges_truncated
        for edge in edges_for_anchor:
            if not isinstance(edge, dict):
                continue
            src = block_ids.get(_safe_text(edge.get("source"), 80))
            dst = block_ids.get(_safe_text(edge.get("target"), 80))
            if not src or not dst:
                continue
            kind = _safe_text(edge.get("kind") or "flow", 40)
            confidence = edge.get("confidence") if isinstance(edge.get("confidence"), (int, float)) else 0.6
            add_edge(src, dst, f"cfg_{kind}", confidence=confidence)
        instruction_blocks = {}
        for block in blocks:
            if not isinstance(block, dict):
                continue
            bid = block_ids.get(_safe_text(block.get("evidence_id"), 80))
            if not bid:
                continue
            for instruction_id in _bounded_rows(block.get("instructions"), 128):
                instruction_blocks[_safe_text(instruction_id, 80)] = bid
        dataflow = _mapping(anchor.get("dataflow"))
        links, links_truncated = _bounded_rows_with_flag(dataflow.get("links"), 256)
        unknown_rows, unknown_truncated = _bounded_rows_with_flag(dataflow.get("unknown"), 32)
        cfg_dataflow_truncated = cfg_dataflow_truncated or links_truncated or unknown_truncated
        for link in links:
            if not isinstance(link, dict):
                continue
            source_block = instruction_blocks.get(_safe_text(link.get("source"), 80))
            target_block = instruction_blocks.get(_safe_text(link.get("target"), 80))
            register = _safe_text(link.get("register") or "reg", 32)
            definition = _safe_text(link.get("definition_address") or "?", 40)
            use = _safe_text(link.get("use_address") or "?", 40)
            fact = add_node(
                "firmware", static_path,
                f"数据流 {register} {definition}->{use}",
                confidence=link.get("confidence") if isinstance(link.get("confidence"), (int, float)) else 0.5,
                extra={"address": use, "stage": "dataflow", "register": register,
                       "source_evidence_id": _safe_text(link.get("evidence_id"), 80)},
            )
            if source_block and fact:
                add_edge(source_block, fact, "cfg_dataflow_def", confidence=link.get("confidence", 0.5))
            if fact and target_block:
                add_edge(fact, target_block, "cfg_dataflow_use", confidence=link.get("confidence", 0.5))
        for item in unknown_rows:
            if not isinstance(item, dict):
                continue
            target_block = instruction_blocks.get(_safe_text(item.get("use"), 80))
            if not target_block:
                continue
            register = _safe_text(item.get("register") or "reg", 32)
            address = _safe_text(item.get("address") or "?", 40)
            unknown_flow = add_node(
                "firmware", static_path, f"数据流未解析 {register} @ {address}",
                confidence=0.28, extra={"address": address, "stage": "dataflow",
                                       "register": register,
                                       "source_evidence_id": _safe_text(item.get("evidence_id"), 80)},
                provenance="unknown",
            )
            add_edge(target_block, unknown_flow, "cfg_dataflow_unknown", confidence=0.28)
        if not anchor.get("decoder_available") and fid:
            reason = _safe_text(anchor.get("reason") or "自研解码器不可用", 120)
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
        "schema_version": "1.1",
        "id_scheme": "sha256(layer|source_identity_or_normalized_full_source|label)[:16]",
        "legacy_id_scheme": "sha256(layer|normalized_full_source|label)[:16]",
        "provenance_schema": ["observed", "provider", "inferred", "unknown"],
        "verification_schema": ["unverified", "analyst_verified", "refuted", "confirmed_by_runtime"],
        # These are deliberately copied as bounded stage-level metadata.  They
        # make the address assumption and limited CFG scope visible to API
        # consumers without duplicating the full pipeline report in the graph.
        "address_space": address_space,
        "address_space_policy": {
            "status": as_status,
            "confidence_cap": as_cap,
            "confidence_cap_reason": as_cap_reason,
        },
        "coverage": _mapping(fw.get("cfg_coverage")) if isinstance(fw, dict) else {},
        "peripheral_index_summary": _mapping(pindex.get("summary")) if isinstance(pindex, dict) else {},
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "truncated": bool(chains_truncated or findings_truncated
                           or bool(fw.get("function_index_truncated"))
                           or bool(fw.get("partitions_truncated"))
                           or cfg_anchors_truncated or cfg_blocks_truncated
                           or cfg_edges_truncated or cfg_dataflow_truncated
                           or node_budget_hit or edge_budget_hit),
        "input_truncated": {
            "chains": bool(chains_truncated),
            "findings": bool(findings_truncated),
            "functions": bool(fw.get("function_index_truncated")),
            "partitions": bool(fw.get("partitions_truncated")),
            "cfg_anchors": bool(cfg_anchors_truncated),
            "cfg_blocks": bool(cfg_blocks_truncated),
            "cfg_edges": bool(cfg_edges_truncated),
            "cfg_dataflow": bool(cfg_dataflow_truncated),
        },
    }
    return graph


def attach(report: dict) -> dict:
    """就地附加证据图并返回 report，供 API、Markdown 和 SARIF 共用。"""
    if not isinstance(report, dict):
        return report
    report["evidence_graph"] = build(report)
    return report


_VALID_VERIFICATIONS = frozenset({
    "unverified", "analyst_verified", "refuted", "confirmed_by_runtime",
})


def apply_verifications(graph: dict, overrides: dict) -> dict:
    """Apply bounded analyst/runtime verification status overrides to graph nodes.

    Returns a summary of applied updates without mutating unrecognized statuses.
    """
    if not isinstance(graph, dict) or not isinstance(overrides, dict):
        return {"updated": 0, "skipped": 0}
    updated = 0
    skipped = 0
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    by_id = {
        str(n.get("evidence_id") or ""): n
        for n in (graph.get("nodes") or ()) if isinstance(n, dict) and n.get("evidence_id")
    }
    for eid, spec in list(overrides.items())[:MAX_NODES]:
        node = by_id.get(str(eid or ""))
        if node is None:
            skipped += 1
            continue
        if isinstance(spec, str):
            status, note, actor = spec, "", "analyst"
        elif isinstance(spec, dict):
            status = _safe_text(spec.get("verification_status") or spec.get("status"), 48).strip()
            note = _safe_text(spec.get("note") or spec.get("verification_note"), 240).strip()
            actor = _safe_text(spec.get("actor") or spec.get("verified_by") or "analyst", 64).strip()
        else:
            skipped += 1
            continue
        if status not in _VALID_VERIFICATIONS:
            skipped += 1
            continue
        node["verification_status"] = status
        node["verified_by"] = actor
        node["verified_at"] = now
        if note:
            node["verification_note"] = note
        if status == "refuted":
            node["confidence"] = min(_safe_confidence(node.get("confidence")), 0.2)
            node["confidence_capped"] = True
        updated += 1
    return {"updated": updated, "skipped": skipped}


_DIFF_NODE_FIELDS = (
    "evidence_id", "layer", "source_path", "source_name", "label", "address",
    "confidence", "confidence_basis", "confidence_capped", "provenance", "offset", "partition",
    "designator", "net", "node", "base", "peripheral", "register", "format",
    "size", "stage", "status", "source_evidence_id", "validation_status",
    "source_offset", "source_size", "next_scan_offset", "next_scan_size",
    "verification_status", "read_sensitive", "access_type",
)
_DIFF_EDGE_FIELDS = ("source", "target", "relation", "confidence", "confidence_capped", "provenance", "chain_id")


def _diff_scalar(value, *, limit=1024):
    """Return a bounded JSON scalar for a diff payload."""
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return max(-(1 << 64), min(value, (1 << 64) - 1))
    if type(value) is float:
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
        cap = _safe_int_value(max_items, 256, minimum=1, maximum=1000)
    except Exception:
        cap = 256
    left_graph = _diff_graph_payload(left)
    right_graph = _diff_graph_payload(right)
    left_nodes = _index_diff_rows(left_graph, "nodes", lambda row: _safe_text(row.get("evidence_id"), 160), MAX_NODES)
    right_nodes = _index_diff_rows(right_graph, "nodes", lambda row: _safe_text(row.get("evidence_id"), 160), MAX_NODES)

    def edge_key(row):
        source = _safe_text(row.get("source"), 160)
        target = _safe_text(row.get("target"), 160)
        relation = _safe_text(row.get("relation") or "related", 120)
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
        # A diff of an already-truncated graph is necessarily incomplete even
        # when this comparison itself fits under max_items. Preserve that
        # signal so callers do not present a partial comparison as exhaustive.
        "truncated": bool(left_graph.get("truncated") or right_graph.get("truncated")),
        "input_truncated": {
            "left": bool(left_graph.get("truncated")),
            "right": bool(right_graph.get("truncated")),
        },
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

    # Semantic (address- and file-hash-independent) diff so relinking / NOP shifts
    # do not drown genuine peripheral / hardware / security changes in noise.
    def _row_sem(row):
        sk = _safe_text(row.get("semantic_key"), 240)
        if sk:
            return sk
        return _semantic_key(row.get("layer") or "", row.get("label") or "", row)

    l_sem = _index_diff_rows(left_graph, "nodes", _row_sem, MAX_NODES)
    r_sem = _index_diff_rows(right_graph, "nodes", _row_sem, MAX_NODES)
    sem_fields = ("layer", "peripheral", "register", "access_type", "read_sensitive",
                  "verification_status", "provenance", "catalog_source")
    sem_added = [_diff_record(r_sem[k], ("semantic_key",) + sem_fields) for k in sorted(set(r_sem) - set(l_sem))[:cap]]
    sem_removed = [_diff_record(l_sem[k], ("semantic_key",) + sem_fields) for k in sorted(set(l_sem) - set(r_sem))[:cap]]
    sem_changed = []
    for k in sorted(set(l_sem) & set(r_sem)):
        b_rec, a_rec, chg = compare_rows(l_sem[k], r_sem[k], sem_fields)
        if chg and len(sem_changed) < cap:
            sem_changed.append({"semantic_key": k, "fields": chg, "before": b_rec, "after": a_rec})
    result["semantic_diff"] = {
        "nodes": {"added": sem_added, "removed": sem_removed, "changed": sem_changed},
        "summary": {
            "nodes_added": len(sem_added),
            "nodes_removed": len(sem_removed),
            "nodes_changed": len(sem_changed),
            "peripheral_nodes_changed": sum(
                1 for x in sem_added + sem_removed if x.get("peripheral") or x.get("register")
            ) + sum(
                1 for x in sem_changed
                if (x.get("before") or {}).get("peripheral") or (x.get("before") or {}).get("register")
            ),
        },
    }
    return result

