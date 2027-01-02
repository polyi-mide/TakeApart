"""Bounded differences between two TakeApart pipeline reports.

The helper compares structured analysis output only.  It never opens source
files, starts a provider, or follows paths from a report.  This makes it safe
to use for saved reports from different machines and keeps the result small
enough for the UI and assistant.
"""

from __future__ import annotations

import math

from . import evidence_graph
from . import func_match

MAX_DOMAIN_ROWS = 512
MAX_FIELD_TEXT = 512
_DOMAINS = ("hardware", "hwmap", "partitions", "mmio", "peripheral_index", "cfg", "models", "binaries")


def _rows(value, cap=MAX_DOMAIN_ROWS):
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return ()
    try:
        iterator = iter(value)
    except TypeError:
        return ()
    for index, row in enumerate(iterator):
        if index >= max(0, int(cap)):
            break
        if isinstance(row, dict):
            yield row


def _text(value, limit=MAX_FIELD_TEXT):
    return str(value or "").replace("\x00", "").strip()[:limit]


def _scalar(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return max(-(1 << 63), min(value, (1 << 63) - 1))
    if isinstance(value, float):
        return round(value, 6) if math.isfinite(value) else None
    if isinstance(value, str):
        return _text(value)
    return None


def _list(value, cap=32):
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return []
    try:
        iterator = iter(value)
    except TypeError:
        return []
    out = []
    for index, item in enumerate(iterator):
        if index >= max(0, int(cap)):
            break
        scalar = _scalar(item)
        if scalar not in (None, ""):
            out.append(scalar)
    return out


def _report(value):
    return value if isinstance(value, dict) else {}


def _stage(report, name):
    stages = report.get("stages")
    return stages.get(name) if isinstance(stages, dict) and isinstance(stages.get(name), dict) else {}


def _record(key, fields):
    out = {"key": _text(key, 240)}
    for name, value in fields.items():
        if isinstance(value, dict):
            nested = {}
            for nested_name, nested_value in value.items():
                scalar = _scalar(nested_value)
                if scalar not in (None, ""):
                    nested[_text(nested_name, 80)] = scalar
            if nested:
                out[_text(name, 80)] = nested
        elif isinstance(value, (list, tuple)):
            items = _list(value, 32)
            if items:
                out[_text(name, 80)] = items
        else:
            scalar = _scalar(value)
            if scalar not in (None, ""):
                out[_text(name, 80)] = scalar
    return out


def _domain_rows(report, domain):
    hw = _stage(report, "hardware")
    hwmap = _stage(report, "hwmap")
    fw = _stage(report, "firmware")
    models = _stage(report, "models")
    if domain == "hardware":
        out = []
        for row in _rows(hw.get("pin_map")):
            peripheral = _text(row.get("peripheral"))
            if peripheral:
                out.append(_record(peripheral, {"nets": _list(row.get("nets"), 16)}))
        return out
    if domain == "hwmap":
        out = []
        for row in _rows(hwmap.get("peripherals")):
            key = _text(row.get("node") or row.get("name") or row.get("base"))
            if key:
                out.append(_record(key, {
                    "name": row.get("name"), "base": row.get("base"),
                    "status": row.get("status"), "compatible": _list(row.get("compatible"), 8),
                }))
        return out
    if domain == "partitions":
        out = []
        for row in _rows(fw.get("partitions"), 128):
            key = "{}@{}".format(_text(row.get("name") or "partition"), _text(row.get("offset") or 0))
            out.append(_record(key, {
                "name": row.get("name"), "offset": row.get("offset"),
                "size": row.get("size"), "format": row.get("format"),
            }))
        return out
    if domain == "mmio":
        out = []
        for row in _rows(fw.get("mmio_items"), 160):
            key = _text(row.get("mmio_hex") or row.get("register"))
            if not key:
                continue
            functions = []
            for fn in _rows(row.get("functions"), 16):
                functions.append(_text(fn.get("name") or fn.get("ea")))
            out.append(_record(key, {
                "register": row.get("register"), "address": row.get("mmio_hex"),
                "category": row.get("category"), "functions": functions,
            }))
        return out
    if domain == "peripheral_index":
        pidx = fw.get("peripheral_index") if isinstance(fw.get("peripheral_index"), dict) else {}
        out = []
        for periph in _rows(pidx.get("by_peripheral"), 128):
            pname = _text(periph.get("peripheral"), 128)
            bnets = _list(periph.get("board_nets"), 8)
            cat = _text(periph.get("category"), 48)
            for reg in _rows(periph.get("registers"), 128):
                rname = _text(reg.get("register") or reg.get("register_symbol"), 160)
                key = rname or f"{pname}@{_text(reg.get('mmio_hex'), 32)}"
                if not key:
                    continue
                gpio_bits = sorted({
                    int(b)
                    for fn in _rows(reg.get("functions"), 32)
                    for b in (fn.get("gpio_bits") or ())
                    if isinstance(b, int)
                })
                access_types = sorted({
                    _text(t, 24) for t in (reg.get("access_types") or ()) if _text(t, 24)
                })
                out.append(_record(key, {
                    "peripheral": pname,
                    "register": rname,
                    "category": cat,
                    "access_types": access_types,
                    "gpio_bits": gpio_bits,
                    "board_nets": bnets,
                    "read_sensitive": bool(reg.get("read_sensitive")),
                    "svd_defined": bool(reg.get("svd_defined")),
                    "catalog_source": reg.get("catalog_source"),
                    "function_count": len(list(_rows(reg.get("functions"), 64))),
                }))
        return out
    if domain == "cfg":
        out = []
        for row in _rows(fw.get("cfg_anchors"), 64):
            key = _text(row.get("function_ea") or row.get("function_name"))
            if not key:
                continue
            stats = row.get("stats") if isinstance(row.get("stats"), dict) else {}
            out.append(_record(key, {
                "function": row.get("function_name"), "decoder_available": row.get("decoder_available"),
                "truncated": row.get("truncated"),
                "blocks": stats.get("blocks"), "edges": stats.get("edges"),
                "unknown": len(list(_rows(row.get("unknown"), 32))),
            }))
        return out
    if domain == "models":
        out = []
        for row in _rows(models.get("items"), 128):
            key = _text(row.get("path") or row.get("name") or row.get("format"))
            if key:
                out.append(_record(key, {
                    "name": row.get("name"), "format": row.get("format"),
                    "target_platform": row.get("target_platform"),
                    "tensors": row.get("tensors_count"), "risk_level": row.get("risk_level"),
                }))
        return out
    if domain == "binaries":
        out = []
        for row in _rows(report.get("binaries"), 128):
            key = _text(row.get("path") or row.get("rel") or row.get("name"))
            if key:
                out.append(_record(key, {
                    "rel": row.get("rel"), "format": row.get("format"),
                    "arch": row.get("arch"), "init": row.get("init"),
                }))
        return out
    return []


def diff_reports(left, right, *, max_items=256):
    """Compare two reports and include their bounded evidence-graph diff."""
    try:
        cap = max(1, min(int(max_items), 1000))
    except (TypeError, ValueError, OverflowError):
        cap = 256
    left = _report(left)
    right = _report(right)
    result = {"version": 1, "domains": {}, "summary": {}, "truncated": False}
    emitted = 0

    def append(bucket, row):
        nonlocal emitted
        if emitted >= cap:
            result["truncated"] = True
            return
        bucket.append(row)
        emitted += 1

    for domain in _DOMAINS:
        before = {row["key"]: row for row in _domain_rows(left, domain) if row.get("key")}
        after = {row["key"]: row for row in _domain_rows(right, domain) if row.get("key")}
        section = {"added": [], "removed": [], "changed": []}
        for key in sorted(set(after) - set(before)):
            append(section["added"], after[key])
        for key in sorted(set(before) - set(after)):
            append(section["removed"], before[key])
        for key in sorted(set(before) & set(after)):
            if before[key] == after[key]:
                continue
            fields = sorted(set(before[key]) | set(after[key]))
            fields = [field for field in fields if field != "key" and before[key].get(field) != after[key].get(field)]
            append(section["changed"], {"key": key, "fields": fields,
                                        "before": before[key], "after": after[key]})
        result["domains"][domain] = section
        result["summary"][domain] = {
            "added": len(section["added"]), "removed": len(section["removed"]),
            "changed": len(section["changed"]),
        }

    result["evidence_graph"] = evidence_graph.diff(left, right, max_items=max(1, cap - emitted))
    result["function_matches"] = func_match.match_functions(left, right)
    pidx_sec = result["domains"].get("peripheral_index") or {"added": [], "removed": [], "changed": []}
    gpio_bit_changes = [
        row for row in pidx_sec.get("changed", [])
        if "gpio_bits" in (row.get("fields") or [])
    ]
    fm_sum = result["function_matches"].get("summary") or {}
    result["semantic_summary"] = {
        "peripheral_added": len(pidx_sec.get("added", [])),
        "peripheral_removed": len(pidx_sec.get("removed", [])),
        "peripheral_changed": len(pidx_sec.get("changed", [])),
        "gpio_bit_changes": len(gpio_bit_changes),
        "relocated_only_functions": fm_sum.get("relocated_only", 0),
        "semantically_changed_functions": fm_sum.get("semantically_changed", 0),
        "unmatched_functions": fm_sum.get("unmatched_added", 0) + fm_sum.get("unmatched_removed", 0),
    }
    result["summary"]["total"] = sum(
        sum(section.values()) for name, section in result["summary"].items() if name != "total"
    )
    if result["evidence_graph"].get("truncated"):
        result["truncated"] = True
    return result
