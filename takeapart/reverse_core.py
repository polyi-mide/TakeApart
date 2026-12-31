"""Bounded reverse-engineering function dossiers and call graphs.

This module is deliberately engine-agnostic.  It consumes the small records
already returned by a static worker (function rows and ``func_rel``-style
records) and produces a deterministic, bounded graph for the UI, reports and
offline tests.  No disassembler, JVM or third-party source is imported here.

The input is treated as untrusted analysis output.  Every collection, text
field and edge is capped before it is copied to the result.  Addresses are
parsed as scalar integers only, so arbitrary labels cannot become executable
or path-like values.
"""

from __future__ import annotations

import hashlib
import math
import ntpath
import posixpath
import re
from collections.abc import Mapping
from .safe_text import safe_text as _bounded_safe_text, safe_int as _safe_int, safe_float as _safe_float

MAX_FUNCTIONS = 60_000
MAX_EDGES = 160_000
MAX_NEIGHBORS = 64
MAX_EXTERNALS = 8_000
MAX_TEXT = 240
MAX_EVIDENCE = 8
_ADDR_MAX = (1 << 64) - 1
_ADDR_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$")


def _bounded_cap(value, default, maximum):
    value = _safe_int(value, _safe_int(default, 1, minimum=1), minimum=1,
                      maximum=_safe_int(maximum, 1, minimum=1))
    return value if value is not None else 1


def _clip_text(value, limit=MAX_TEXT):
    cap = _safe_int(limit, MAX_TEXT, minimum=0)
    return _bounded_safe_text(value, cap, strip=True, clean=True)


def _norm_source(value):
    raw = _clip_text(value, 1024)
    if not raw:
        return ""
    try:
        if "\\" in raw or re.match(r"^[A-Za-z]:[\\/]", raw):
            return ntpath.normpath(raw).replace("\\", "/").casefold()
        return posixpath.normpath(raw).casefold()
    except Exception:
        return raw.casefold()


def parse_address(value):
    """Return a non-negative 64-bit address, or ``None`` for malformed input."""
    if type(value) is int:
        return value if 0 <= value <= _ADDR_MAX else None
    text = _bounded_safe_text(value, 128, strip=True, clean=True)
    if not _ADDR_RE.fullmatch(text):
        return None
    return _safe_int(text, None, minimum=0, maximum=_ADDR_MAX)


def stable_function_id(source, ea, name=""):
    """Create an opaque, deterministic id for one source function."""
    addr = parse_address(ea)
    addr_text = f"0x{addr:x}" if addr is not None else "?"
    # An address is the durable locator.  A symbol rename must not invalidate
    # links to the same function.  Name participates only for address-less
    # synthetic/external nodes where it is the sole available locator.
    name_key = "" if addr is not None else _clip_text(name).casefold()
    key = "|".join((_norm_source(source), addr_text, name_key))
    return "fn-" + hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:20]


def _bounded_iter(value, cap):
    if isinstance(value, Mapping) or isinstance(value, (str, bytes, bytearray)):
        return iter(())
    try:
        iterator = iter(() if value is None else value)
    except Exception:
        return iter(())
    limit = _safe_int(cap, 0, minimum=0)

    def take():
        # Providers may expose a lazy iterator backed by a failed worker or a
        # hostile adapter. Iteration errors become an incomplete result rather
        # than escaping as an API 500 after the caller already received rows.
        try:
            for index, item in enumerate(iterator):
                if index >= limit:
                    break
                yield item
        except Exception:
            return

    return take()


def _bounded_collect(value, cap):
    """Collect a bounded provider prefix and report exhaustion failures."""
    if isinstance(value, Mapping) or isinstance(value, (str, bytes, bytearray)):
        return [], False
    try:
        iterator = iter(() if value is None else value)
        limit = _safe_int(cap, 0, minimum=0)
    except Exception:
        return [], True
    rows = []
    for _ in range(limit + 1):
        try:
            row = next(iterator)
        except StopIteration:
            return rows, False
        except Exception:
            return rows, True
        if len(rows) >= limit:
            return rows, True
        rows.append(row)
    return rows, True


def _first(mapping, *keys):
    if not isinstance(mapping, Mapping):
        return None
    for key in keys:
        try:
            if key in mapping:
                value = mapping[key]
            else:
                continue
        except Exception:
            continue
        # Avoid invoking arbitrary ``__eq__`` implementations from an
        # untrusted provider object. Only the two scalar empty forms are
        # treated as absent.
        if value is not None and not (isinstance(value, str) and value == ""):
            return value
    return None


def _mapping_get(mapping, key, default=None):
    """Read an untrusted Mapping without allowing adapter exceptions to escape."""
    if not isinstance(mapping, Mapping):
        return default
    try:
        return mapping.get(key, default)
    except Exception:
        try:
            return mapping[key]
        except Exception:
            return default


def _function_fields(row):
    if not isinstance(row, Mapping):
        return None
    func_value = _mapping_get(row, "func")
    nested = func_value if isinstance(func_value, Mapping) else row
    ea = _first(nested, "ea", "start", "entry", "address", "offset")
    name = _clip_text(_first(nested, "name", "label", "symbol") or "")
    ea = parse_address(ea)
    if ea is None and not name:
        return None
    if not name:
        name = f"sub_{ea:x}" if ea is not None else "sub_?"
    start = ea
    end = parse_address(_first(nested, "end", "stop", "max_ea"))
    size = _first(nested, "size", "length")
    size = _safe_int(size, None, minimum=0, maximum=_ADDR_MAX) if size is not None else None
    if size is not None and not 1 <= size <= _ADDR_MAX:
        size = None
    if start is not None and end is not None and end < start:
        end = None
    if start is not None and end is not None and end >= start and size is None:
        size = end - start + 1
    if start is not None and size is not None and end is None:
        end = start + size - 1 if start + size - 1 <= _ADDR_MAX else None
    return {"ea": start, "name": name or "sub_?", "end": end, "size": size}


def _relation_endpoints(row):
    """Yield ``(caller, callee, kind, confidence, evidence)`` tuples.

    Besides flat records, this accepts one ``func_rel`` result with ``func``,
    ``callers`` and ``callees`` arrays.  That keeps the API usable directly
    with existing worker responses without requiring a second adapter layer.
    """
    if not isinstance(row, Mapping):
        return
    owner_value = _mapping_get(row, "func")
    owner = owner_value if isinstance(owner_value, Mapping) else None
    if owner is not None:
        owner_ea = _first(owner, "ea", "start", "entry", "address")
        owner_name = _first(owner, "name", "label", "symbol")

        def endpoint_confidence(item, default=0.94):
            value = (_mapping_get(item, "confidence", _mapping_get(row, "confidence", default))
                     if isinstance(item, Mapping) else _mapping_get(row, "confidence", default))
            value = _safe_float(value, None, minimum=0.0, maximum=1.0)
            if value is not None:
                return round(value, 3)
            return default

        def normalize_endpoint(item):
            """Keep scalar provider endpoints useful without trusting them.

            Ghidra workers normally return mapping rows here, while small
            adapters and exported fixtures often reduce a caller/callee to an
            address or symbol string.  Silently dropping those values made a
            ``func_rel`` response look disconnected even though it contained
            valid edges.  Normalize the scalar form exactly as flat relation
            rows are normalized below, leaving arbitrary objects ignored.
            """
            if isinstance(item, Mapping):
                return item
            if isinstance(item, (int, str)) and not isinstance(item, bool):
                return {"ea": item} if parse_address(item) is not None else {"name": item}
            return None

        def endpoint_values(value):
            # Some providers serialize a one-neighbor relation as a scalar
            # instead of a one-item array. Keep that useful form while still
            # applying the same bounded iteration to hostile collections.
            if isinstance(value, Mapping) or (isinstance(value, (int, str)) and not isinstance(value, bool)):
                return (value,)
            return _bounded_iter(value, MAX_NEIGHBORS)

        for item in endpoint_values(_mapping_get(row, "callers")):
            if item is None:
                break
            endpoint = normalize_endpoint(item)
            if endpoint is not None:
                yield (endpoint, {"ea": owner_ea, "name": owner_name}, "call",
                       endpoint_confidence(item),
                       _mapping_get(item, "ref") if isinstance(item, Mapping) else None)
        for item in endpoint_values(_mapping_get(row, "callees")):
            if item is None:
                break
            endpoint = normalize_endpoint(item)
            if endpoint is not None:
                yield ({"ea": owner_ea, "name": owner_name}, endpoint, "call",
                       endpoint_confidence(item),
                       _mapping_get(item, "ref") if isinstance(item, Mapping) else None)
        return

    caller = _first(row, "caller", "source", "from", "from_func", "caller_ea", "from_ea")
    callee = _first(row, "callee", "target", "to", "to_func", "callee_ea", "to_ea")
    if isinstance(caller, (int, str)):
        caller = {"ea": caller} if parse_address(caller) is not None else {"name": caller}
    if isinstance(callee, (int, str)):
        callee = {"ea": callee} if parse_address(callee) is not None else {"name": callee}
    if caller is None or callee is None:
        return
    kind = _clip_text(_first(row, "kind", "type", "ref_type") or "call", 48).casefold()
    confidence = _safe_float(_mapping_get(row, "confidence", 0.9), 0.9,
                             minimum=0.0, maximum=1.0)
    confidence = round(confidence if confidence is not None else 0.9, 3)
    yield caller, callee, kind or "call", confidence, _first(row, "ref", "site", "address")


def _coverage_metadata(row):
    """Read an optional provider coverage contract without trusting its shape."""
    if not isinstance(row, Mapping):
        return None
    raw = _mapping_get(row, "relationship_coverage", _mapping_get(row, "coverage"))
    if isinstance(raw, Mapping):
        status = _clip_text(_mapping_get(raw, "status") or _mapping_get(raw, "level") or "", 24).casefold()
        limited = _mapping_get(raw, "limited_directions") or _mapping_get(raw, "directions") or ()
        limitations = _mapping_get(raw, "limitations") or ()
        diagnostics = _mapping_get(raw, "diagnostics") or ()
        discovery = bool(_mapping_get(raw, "discovery"))
    else:
        status = _clip_text(raw or "", 24).casefold()
        limited = _mapping_get(row, "limited_directions") or ()
        limitations = _mapping_get(row, "limitations") or ()
        diagnostics = _mapping_get(row, "diagnostics") or ()
        discovery = bool(_mapping_get(row, "discovery"))
    if status not in {"complete", "partial", "unknown"}:
        return None
    def clean(values, limit):
        if isinstance(values, Mapping) or isinstance(values, (str, bytes, bytearray)):
            values = (values,)
        return [_clip_text(value, 160) for value in _bounded_iter(values, limit)
                if _clip_text(value, 160)]
    return {"status": status, "limited_directions": clean(limited, 8),
            "limitations": clean(limitations, 8), "diagnostics": clean(diagnostics, 8),
            "discovery": discovery}


def _resolve_endpoint(endpoint, by_ea, by_name):
    if isinstance(endpoint, Mapping):
        ea = parse_address(_first(endpoint, "ea", "start", "entry", "address", "offset"))
        name = _clip_text(_first(endpoint, "name", "label", "symbol") or "")
    else:
        ea = parse_address(endpoint)
        name = "" if ea is not None else _clip_text(endpoint)
    if ea is not None and ea in by_ea:
        return by_ea[ea]
    if name:
        hit = by_name.get(name.casefold())
        if hit:
            return hit
    return None


def _external_node(source, endpoint):
    if isinstance(endpoint, Mapping):
        ea = parse_address(_first(endpoint, "ea", "start", "entry", "address", "offset"))
        name = _clip_text(_first(endpoint, "name", "label", "symbol") or "external")
    else:
        ea = parse_address(endpoint)
        name = _clip_text(endpoint) if ea is None else "external"
    label = name or (f"external_{ea:x}" if ea is not None else "external")
    return {
        "evidence_id": stable_function_id(source, ea, label),
        "ea": ea,
        "name": label,
        "external": True,
        "start": ea,
        "end": ea,
        "size": None,
        "confidence": 0.58,
    }


def build_function_dossiers(functions=(), relations=(), *, source="", max_functions=MAX_FUNCTIONS,
                            max_edges=MAX_EDGES, max_neighbors=MAX_NEIGHBORS):
    """Build deterministic bounded function dossiers and a directed call graph.

    ``functions`` is normally the ``functions`` array from ``/api/static/functions``.
    ``relations`` may be flat caller/callee rows or ``func_rel`` response objects.
    The result is safe to serialize as JSON and contains no executable content.
    """
    fn_cap = _bounded_cap(max_functions, MAX_FUNCTIONS, MAX_FUNCTIONS)
    edge_cap = _bounded_cap(max_edges, MAX_EDGES, MAX_EDGES)
    neigh_cap = _bounded_cap(max_neighbors, MAX_NEIGHBORS, MAX_NEIGHBORS)
    source = _clip_text(source, 1024)
    # Accept either raw arrays or the dictionaries returned by StaticEngine.
    # A single ``func_rel`` response is wrapped as one relation record.
    if isinstance(functions, Mapping):
        functions = _mapping_get(functions, "functions") or _mapping_get(functions, "items") or ()
    if isinstance(relations, Mapping):
        relation_items = _mapping_get(relations, "relations") or _mapping_get(relations, "items")
        relations = relation_items if relation_items is not None else (relations,)
    nodes = {}
    by_ea = {}
    by_name = {}
    input_truncated = False

    function_rows, functions_truncated = _bounded_collect(functions, fn_cap)
    input_truncated = functions_truncated
    for row in function_rows:
        fields = _function_fields(row)
        if not fields:
            continue
        ea, name = fields["ea"], fields["name"]
        key = ea if ea is not None else ("name", name.casefold())
        if key in by_ea or key in nodes:
            continue
        eid = stable_function_id(source, ea, name)
        node = {
            "evidence_id": eid,
            "ea": ea,
            "name": name,
            "external": False,
            "start": fields["ea"],
            "end": fields["end"],
            "size": fields["size"],
            "confidence": 0.95 if ea is not None else 0.72,
        }
        nodes[key] = node
        if ea is not None:
            by_ea[ea] = node
        by_name.setdefault(name.casefold(), node)

    # Canonical ordering makes IDs and JSON stable even if worker iteration order changes.
    ordered = sorted(nodes.values(), key=lambda row: (row["ea"] is None, row["ea"] or 0,
                                                      row["name"].casefold(), row["evidence_id"]))
    nodes = {row["evidence_id"]: row for row in ordered}

    edge_map = {}
    external_count = 0
    coverage_seen = False
    coverage_status = "complete"
    coverage_directions = []
    coverage_limitations = []
    coverage_diagnostics = []
    discovery_unknown = False
    relation_rows, relations_truncated = _bounded_collect(relations, edge_cap)
    input_truncated = input_truncated or relations_truncated
    for relation in relation_rows:
        if isinstance(relation, Mapping):
            coverage = _coverage_metadata(relation)
            if coverage is None:
                # A provider that omits coverage must not be interpreted as
                # proving that all calls were returned.
                discovery_unknown = True
                coverage_status = "unknown"
            else:
                coverage_seen = True
                if coverage["status"] == "unknown":
                    coverage_status = "unknown"
                elif coverage["status"] == "partial" and coverage_status == "complete":
                    coverage_status = "partial"
                coverage_directions.extend(coverage["limited_directions"])
                coverage_limitations.extend(coverage["limitations"])
                coverage_diagnostics.extend(coverage["diagnostics"])
                discovery_unknown = discovery_unknown or coverage["discovery"]
            for key in ("callers", "callees"):
                values = _mapping_get(relation, key)
                try:
                    if len(values) > MAX_NEIGHBORS:
                        input_truncated = True
                except Exception:
                    pass
        for caller, callee, kind, confidence, evidence in _relation_endpoints(relation) or ():
            src_node = _resolve_endpoint(caller, by_ea, by_name)
            dst_node = _resolve_endpoint(callee, by_ea, by_name)
            if src_node is None:
                candidate = _external_node(source, caller)
                existing = nodes.get(candidate["evidence_id"])
                if existing is None:
                    if external_count >= MAX_EXTERNALS:
                        continue
                    nodes[candidate["evidence_id"]] = candidate
                    external_count += 1
                    src_node = candidate
                else:
                    src_node = existing
            if dst_node is None:
                candidate = _external_node(source, callee)
                existing = nodes.get(candidate["evidence_id"])
                if existing is None:
                    if external_count >= MAX_EXTERNALS:
                        continue
                    nodes[candidate["evidence_id"]] = candidate
                    external_count += 1
                    dst_node = candidate
                else:
                    dst_node = existing
            if src_node["evidence_id"] == dst_node["evidence_id"]:
                continue
            key = (src_node["evidence_id"], dst_node["evidence_id"], kind)
            row = edge_map.get(key)
            if row is None:
                row = {"source": key[0], "target": key[1], "kind": kind,
                       "confidence": confidence, "evidence": []}
                edge_map[key] = row
            else:
                row["confidence"] = max(row["confidence"], confidence)
            if evidence not in (None, "") and len(row["evidence"]) < MAX_EVIDENCE:
                value = parse_address(evidence)
                value = f"0x{value:x}" if value is not None else _clip_text(evidence, 64)
                if value not in row["evidence"]:
                    row["evidence"].append(value)
            if len(edge_map) >= edge_cap:
                input_truncated = True
                break
        if len(edge_map) >= edge_cap:
            break

    edges = sorted(edge_map.values(), key=lambda row: (row["source"], row["target"], row["kind"]))
    adjacency_out = {eid: [] for eid in nodes}
    adjacency_in = {eid: [] for eid in nodes}
    for edge in edges:
        adjacency_out.setdefault(edge["source"], []).append(edge["target"])
        adjacency_in.setdefault(edge["target"], []).append(edge["source"])
    for node in nodes.values():
        eid = node["evidence_id"]
        outgoing = sorted(set(adjacency_out.get(eid, ())))[:neigh_cap]
        incoming = sorted(set(adjacency_in.get(eid, ())))[:neigh_cap]
        node["outgoing"] = outgoing
        node["incoming"] = incoming
        node["fan_out"] = len(adjacency_out.get(eid, ()))
        node["fan_in"] = len(adjacency_in.get(eid, ()))
        if node.get("external"):
            node["role"] = "external"
        elif node["fan_in"] == 0:
            node["role"] = "root"
        elif node["fan_out"] == 0:
            node["role"] = "leaf"
        elif node["fan_in"] > 8 or node["fan_out"] > 8:
            node["role"] = "hub"
        else:
            node["role"] = "internal"

    roots = sorted((n["evidence_id"] for n in nodes.values() if n.get("role") == "root"))
    leaves = sorted((n["evidence_id"] for n in nodes.values() if n.get("role") == "leaf"))
    actual = [n for n in nodes.values() if not n.get("external")]
    if input_truncated:
        coverage_status = "partial"
        coverage_limitations.append("输出达到调用图预算，队列或关系可能未完全展开")
    if not coverage_seen and relations:
        coverage_status = "unknown"
    if discovery_unknown:
        coverage_diagnostics.append("provider 未证明静态调用发现完整")
    # A partial/unknown relationship report cannot claim complete function
    # discovery even when the provider omitted an explicit ``discovery`` flag.
    # Keep this separate from edge confidence so callers do not turn a
    # truncated call graph into a false completeness signal.
    discovery_status = ("reported" if coverage_seen and not discovery_unknown
                        and coverage_status == "complete" else "unknown")
    coverage = {
        "status": coverage_status if relations else "unknown",
        "discovery": discovery_status,
        "limited_directions": sorted(set(coverage_directions))[:8],
        "limitations": sorted(set(coverage_limitations))[:8],
        "diagnostics": sorted(set(coverage_diagnostics))[:8],
    }
    return {
        "version": 1,
        "id_scheme": "sha256(normalized_source|address[|normalized_name_if_missing])[:20]",
        "source": source,
        "functions": sorted(actual, key=lambda row: (row["ea"] is None, row["ea"] or 0,
                                                       row["name"].casefold(), row["evidence_id"])),
        "nodes": sorted(nodes.values(), key=lambda row: row["evidence_id"]),
        "edges": edges,
        "roots": roots[:fn_cap],
        "leaves": leaves[:fn_cap],
        "stats": {
            "functions": len(actual),
            "nodes": len(nodes),
            "external_nodes": sum(1 for n in nodes.values() if n.get("external")),
            "edges": len(edges),
            "max_fan_in": max((n["fan_in"] for n in nodes.values()), default=0),
            "max_fan_out": max((n["fan_out"] for n in nodes.values()), default=0),
        },
        "coverage": coverage,
        "truncated": bool(input_truncated),
    }


build_call_graph = build_function_dossiers

