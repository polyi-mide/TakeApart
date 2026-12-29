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

MAX_FUNCTIONS = 60_000
MAX_EDGES = 160_000
MAX_NEIGHBORS = 64
MAX_EXTERNALS = 8_000
MAX_TEXT = 240
MAX_EVIDENCE = 8
_ADDR_MAX = (1 << 64) - 1
_ADDR_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$")


def _bounded_cap(value, default, maximum):
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        value = int(default)
    return max(1, min(value, int(maximum)))


def _clip_text(value, limit=MAX_TEXT):
    text = str(value or "").replace("\x00", "").strip()
    text = "".join(ch for ch in text if ord(ch) >= 0x20 or ch in "\t\r\n")
    return text[: max(0, int(limit))]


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
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= _ADDR_MAX else None
    text = str(value or "").strip()
    if not _ADDR_RE.fullmatch(text):
        return None
    try:
        result = int(text, 0 if text.lower().startswith("0x") else 10)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if 0 <= result <= _ADDR_MAX else None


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
    except TypeError:
        return iter(())
    limit = max(0, int(cap))

    def take():
        for index, item in enumerate(iterator):
            if index >= limit:
                break
            yield item

    return take()


def _first(mapping, *keys):
    if not isinstance(mapping, Mapping):
        return None
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


def _function_fields(row):
    if not isinstance(row, Mapping):
        return None
    nested = row.get("func") if isinstance(row.get("func"), Mapping) else row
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
    try:
        size = int(size) if size is not None else None
    except (TypeError, ValueError, OverflowError):
        size = None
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
    owner = row.get("func") if isinstance(row.get("func"), Mapping) else None
    if owner:
        owner_ea = _first(owner, "ea", "start", "entry", "address")
        owner_name = _first(owner, "name", "label", "symbol")

        def endpoint_confidence(item, default=0.94):
            value = item.get("confidence") if isinstance(item, Mapping) else row.get("confidence", default)
            try:
                value = float(value)
                if math.isfinite(value):
                    return round(max(0.0, min(1.0, value)), 3)
            except (TypeError, ValueError, OverflowError):
                pass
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

        for item in _bounded_iter(row.get("callers"), MAX_NEIGHBORS):
            if item is None:
                break
            endpoint = normalize_endpoint(item)
            if endpoint is not None:
                yield (endpoint, {"ea": owner_ea, "name": owner_name}, "call",
                       endpoint_confidence(item),
                       item.get("ref") if isinstance(item, Mapping) else None)
        for item in _bounded_iter(row.get("callees"), MAX_NEIGHBORS):
            if item is None:
                break
            endpoint = normalize_endpoint(item)
            if endpoint is not None:
                yield ({"ea": owner_ea, "name": owner_name}, endpoint, "call",
                       endpoint_confidence(item),
                       item.get("ref") if isinstance(item, Mapping) else None)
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
    try:
        confidence = float(row.get("confidence", 0.9))
        if not math.isfinite(confidence):
            raise ValueError("non-finite confidence")
    except (TypeError, ValueError, OverflowError):
        confidence = 0.9
    confidence = round(max(0.0, min(1.0, confidence)), 3)
    yield caller, callee, kind or "call", confidence, _first(row, "ref", "site", "address")


def _coverage_metadata(row):
    """Read an optional provider coverage contract without trusting its shape."""
    if not isinstance(row, Mapping):
        return None
    raw = row.get("relationship_coverage", row.get("coverage"))
    if isinstance(raw, Mapping):
        status = _clip_text(raw.get("status") or raw.get("level") or "", 24).casefold()
        limited = raw.get("limited_directions") or raw.get("directions") or ()
        limitations = raw.get("limitations") or ()
        diagnostics = raw.get("diagnostics") or ()
        discovery = bool(raw.get("discovery"))
    else:
        status = _clip_text(raw or "", 24).casefold()
        limited = row.get("limited_directions") or ()
        limitations = row.get("limitations") or ()
        diagnostics = row.get("diagnostics") or ()
        discovery = bool(row.get("discovery"))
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
        functions = functions.get("functions") or functions.get("items") or ()
    if isinstance(relations, Mapping):
        relation_items = relations.get("relations") or relations.get("items")
        relations = relation_items if relation_items is not None else (relations,)
    nodes = {}
    by_ea = {}
    by_name = {}
    input_truncated = False

    iterator = _bounded_iter(functions, fn_cap + 1)
    for index, row in enumerate(iterator):
        if index >= fn_cap:
            input_truncated = True
            break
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
    relation_iterator = _bounded_iter(relations, edge_cap + 1)
    for relation_index, relation in enumerate(relation_iterator):
        if relation_index >= edge_cap:
            input_truncated = True
            break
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
                values = relation.get(key)
                try:
                    if len(values) > MAX_NEIGHBORS:
                        input_truncated = True
                except (TypeError, AttributeError):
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

