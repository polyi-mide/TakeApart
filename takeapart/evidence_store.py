"""Versioned Evidence Graph Artifact Export (JSON Schema v1.1 + SQLite Store).

The TakeApart GUI is an exploration surface; the evidence graph itself is a
durable, machine-consumable asset for CI, diffing, Ghidra/IDA consumers, and
forensic audit trails. This module provides:
  1. Formal JSON Schema metadata and validation for exported graph artifacts.
  2. Atomic bounded JSON export (``export_json``).
  3. Versioned SQLite export/reload/migration (``export_sqlite``,
     ``load_sqlite_graph``) with an immutable ``verification_audit`` log
     (``update_sqlite_verification``).
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path

from . import chip_kb, evidence_graph
from .safe_text import safe_text, safe_int, safe_float

ARTIFACT_KIND = "takeapart.evidence_graph"
GRAPH_SCHEMA_VERSION = "1.1"
SUPPORTED_SCHEMA_VERSIONS = ("1.1",)
MIN_COMPATIBLE_SCHEMA_VERSION = "1.1"
STORE_SCHEMA_VERSION = 3
MAX_EXPORT_JSON_BYTES = 16 * 1024 * 1024


def schema_negotiation() -> dict:
    """Advertise schema compatibility & forensic features for headless/CI consumers."""
    has_ed25519 = False
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed  # noqa: F401
        has_ed25519 = True
    except Exception:
        has_ed25519 = False
    return {
        "artifact_kind": ARTIFACT_KIND,
        "schema_version": GRAPH_SCHEMA_VERSION,
        "min_compatible_version": MIN_COMPATIBLE_SCHEMA_VERSION,
        "supported_schema_versions": list(SUPPORTED_SCHEMA_VERSIONS),
        "store_schema_version": STORE_SCHEMA_VERSION,
        "chip_kb_digest": chip_kb.kb_digest(),
        "capabilities": {
            "semantic_diff": True,
            "sha256_audit_chain": True,
            "forensic_manifest": True,
            "ed25519_signing": has_ed25519,
            "user_reg_table": True,
            "ip_template_fallback": True,
        },
    }

_VALID_PROVENANCE = frozenset({"observed", "provider", "inferred", "unknown"})
_VALID_VERIFICATION = frozenset({
    "unverified", "analyst_verified", "refuted", "confirmed_by_runtime",
})

GRAPH_JSON_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://takeapart.local/schemas/evidence-graph-1.1.schema.json",
    "title": "TakeApart Evidence Graph Artifact",
    "type": "object",
    "required": ["artifact_kind", "schema_version", "evidence_graph"],
    "properties": {
        "artifact_kind": {"const": ARTIFACT_KIND},
        "schema_version": {"const": GRAPH_SCHEMA_VERSION},
        "generated_at": {"type": "string"},
        "summary": {"type": "object"},
        "address_space": {"type": "object"},
        "coverage": {"type": "object"},
        "peripheral_index": {"type": "object"},
        "evidence_graph": {
            "type": "object",
            "required": ["version", "schema_version", "nodes", "edges", "truncated"],
            "properties": {
                "version": {"type": "integer", "minimum": 1},
                "schema_version": {"const": GRAPH_SCHEMA_VERSION},
                "provenance_schema": {"type": "array", "items": {"type": "string"}},
                "verification_schema": {"type": "array", "items": {"type": "string"}},
                "address_space": {"type": "object"},
                "address_space_policy": {"type": "object"},
                "coverage": {"type": "object"},
                "peripheral_index_summary": {"type": "object"},
                "truncated": {"type": "boolean"},
                "nodes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["evidence_id", "layer", "label", "confidence", "provenance", "verification_status"],
                    },
                },
                "edges": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["source", "target", "relation", "confidence", "provenance"],
                    },
                },
            },
        },
    },
}


def _extract_parts(report_or_graph: dict) -> tuple[dict, dict, dict, dict, dict]:
    """Accept either a full pipeline report or a standalone evidence graph dict."""
    if not isinstance(report_or_graph, dict):
        raise ValueError("输入必须是 pipeline 报告或 evidence_graph 对象")
    if isinstance(report_or_graph.get("evidence_graph"), dict):
        graph = report_or_graph["evidence_graph"]
        stages = report_or_graph.get("stages") if isinstance(report_or_graph.get("stages"), dict) else {}
        fw = stages.get("firmware") if isinstance(stages.get("firmware"), dict) else {}
        summary = report_or_graph.get("summary") if isinstance(report_or_graph.get("summary"), dict) else {}
        aspace = fw.get("address_space") if isinstance(fw.get("address_space"), dict) else (graph.get("address_space") or {})
        cov = fw.get("cfg_coverage") if isinstance(fw.get("cfg_coverage"), dict) else (graph.get("coverage") or {})
        pidx = fw.get("peripheral_index") if isinstance(fw.get("peripheral_index"), dict) else (
            report_or_graph.get("peripheral_index") if isinstance(report_or_graph.get("peripheral_index"), dict) else {}
        )
        return graph, summary, aspace, cov, pidx
    graph = report_or_graph
    return (
        graph,
        {},
        graph.get("address_space") if isinstance(graph.get("address_space"), dict) else {},
        graph.get("coverage") if isinstance(graph.get("coverage"), dict) else {},
        {},
    )


def build_json_artifact(report_or_graph: dict) -> dict:
    """Wrap a report or graph in the versioned TakeApart evidence graph artifact envelope."""
    graph, summary, aspace, cov, pidx = _extract_parts(report_or_graph)
    src_ids = report_or_graph.get("source_identities")
    if not isinstance(src_ids, dict):
        src_ids = {}
    return {
        "artifact_kind": ARTIFACT_KIND,
        "schema_version": GRAPH_SCHEMA_VERSION,
        "schema_negotiation": schema_negotiation(),
        "generated_at": safe_text(report_or_graph.get("generated_at"), 64) or time.strftime("%Y-%m-%d %H:%M:%S"),
        "chip_kb_digest": chip_kb.kb_digest(),
        "source_identities": src_ids,
        "summary": summary,
        "address_space": aspace,
        "coverage": cov,
        "peripheral_index": pidx,
        "evidence_graph": graph,
    }


def validate_graph_artifact(payload: dict) -> tuple[bool, list[str]]:
    """Validate an exported JSON evidence graph artifact without external dependencies."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return False, ["顶层必须是 JSON 对象"]
    if payload.get("artifact_kind") != ARTIFACT_KIND:
        errors.append(f"artifact_kind 必须为 {ARTIFACT_KIND!r}")
    sv = safe_text(payload.get("schema_version"), 32)
    # The JSON schema advertises one concrete contract.  Accepting 1.2 here
    # while emitting 1.1 made a supposedly valid artifact depend on which
    # validation path consumed it.
    if sv != GRAPH_SCHEMA_VERSION:
        errors.append(f"不支持的 schema_version: {sv!r}")
    graph = payload.get("evidence_graph")
    if not isinstance(graph, dict):
        return False, errors + ["缺少 evidence_graph 对象"]
    if not isinstance(graph.get("nodes"), list) or not isinstance(graph.get("edges"), list):
        return False, errors + ["evidence_graph.nodes 和 edges 必须是数组"]
    inner_sv = safe_text(graph.get("schema_version"), 32)
    if inner_sv != GRAPH_SCHEMA_VERSION:
        errors.append(f"evidence_graph.schema_version 必须为 {GRAPH_SCHEMA_VERSION!r}")
    if not isinstance(graph.get("truncated"), bool):
        errors.append("evidence_graph.truncated 必须是布尔值")

    node_ids: set[str] = set()
    for idx, node in enumerate(graph["nodes"][:evidence_graph.MAX_NODES + 1]):
        if not isinstance(node, dict):
            errors.append(f"nodes[{idx}] 不是对象")
            continue
        eid = safe_text(node.get("evidence_id"), 160)
        if not eid:
            errors.append(f"nodes[{idx}] 缺少 evidence_id")
        else:
            node_ids.add(eid)
        if safe_text(node.get("provenance"), 32) not in _VALID_PROVENANCE:
            errors.append(f"nodes[{idx}] provenance 非法: {node.get('provenance')!r}")
        if safe_text(node.get("verification_status"), 48) not in _VALID_VERIFICATION:
            errors.append(f"nodes[{idx}] verification_status 非法: {node.get('verification_status')!r}")
        conf = node.get("confidence")
        if not isinstance(conf, (int, float)) or isinstance(conf, bool) or not (0.0 <= float(conf) <= 1.0):
            errors.append(f"nodes[{idx}] confidence 超出 [0, 1]")

    for idx, edge in enumerate(graph["edges"][:evidence_graph.MAX_EDGES + 1]):
        if not isinstance(edge, dict):
            errors.append(f"edges[{idx}] 不是对象")
            continue
        if not edge.get("source") or not edge.get("target") or not edge.get("relation"):
            errors.append(f"edges[{idx}] 缺少 source/target/relation")
        if safe_text(edge.get("provenance"), 32) not in _VALID_PROVENANCE:
            errors.append(f"edges[{idx}] provenance 非法: {edge.get('provenance')!r}")

    return (len(errors) == 0), errors[:20]


def export_json(report_or_graph: dict, out_path: str | Path | None = None) -> dict:
    """Build (and optionally atomically write) a versioned JSON evidence graph artifact."""
    artifact = build_json_artifact(report_or_graph)
    ok, errs = validate_graph_artifact(artifact)
    if not ok:
        raise ValueError("证据图导出校验失败: " + "; ".join(errs[:4]))
    raw = json.dumps(artifact, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
    if len(raw) > MAX_EXPORT_JSON_BYTES:
        raise ValueError("证据图 JSON 超过 16 MiB 导出上限")
    if out_path is not None:
        dest = Path(out_path).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=dest.name + ".", suffix=".part", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dest)
        except Exception:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
    return artifact


_SQLITE_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    label TEXT NOT NULL,
    soc TEXT NOT NULL,
    graph_schema_version TEXT NOT NULL,
    address_space_json TEXT NOT NULL,
    address_space_policy_json TEXT NOT NULL,
    coverage_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    truncated INTEGER NOT NULL,
    nodes_count INTEGER NOT NULL,
    edges_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
    run_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    layer TEXT NOT NULL,
    source_path TEXT NOT NULL,
    source_name TEXT NOT NULL,
    label TEXT NOT NULL,
    address TEXT NOT NULL,
    confidence REAL NOT NULL,
    confidence_capped INTEGER NOT NULL,
    confidence_cap_reason TEXT NOT NULL,
    provenance TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    read_sensitive INTEGER NOT NULL,
    extra_json TEXT NOT NULL,
    PRIMARY KEY (run_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS edges (
    run_id TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    relation TEXT NOT NULL,
    confidence REAL NOT NULL,
    confidence_capped INTEGER NOT NULL,
    confidence_cap_reason TEXT NOT NULL,
    provenance TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    PRIMARY KEY (run_id, source, target, relation)
);
CREATE TABLE IF NOT EXISTS peripheral_accesses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    function_name TEXT NOT NULL,
    function_ea TEXT NOT NULL,
    insn_ea TEXT NOT NULL,
    peripheral TEXT NOT NULL,
    register TEXT NOT NULL,
    offset_hex TEXT NOT NULL,
    mmio_hex TEXT NOT NULL,
    access_type TEXT NOT NULL,
    svd_defined INTEGER NOT NULL,
    read_sensitive INTEGER NOT NULL,
    read_action TEXT NOT NULL,
    board_nets_json TEXT NOT NULL,
    provenance TEXT NOT NULL,
    confidence REAL NOT NULL,
    confidence_capped INTEGER NOT NULL,
    verification_status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verification_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    old_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    actor TEXT NOT NULL,
    note TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL DEFAULT '',
    entry_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_nodes_layer_ver ON nodes (run_id, layer, verification_status);
CREATE INDEX IF NOT EXISTS idx_pa_periph ON peripheral_accesses (run_id, peripheral, register);
CREATE INDEX IF NOT EXISTS idx_pa_func ON peripheral_accesses (run_id, function_ea);
"""


def _ensure_sqlite_schema(conn: sqlite3.Connection):
    conn.executescript(_SQLITE_SCHEMA_V1)
    row = conn.execute("SELECT value FROM schema_meta WHERE key = 'store_schema_version'").fetchone()
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    if row is None:
        conn.executemany(
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?, ?)",
            [
                ("store_schema_version", str(STORE_SCHEMA_VERSION)),
                ("graph_schema_version", GRAPH_SCHEMA_VERSION),
                ("artifact_kind", ARTIFACT_KIND),
                ("created_at", now),
                ("migrated_at", now),
            ],
        )
    else:
        cur_ver = safe_int(row[0], 0, minimum=0) or 0
        if cur_ver > STORE_SCHEMA_VERSION:
            raise ValueError(f"SQLite 证据库版本 {cur_ver} 高于当前支持版本 {STORE_SCHEMA_VERSION}")
        if cur_ver < STORE_SCHEMA_VERSION:
            # Migration 2 adds an append-only hash chain to audit rows.  Old
            # rows receive empty hashes and remain explicitly marked as legacy
            # by verify_audit_chain instead of being silently trusted.
            cols = {row[1] for row in conn.execute("PRAGMA table_info(verification_audit)")}
            if "prev_hash" not in cols:
                conn.execute("ALTER TABLE verification_audit ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
            if "entry_hash" not in cols:
                conn.execute("ALTER TABLE verification_audit ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''")
            run_cols = {row[1] for row in conn.execute("PRAGMA table_info(runs)")}
            if "source_identities_json" not in run_cols:
                conn.execute("ALTER TABLE runs ADD COLUMN source_identities_json TEXT NOT NULL DEFAULT '{}'")
            if "chip_kb_digest" not in run_cols:
                conn.execute("ALTER TABLE runs ADD COLUMN chip_kb_digest TEXT NOT NULL DEFAULT ''")
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('store_schema_version', ?)",
                (str(STORE_SCHEMA_VERSION),),
            )
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('migrated_at', ?)",
                (now,),
            )
    # Also ensure new v3 columns exist on fresh v3 databases created from _SQLITE_SCHEMA_V1.
    run_cols = {row[1] for row in conn.execute("PRAGMA table_info(runs)")}
    if "source_identities_json" not in run_cols:
        conn.execute("ALTER TABLE runs ADD COLUMN source_identities_json TEXT NOT NULL DEFAULT '{}'")
    if "chip_kb_digest" not in run_cols:
        conn.execute("ALTER TABLE runs ADD COLUMN chip_kb_digest TEXT NOT NULL DEFAULT ''")


def export_sqlite(report_or_graph: dict, db_path: str | Path, *, run_label: str = "") -> dict:
    """Persist an evidence graph + peripheral access index into a versioned SQLite store."""
    artifact = build_json_artifact(report_or_graph)
    ok, errs = validate_graph_artifact(artifact)
    if not ok:
        raise ValueError("证据图导出校验失败: " + "; ".join(errs[:4]))
    graph = artifact["evidence_graph"]
    summary = artifact.get("summary") or {}
    aspace = artifact.get("address_space") or {}
    cov = artifact.get("coverage") or {}
    pidx = artifact.get("peripheral_index") or {}
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    accesses = (pidx.get("accesses") or []) if isinstance(pidx, dict) else []

    dest = Path(db_path).expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    seed = f"{now}|{len(nodes)}|{len(edges)}|{safe_text(run_label, 120)}|{os.urandom(8).hex()}"
    run_id = "run-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

    conn = sqlite3.connect(str(dest), timeout=15.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=OFF")
        _ensure_sqlite_schema(conn)
        with conn:
            conn.execute(
                """INSERT INTO runs (
                    run_id, created_at, label, soc, graph_schema_version,
                    address_space_json, address_space_policy_json, coverage_json,
                    summary_json, truncated, nodes_count, edges_count,
                    source_identities_json, chip_kb_digest
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id,
                    now,
                    safe_text(run_label, 160),
                    safe_text(summary.get("soc"), 64),
                    safe_text(graph.get("schema_version") or GRAPH_SCHEMA_VERSION, 32),
                    json.dumps(aspace, ensure_ascii=False, allow_nan=False),
                    json.dumps(graph.get("address_space_policy") or {}, ensure_ascii=False, allow_nan=False),
                    json.dumps(cov, ensure_ascii=False, allow_nan=False),
                    json.dumps(summary, ensure_ascii=False, allow_nan=False),
                    1 if graph.get("truncated") else 0,
                    len(nodes),
                    len(edges),
                    json.dumps(artifact.get("source_identities") or {}, ensure_ascii=False, allow_nan=False),
                    safe_text(artifact.get("chip_kb_digest") or chip_kb.kb_digest(), 128),
                ),
            )
            core_keys = {
                "evidence_id", "layer", "source_path", "source_name", "label",
                "address", "confidence", "confidence_capped", "confidence_cap_reason",
                "provenance", "verification_status", "read_sensitive",
            }
            for n in nodes[:evidence_graph.MAX_NODES]:
                extra = {k: v for k, v in n.items() if k not in core_keys}
                conn.execute(
                    """INSERT OR REPLACE INTO nodes (
                        run_id, evidence_id, layer, source_path, source_name, label,
                        address, confidence, confidence_capped, confidence_cap_reason,
                        provenance, verification_status, read_sensitive, extra_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        run_id,
                        safe_text(n.get("evidence_id"), 160),
                        safe_text(n.get("layer"), 64),
                        safe_text(n.get("source_path"), 1024),
                        safe_text(n.get("source_name"), 256),
                        safe_text(n.get("label"), 400),
                        safe_text(n.get("address"), 80),
                        float(safe_float(n.get("confidence"), 0.0, minimum=0.0, maximum=1.0) or 0.0),
                        1 if n.get("confidence_capped") else 0,
                        safe_text(n.get("confidence_cap_reason"), 240),
                        safe_text(n.get("provenance") or "unknown", 32),
                        safe_text(n.get("verification_status") or "unverified", 48),
                        1 if n.get("read_sensitive") else 0,
                        json.dumps(extra, ensure_ascii=False, allow_nan=False),
                    ),
                )
            for e in edges[:evidence_graph.MAX_EDGES]:
                conn.execute(
                    """INSERT OR REPLACE INTO edges (
                        run_id, source, target, relation, confidence,
                        confidence_capped, confidence_cap_reason, provenance, chain_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        run_id,
                        safe_text(e.get("source"), 160),
                        safe_text(e.get("target"), 160),
                        safe_text(e.get("relation"), 120),
                        float(safe_float(e.get("confidence"), 0.0, minimum=0.0, maximum=1.0) or 0.0),
                        1 if e.get("confidence_capped") else 0,
                        safe_text(e.get("confidence_cap_reason"), 240),
                        safe_text(e.get("provenance") or "inferred", 32),
                        safe_text(e.get("chain_id"), 120),
                    ),
                )
            for acc in accesses[:1024]:
                if not isinstance(acc, dict):
                    continue
                conn.execute(
                    """INSERT INTO peripheral_accesses (
                        run_id, function_name, function_ea, insn_ea, peripheral,
                        register, offset_hex, mmio_hex, access_type, svd_defined,
                        read_sensitive, read_action, board_nets_json, provenance,
                        confidence, confidence_capped, verification_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        run_id,
                        safe_text(acc.get("function_name"), 160),
                        safe_text(acc.get("function_ea_hex"), 64),
                        safe_text(acc.get("insn_ea_hex"), 64),
                        safe_text(acc.get("peripheral"), 128),
                        safe_text(acc.get("register"), 160),
                        safe_text(acc.get("offset_hex"), 32),
                        safe_text(acc.get("mmio_hex"), 64),
                        safe_text(acc.get("access_type"), 32),
                        1 if acc.get("svd_defined") else 0,
                        1 if acc.get("read_sensitive") else 0,
                        safe_text(acc.get("read_action"), 48),
                        json.dumps(acc.get("board_nets") or [], ensure_ascii=False),
                        safe_text(acc.get("provenance") or "inferred", 32),
                        float(safe_float(acc.get("confidence"), 0.0, minimum=0.0, maximum=1.0) or 0.0),
                        1 if acc.get("confidence_capped") else 0,
                        safe_text(acc.get("verification_status") or "unverified", 48),
                    ),
                )
    finally:
        conn.close()

    return {
        "path": str(dest),
        "run_id": run_id,
        "store_schema_version": STORE_SCHEMA_VERSION,
        "graph_schema_version": GRAPH_SCHEMA_VERSION,
        "nodes": len(nodes),
        "edges": len(edges),
        "peripheral_accesses": len(accesses),
    }


def load_sqlite_graph(db_path: str | Path, *, run_id: str = "") -> dict:
    """Load a stored run from a TakeApart SQLite evidence store as a standard artifact dict."""
    src = Path(db_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"SQLite 证据库不存在: {src}")
    conn = sqlite3.connect(str(src), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_sqlite_schema(conn)
        if run_id:
            run_row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        else:
            run_row = conn.execute("SELECT * FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
        if run_row is None:
            raise ValueError("SQLite 证据库中没有可读取的分析记录")
        rid = run_row["run_id"]
        nodes = []
        for row in conn.execute("SELECT * FROM nodes WHERE run_id = ?", (rid,)):
            item = {
                "evidence_id": row["evidence_id"],
                "layer": row["layer"],
                "source_path": row["source_path"],
                "source_name": row["source_name"],
                "label": row["label"],
                "address": row["address"],
                "confidence": round(float(row["confidence"]), 3),
                "provenance": row["provenance"],
                "verification_status": row["verification_status"],
            }
            if row["confidence_capped"]:
                item["confidence_capped"] = True
            if row["confidence_cap_reason"]:
                item["confidence_cap_reason"] = row["confidence_cap_reason"]
            if row["read_sensitive"]:
                item["read_sensitive"] = True
            try:
                extra = json.loads(row["extra_json"] or "{}")
                if isinstance(extra, dict):
                    for k, v in extra.items():
                        item.setdefault(k, v)
            except Exception:
                pass
            nodes.append(item)

        edges = []
        for row in conn.execute("SELECT * FROM edges WHERE run_id = ?", (rid,)):
            e = {
                "source": row["source"],
                "target": row["target"],
                "relation": row["relation"],
                "confidence": round(float(row["confidence"]), 3),
                "provenance": row["provenance"],
            }
            if row["confidence_capped"]:
                e["confidence_capped"] = True
            if row["confidence_cap_reason"]:
                e["confidence_cap_reason"] = row["confidence_cap_reason"]
            if row["chain_id"]:
                e["chain_id"] = row["chain_id"]
            edges.append(e)

        accesses = []
        for row in conn.execute("SELECT * FROM peripheral_accesses WHERE run_id = ?", (rid,)):
            accesses.append({
                "function_name": row["function_name"],
                "function_ea_hex": row["function_ea"],
                "insn_ea_hex": row["insn_ea"],
                "peripheral": row["peripheral"],
                "register": row["register"],
                "offset_hex": row["offset_hex"],
                "mmio_hex": row["mmio_hex"],
                "access_type": row["access_type"],
                "svd_defined": bool(row["svd_defined"]),
                "read_sensitive": bool(row["read_sensitive"]),
                "read_action": row["read_action"],
                "board_nets": json.loads(row["board_nets_json"] or "[]"),
                "provenance": row["provenance"],
                "confidence": round(float(row["confidence"]), 3),
                "confidence_capped": bool(row["confidence_capped"]),
                "verification_status": row["verification_status"],
            })

        audits = [
            dict(r)
            for r in conn.execute(
                "SELECT evidence_id, old_status, new_status, actor, note, updated_at, prev_hash, entry_hash FROM verification_audit WHERE run_id = ? ORDER BY id ASC",
                (rid,),
            )
        ]
        aspace = json.loads(run_row["address_space_json"] or "{}")
        aspace_policy = json.loads(run_row["address_space_policy_json"] or "{}")
        cov = json.loads(run_row["coverage_json"] or "{}")
        summary = json.loads(run_row["summary_json"] or "{}")
        graph = {
            "version": 1,
            "schema_version": run_row["graph_schema_version"] or GRAPH_SCHEMA_VERSION,
            "provenance_schema": ["observed", "provider", "inferred", "unknown"],
            "verification_schema": ["unverified", "analyst_verified", "refuted", "confirmed_by_runtime"],
            "address_space": aspace,
            "address_space_policy": aspace_policy,
            "coverage": cov,
            "nodes": nodes,
            "edges": edges,
            "truncated": bool(run_row["truncated"]),
        }
        src_ids_raw = run_row["source_identities_json"] if "source_identities_json" in run_row.keys() else "{}"
        kb_dig = run_row["chip_kb_digest"] if "chip_kb_digest" in run_row.keys() else ""
        return {
            "artifact_kind": ARTIFACT_KIND,
            "schema_version": GRAPH_SCHEMA_VERSION,
            "schema_negotiation": schema_negotiation(),
            "run_id": rid,
            "generated_at": run_row["created_at"],
            "chip_kb_digest": kb_dig,
            "source_identities": json.loads(src_ids_raw or "{}"),
            "summary": summary,
            "address_space": aspace,
            "coverage": cov,
            "peripheral_index": {"accesses": accesses},
            "verification_audit": audits,
            "evidence_graph": graph,
        }
    finally:
        conn.close()


def _last_audit_hash(conn: sqlite3.Connection, run_id: str) -> str:
    row = conn.execute(
        "SELECT entry_hash FROM verification_audit WHERE run_id = ? ORDER BY id DESC LIMIT 1",
        (run_id,),
    ).fetchone()
    return str(row[0] or "") if row else ""


def _audit_row_with_hash(conn: sqlite3.Connection, run_id: str, evidence_id: str,
                         old_status: str, new_status: str, actor: str,
                         note: str, updated_at: str) -> tuple:
    prev_hash = _last_audit_hash(conn, run_id)
    material = json.dumps({
        "run_id": run_id,
        "evidence_id": evidence_id,
        "old_status": old_status,
        "new_status": new_status,
        "actor": actor,
        "note": note,
        "updated_at": updated_at,
        "prev_hash": prev_hash,
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    entry_hash = hashlib.sha256((prev_hash + "|" + material).encode("utf-8")).hexdigest()
    return (run_id, evidence_id, old_status, new_status, actor, note, updated_at, prev_hash, entry_hash)


def verify_audit_chain(db_path: str | Path, *, run_id: str = "") -> dict:
    """Verify the append-only verification audit hash chain."""
    src = Path(db_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"SQLite 证据库不存在: {src}")
    conn = sqlite3.connect(str(src), timeout=10.0)
    try:
        _ensure_sqlite_schema(conn)
        if not run_id:
            row = conn.execute("SELECT run_id FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
            run_id = row[0] if row else ""
        rows = conn.execute(
            "SELECT run_id, evidence_id, old_status, new_status, actor, note, updated_at, prev_hash, entry_hash "
            "FROM verification_audit WHERE run_id = ? ORDER BY id ASC", (run_id,),
        ).fetchall()
        previous = ""
        legacy = 0
        for row in rows:
            if not row[8]:
                legacy += 1
                previous = row[8] or previous
                continue
            if row[7] != previous:
                return {"run_id": run_id, "valid": False, "entries": len(rows), "legacy_entries": legacy,
                        "error": "审计链前置哈希不匹配"}
            material = json.dumps({
                "run_id": row[0], "evidence_id": row[1], "old_status": row[2],
                "new_status": row[3], "actor": row[4], "note": row[5],
                "updated_at": row[6], "prev_hash": row[7],
            }, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            expected = hashlib.sha256((row[7] + "|" + material).encode("utf-8")).hexdigest()
            if expected != row[8]:
                return {"run_id": run_id, "valid": False, "entries": len(rows), "legacy_entries": legacy,
                        "error": "审计链条目哈希不匹配"}
            previous = row[8]
        return {"run_id": run_id, "valid": not legacy, "entries": len(rows),
                "legacy_entries": legacy, "head": previous}
    finally:
        conn.close()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(256 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def build_forensic_manifest(
    artifact_path: str | Path,
    *,
    out_path: str | Path | None = None,
    sign_private_key_pem: bytes | None = None,
) -> dict:
    """Create a tamper-evident forensic manifest for an exported JSON or SQLite evidence artifact."""
    src = Path(artifact_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"证据产物不存在: {src}")
    file_hash = _sha256_file(src)
    audit_head = ""
    audit_entries = 0
    src_ids = {}
    kb_dig = chip_kb.kb_digest()
    is_sqlite = src.suffix.lower() in {".sqlite", ".sqlite3", ".db"}
    if is_sqlite:
        chain = verify_audit_chain(src)
        audit_head = str(chain.get("head") or "")
        audit_entries = int(chain.get("entries") or 0)
        loaded = load_sqlite_graph(src)
        src_ids = loaded.get("source_identities") or {}
        kb_dig = loaded.get("chip_kb_digest") or kb_dig
    else:
        try:
            doc = json.loads(src.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                src_ids = doc.get("source_identities") or {}
                kb_dig = doc.get("chip_kb_digest") or kb_dig
        except Exception:
            pass

    body = {
        "manifest_kind": "takeapart.forensic_manifest",
        "manifest_version": "1.0",
        "schema_version": GRAPH_SCHEMA_VERSION,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "artifact_name": src.name,
        "artifact_size": src.stat().st_size,
        "artifact_sha256": file_hash,
        "chip_kb_digest": kb_dig,
        "source_identities": src_ids,
        "audit_chain_head": audit_head,
        "audit_chain_entries": audit_entries,
    }
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest = dict(body)
    manifest["manifest_sha256"] = hashlib.sha256(canonical).hexdigest()
    manifest["signature_alg"] = "sha256_integrity"
    manifest["signature"] = ""
    if sign_private_key_pem:
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_private_key(sign_private_key_pem, password=None)
        manifest["signature_alg"] = "ed25519"
        manifest["signature"] = key.sign(canonical).hex()
    if out_path is not None:
        dest = Path(out_path).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def verify_forensic_manifest(
    manifest: dict | str | Path,
    artifact_path: str | Path,
    *,
    public_key_pem: bytes | None = None,
) -> dict:
    """Verify a forensic manifest against an exported evidence artifact without running TakeApart."""
    if isinstance(manifest, (str, Path)):
        manifest = json.loads(Path(manifest).expanduser().resolve().read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("manifest_kind") != "takeapart.forensic_manifest":
        return {"valid": False, "error": "无效的取证 manifest"}
    src = Path(artifact_path).expanduser().resolve()
    if not src.is_file():
        return {"valid": False, "error": f"目标产物不存在: {src}"}

    body_keys = (
        "manifest_kind", "manifest_version", "schema_version", "generated_at",
        "artifact_name", "artifact_size", "artifact_sha256", "chip_kb_digest",
        "source_identities", "audit_chain_head", "audit_chain_entries",
    )
    body = {k: manifest.get(k) for k in body_keys}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_mhash = hashlib.sha256(canonical).hexdigest()
    if manifest.get("manifest_sha256") != expected_mhash:
        return {"valid": False, "error": "manifest 自身完整性哈希不匹配（可能被篡改）"}

    actual_hash = _sha256_file(src)
    if actual_hash != manifest.get("artifact_sha256"):
        return {"valid": False, "error": "目标产物 SHA-256 与 manifest 不匹配（产物已被修改）"}

    if src.suffix.lower() in {".sqlite", ".sqlite3", ".db"}:
        chain = verify_audit_chain(src)
        if not chain.get("valid"):
            return {"valid": False, "error": f"SQLite 审计链校验失败: {chain.get('error')}"}
        if str(chain.get("head") or "") != str(manifest.get("audit_chain_head") or ""):
            return {"valid": False, "error": "SQLite 审计链头哈希与 manifest 不一致"}

    if manifest.get("signature_alg") == "ed25519":
        if not public_key_pem:
            return {"valid": False, "error": "manifest 使用 Ed25519 签名，需提供公钥以验签"}
        try:
            from cryptography.hazmat.primitives import serialization
            pub = serialization.load_pem_public_key(public_key_pem)
            pub.verify(bytes.fromhex(str(manifest.get("signature") or "")), canonical)
        except Exception as exc:
            return {"valid": False, "error": f"Ed25519 签名验证失败: {exc}"}

    return {"valid": True, "artifact_sha256": actual_hash, "signature_alg": manifest.get("signature_alg")}


def update_sqlite_verification(
    db_path: str | Path,
    evidence_id: str,
    new_status: str,
    *,
    actor: str = "analyst",
    note: str = "",
    run_id: str = "",
) -> dict:
    """Update a node's verification_status inside a SQLite evidence store and append an audit record."""
    status = safe_text(new_status, 48, strip=True)
    if status not in _VALID_VERIFICATION:
        raise ValueError(f"无效的 verification_status: {status!r}")
    eid = safe_text(evidence_id, 160, strip=True)
    if not eid:
        raise ValueError("缺少 evidence_id")
    src = Path(db_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"SQLite 证据库不存在: {src}")
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(str(src), timeout=10.0)
    try:
        _ensure_sqlite_schema(conn)
        if not run_id:
            row = conn.execute("SELECT run_id FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
            if row is None:
                raise ValueError("SQLite 证据库为空")
            run_id = row[0]
        cur = conn.execute(
            "SELECT verification_status, confidence FROM nodes WHERE run_id = ? AND evidence_id = ?",
            (run_id, eid),
        ).fetchone()
        if cur is None:
            raise KeyError(f"在记录 {run_id} 中未找到节点 {eid}")
        old_status, old_conf = cur[0], float(cur[1])
        new_conf = min(old_conf, 0.2) if status == "refuted" else old_conf
        with conn:
            conn.execute(
                "UPDATE nodes SET verification_status = ?, confidence = ? WHERE run_id = ? AND evidence_id = ?",
                (status, new_conf, run_id, eid),
            )
            conn.execute(
                """INSERT INTO verification_audit (
                    run_id, evidence_id, old_status, new_status, actor, note,
                    updated_at, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                _audit_row_with_hash(
                    conn, run_id, eid, old_status, status,
                    safe_text(actor, 64), safe_text(note, 240), now,
                ),
            )
        return {
            "run_id": run_id,
            "evidence_id": eid,
            "old_status": old_status,
            "new_status": status,
            "updated_at": now,
            "entry_hash": _last_audit_hash(conn, run_id),
        }
    finally:
        conn.close()
