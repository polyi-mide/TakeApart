"""Bounded, atomic analysis-session manifests.

The manifest stores enough metadata to repeat a pipeline run without copying
source bytes or embedding a full report. It is intentionally independent from
the HTTP server so desktop, CLI and tests can use the same format.
"""

from __future__ import annotations

import json
import itertools
import heapq
import os
import re
import stat as stat_module
import tempfile
import time
import uuid
from pathlib import Path
from .safe_text import safe_text as _bounded_safe_text

MAX_MANIFEST_BYTES = 256 * 1024
MAX_SESSIONS = 64
MAX_PATH = 1024
MAX_ROWS = 128
_ID_RE = re.compile(r"^[0-9a-f]{16}$")


def _text(value, limit=MAX_PATH):
    return _bounded_safe_text(value, limit, strip=True, clean=True)


def _scalar(value):
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return max(-(1 << 63), min(value, (1 << 63) - 1))
    if type(value) is float:
        return round(value, 6) if value == value and abs(value) != float("inf") else None
    if isinstance(value, str):
        return _text(value, 512)
    return None


def _rows(value, cap=MAX_ROWS):
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return []
    try:
        limit = max(0, int(cap))
        iterator = iter(value)
    except Exception:
        return []
    rows = []
    for _ in range(limit):
        try:
            rows.append(next(iterator))
        except StopIteration:
            break
        except Exception:
            break
    return rows


def _items(value, cap=MAX_ROWS):
    if not isinstance(value, dict):
        return []
    try:
        limit = max(0, int(cap))
        iterator = iter(value.items())
    except Exception:
        return []
    rows = []
    for _ in range(limit):
        try:
            rows.append(next(iterator))
        except StopIteration:
            break
        except Exception:
            break
    return rows


def _bounded_count(value, cap=MAX_ROWS * 16):
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return 0
    try:
        count = 0
        iterator = iter(value)
        for _ in range(max(0, int(cap))):
            try:
                next(iterator)
            except StopIteration:
                break
            except Exception:
                break
            count += 1
        return count
    except Exception:
        return 0


def _safe_request(request):
    request = request if isinstance(request, dict) else {}
    out = {}
    for key in ("board", "hwmap", "firmware", "rootfs"):
        value = _text(request.get(key))
        if value:
            out[key] = value
    models = [_text(item) for item in _rows(request.get("models"), 32) if _text(item)]
    if models:
        out["models"] = models
    return out


def manifest_from_report(report, *, request=None, session_id="", error="", resumed_from=""):
    """Return a small JSON-safe manifest from a completed or failed report."""
    report = report if isinstance(report, dict) else {}
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    stages = report.get("stages") if isinstance(report.get("stages"), dict) else {}
    stage_rows = {}
    for name, stage in _items(stages, 16):
        if not isinstance(stage, dict):
            continue
        stage_rows[_text(name, 64)] = {
            key: _scalar(stage.get(key))
            for key in ("present", "path", "firmware_path", "rootfs_path", "static_path",
                        "container_format", "partitions_truncated", "partitions_error",
                        "count", "high_risk", "mmio_xrefs", "elf_total", "binaries_linked")
            if stage.get(key) not in (None, "")
        }
    graph = report.get("evidence_graph") if isinstance(report.get("evidence_graph"), dict) else {}
    graph_truncation = graph.get("input_truncated") if isinstance(graph.get("input_truncated"), dict) else {}
    identities = report.get("source_identities") if isinstance(report.get("source_identities"), dict) else {}
    identity_rows = []
    for path, identity in _items(identities, MAX_ROWS):
        if not isinstance(identity, dict):
            continue
        digest = _text(identity.get("digest"), 128)
        if digest:
            identity_rows.append({"path": _text(path), "digest": digest,
                                  "complete": bool(identity.get("complete")),
                                  "size": _scalar(identity.get("size"))})
    sid = _text(session_id, 32).lower()
    if not _ID_RE.fullmatch(sid):
        sid = uuid.uuid4().hex[:16]
    resumed = _text(resumed_from, 32).lower()
    return {
        "format": 1,
        "session_id": sid,
        "created_at": _text(report.get("generated_at"), 40) or time.strftime("%Y-%m-%d %H:%M:%S"),
        "tool": "TakeApart",
        "request": _safe_request(request),
        "inputs": identity_rows,
        "summary": {key: _scalar(summary.get(key)) for key in (
            "stages_active", "soc", "chains_total", "findings_total", "cross_layer_findings",
            "high", "medium", "low", "elapsed_ms") if summary.get(key) not in (None, "")},
        "stages": stage_rows,
        "evidence_graph": {
            "version": _scalar(graph.get("version")),
            "nodes": _bounded_count(graph.get("nodes")),
            "edges": _bounded_count(graph.get("edges")),
            "truncated": bool(graph.get("truncated")),
            "input_truncated": {
                key: bool(graph_truncation.get(key))
                for key in ("chains", "findings")
                if key in graph_truncation
            },
        },
        "error": _text(error, 512),
        "resumed_from": resumed if _ID_RE.fullmatch(resumed) else "",
    }


class SessionManifestStore:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        # A symlinked manifest directory would move private analysis metadata
        # outside the application-data boundary. Refuse it explicitly.
        try:
            if self.root.is_symlink() or not stat_module.S_ISDIR(os.lstat(self.root).st_mode):
                raise ValueError("分析会话目录无效")
        except OSError as exc:
            raise ValueError("分析会话目录不可访问") from exc

    @staticmethod
    def _regular_stat(path):
        """Return lstat metadata for a regular, non-symlink manifest."""
        try:
            info = os.lstat(path)
            if not stat_module.S_ISREG(info.st_mode):
                return None
            return info
        except OSError:
            return None

    def _recent_paths(self):
        """Return at most MAX_SESSIONS newest regular manifests."""
        heap = []
        sequence = 0
        try:
            for path in self.root.glob("session_*.json"):
                info = self._regular_stat(path)
                if info is None:
                    continue
                stamp = int(getattr(info, "st_mtime_ns", info.st_mtime * 1e9))
                item = (stamp, sequence, path)
                sequence += 1
                if len(heap) < MAX_SESSIONS:
                    heapq.heappush(heap, item)
                elif item[:2] > heap[0][:2]:
                    heapq.heapreplace(heap, item)
        except OSError:
            return []
        heap.sort(reverse=True)
        return [item[2] for item in heap]

    def _path(self, session_id):
        sid = _text(session_id, 32).lower()
        if not _ID_RE.fullmatch(sid):
            raise ValueError("会话 ID 无效")
        return self.root / f"session_{sid}.json"

    def save(self, report, *, request=None, session_id="", error="", resumed_from=""):
        doc = manifest_from_report(report, request=request, session_id=session_id,
                                   error=error, resumed_from=resumed_from)
        path = self._path(doc["session_id"])
        payload = json.dumps(doc, ensure_ascii=False, indent=1, allow_nan=False).encode("utf-8")
        if len(payload) > MAX_MANIFEST_BYTES:
            raise ValueError("分析会话清单超过安全上限")
        fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(self.root))
        temp = Path(name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temp, path)
        except Exception:
            try:
                temp.unlink()
            except OSError:
                pass
            raise
        self._prune()
        return doc

    def _prune(self):
        keep = {str(path) for path in self._recent_paths()}
        try:
            for path in self.root.glob("session_*.json"):
                if str(path) in keep or self._regular_stat(path) is None:
                    continue
                try:
                    path.unlink()
                except OSError:
                    pass
        except OSError:
            pass

    def load(self, session_id):
        path = self._path(session_id)
        info = self._regular_stat(path)
        if info is None or info.st_size > MAX_MANIFEST_BYTES:
            raise FileNotFoundError("分析会话不存在")
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("分析会话清单格式无效")
        return doc

    def list(self):
        out = []
        for path in self._recent_paths():
            try:
                doc = self.load(path.stem.removeprefix("session_"))
            except (OSError, ValueError):
                continue
            out.append({"session_id": doc.get("session_id", ""), "created_at": doc.get("created_at", ""),
                        "summary": doc.get("summary", {}), "error": doc.get("error", "")})
        return out
