"""Bounded Session -> Workspace -> Task state hierarchy for TakeApart.

Provides explicit session and workspace attribution on top of shared analysis
engines so main windows, owner popups, and observer popups can be tracked
independently, cache keys incorporate both session and file fingerprint, and
task snapshots expose ownership without unbounded memory growth.
"""

from __future__ import annotations

from contextvars import ContextVar
import os
import re
import threading
import time
import uuid
from typing import Any

MAX_SESSIONS = 64
MAX_WORKSPACES_PER_SESSION = 12
MAX_TASK_HISTORY = 128

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_VALID_ROLES = frozenset({"main", "owner", "observer"})
_VALID_WORKSPACES = frozenset({
    "static", "debug", "firmware", "hardware", "hwmap", "model", "agent", "pipeline", "mcp", "ui",
})

_CURRENT_SESSION: ContextVar[str] = ContextVar("takeapart_session_id", default="main")
_CURRENT_ROLE: ContextVar[str] = ContextVar("takeapart_popup_role", default="main")


def sanitize_session_id(value: str | None) -> str:
    raw = str(value or "").strip()
    if raw and _SESSION_ID_RE.fullmatch(raw):
        return raw
    return "main"


def sanitize_popup_role(value: str | None, *, session_id: str = "main") -> str:
    raw = str(value or "").strip().lower()
    if raw in _VALID_ROLES:
        return raw
    return "main" if session_id == "main" else "owner"


def current_session_id() -> str:
    return _CURRENT_SESSION.get()


def current_popup_role() -> str:
    return _CURRENT_ROLE.get()


def bind_request_context(session_id: str | None, popup_role: str | None):
    sid = sanitize_session_id(session_id)
    role = sanitize_popup_role(popup_role, session_id=sid)
    t_sid = _CURRENT_SESSION.set(sid)
    t_role = _CURRENT_ROLE.set(role)
    return t_sid, t_role, sid, role


def reset_request_context(tokens) -> None:
    t_sid, t_role = tokens[0], tokens[1]
    _CURRENT_SESSION.reset(t_sid)
    _CURRENT_ROLE.reset(t_role)


def file_fingerprint(path: str | None) -> str:
    """Return a compact, deterministic file fingerprint (size + mtime_ns)."""
    if not path:
        return ""
    try:
        st = os.stat(path)
        return f"{os.path.normcase(os.path.abspath(path))}:{st.st_size}:{st.st_mtime_ns}"
    except OSError:
        return os.path.normcase(os.path.abspath(str(path)))


def scoped_cache_key(path: str, *, session_id: str | None = None) -> tuple[str, str, int, int]:
    """Build a session- and fingerprint-scoped cache key."""
    sid = sanitize_session_id(session_id or current_session_id())
    abspath = os.path.abspath(path)
    try:
        st = os.stat(abspath)
        return (sid, os.path.normcase(abspath), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (sid, os.path.normcase(abspath), 0, 0)


class SessionRegistry:
    """Thread-safe bounded registry of Session -> Workspace -> Task state."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._tasks: dict[str, dict[str, Any]] = {}
        self._task_order: list[str] = []

    def _ensure_session_locked(self, session_id: str, role: str = "main",
                               popup_kind: str = "") -> dict[str, Any]:
        sid = sanitize_session_id(session_id)
        now = time.time()
        sess = self._sessions.get(sid)
        if sess is None:
            if len(self._sessions) >= MAX_SESSIONS:
                # Evict the oldest idle non-main session.
                victims = [
                    (s["last_seen"], k)
                    for k, s in self._sessions.items()
                    if k != "main" and not any(
                        ws.get("active_tasks") for ws in s["workspaces"].values()
                    )
                ]
                if victims:
                    victims.sort()
                    self._sessions.pop(victims[0][1], None)
            sess = {
                "session_id": sid,
                "role": sanitize_popup_role(role, session_id=sid),
                "popup_kind": str(popup_kind or "")[:24],
                "created_at": now,
                "last_seen": now,
                "workspaces": {},
            }
            self._sessions[sid] = sess
        else:
            sess["last_seen"] = now
            if role in _VALID_ROLES and (sid != "main" or role == "main"):
                sess["role"] = role
            if popup_kind:
                sess["popup_kind"] = str(popup_kind)[:24]
        return sess

    def _ensure_workspace_locked(self, sess: dict[str, Any], workspace: str) -> dict[str, Any]:
        ws_name = workspace if workspace in _VALID_WORKSPACES else "ui"
        ws = sess["workspaces"].get(ws_name)
        if ws is None:
            if len(sess["workspaces"]) >= MAX_WORKSPACES_PER_SESSION:
                oldest = min(sess["workspaces"], key=lambda k: sess["workspaces"][k]["updated_at"])
                sess["workspaces"].pop(oldest, None)
            ws = {
                "workspace": ws_name,
                "target_path": "",
                "fingerprint": "",
                "updated_at": time.time(),
                "active_tasks": {},
            }
            sess["workspaces"][ws_name] = ws
        else:
            ws["updated_at"] = time.time()
        return ws

    def touch_workspace(self, workspace: str, *, session_id: str | None = None,
                        role: str | None = None, target_path: str = "",
                        popup_kind: str = "") -> dict[str, Any]:
        sid = sanitize_session_id(session_id or current_session_id())
        eff_role = sanitize_popup_role(role or current_popup_role(), session_id=sid)
        fp = file_fingerprint(target_path) if target_path else ""
        with self._lock:
            sess = self._ensure_session_locked(sid, eff_role, popup_kind=popup_kind)
            ws = self._ensure_workspace_locked(sess, workspace)
            if target_path:
                ws["target_path"] = os.path.basename(target_path)[:128]
                ws["fingerprint"] = fp
            return {"session_id": sid, "workspace": ws["workspace"], "role": sess["role"]}

    def begin_task(self, workspace: str, kind: str, *,
                   session_id: str | None = None,
                   role: str | None = None,
                   popup_task: str | None = None,
                   target_path: str = "") -> str:
        sid = sanitize_session_id(session_id or current_session_id())
        eff_role = sanitize_popup_role(role or current_popup_role(), session_id=sid)
        task_id = f"{workspace}-{uuid.uuid4().hex[:10]}"
        now = time.time()
        fp = file_fingerprint(target_path) if target_path else ""
        rec = {
            "task_id": task_id,
            "session_id": sid,
            "workspace": workspace if workspace in _VALID_WORKSPACES else "ui",
            "kind": str(kind or "")[:64],
            "state": "running",
            "popup_task": popup_task or "",
            "popup_role": eff_role,
            "target": os.path.basename(target_path)[:128] if target_path else "",
            "fingerprint": fp,
            "started_at": now,
            "finished_at": None,
            "error_code": "",
        }
        with self._lock:
            sess = self._ensure_session_locked(sid, eff_role)
            ws = self._ensure_workspace_locked(sess, workspace)
            if target_path:
                ws["target_path"] = rec["target"]
                ws["fingerprint"] = fp
            ws["active_tasks"][task_id] = rec
            self._tasks[task_id] = rec
            self._task_order.append(task_id)
            while len(self._task_order) > MAX_TASK_HISTORY:
                old_id = self._task_order.pop(0)
                if old_id in self._tasks and self._tasks[old_id]["state"] != "running":
                    self._tasks.pop(old_id, None)
        return task_id

    def finish_task(self, task_id: str, state: str = "succeeded", *,
                    error_code: str = "") -> None:
        if not task_id:
            return
        with self._lock:
            rec = self._tasks.get(task_id)
            if rec is None:
                return
            rec["state"] = state
            rec["finished_at"] = time.time()
            rec["error_code"] = str(error_code or "")[:64]
            sess = self._sessions.get(rec["session_id"])
            if sess is not None:
                ws = sess["workspaces"].get(rec["workspace"])
                if ws is not None:
                    ws["active_tasks"].pop(task_id, None)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            sessions_out = []
            for sid, sess in list(self._sessions.items())[:MAX_SESSIONS]:
                ws_out = {}
                for wname, ws in sess["workspaces"].items():
                    ws_out[wname] = {
                        "target": ws["target_path"],
                        "fingerprint": ws["fingerprint"][:160],
                        "active_tasks": [
                            {
                                "task_id": t["task_id"],
                                "kind": t["kind"],
                                "state": t["state"],
                                "popup_task": t["popup_task"],
                                "popup_role": t["popup_role"],
                            }
                            for t in ws["active_tasks"].values()
                        ],
                    }
                sessions_out.append({
                    "session_id": sid,
                    "role": sess["role"],
                    "popup_kind": sess["popup_kind"],
                    "last_seen": sess["last_seen"],
                    "workspaces": ws_out,
                })
            recent = [
                dict(self._tasks[tid])
                for tid in self._task_order[-32:]
                if tid in self._tasks
            ]
            return {"sessions": sessions_out, "recent_tasks": recent}

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()
            self._tasks.clear()
            self._task_order.clear()


registry = SessionRegistry()
