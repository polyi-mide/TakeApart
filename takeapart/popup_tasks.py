"""Single-use launch reservations, cooperative cancellation, and launch tickets
for independent desktop/browser popups.

Roles:
- ``owner``: may reserve and claim popup task leases, renew heartbeats, and
  cancel only tasks it owns.
- ``observer``: read-only viewer synced from the main window; may not claim
  owner task leases or cancel main-window tasks.
"""

import threading
import time
import uuid

# Background Chromium timers may be throttled to one tick per minute.
TTL = 150
LAUNCH_TICKET_TTL = 60
MAX_LEASES = 256
MAX_LAUNCH_TICKETS = 64

_lock = threading.Lock()
# task_id -> {deadline, claimed, role, owner_id, kind, cancel}
_leases = {}
# ticket_id -> {deadline, kind, path, role, session_id}
_launch_tickets = {}


def _valid_role(role):
    val = str(role or "owner").strip().lower()
    return val if val in ("owner", "observer") else "owner"


def reserve(*, role="owner", owner_id="", kind=""):
    norm_role = _valid_role(role)
    if norm_role == "observer":
        raise RuntimeError("观察者小窗不能预约写/长任务租约")
    with _lock:
        if len(_leases) >= MAX_LEASES:
            raise RuntimeError("小窗任务过多，请稍后再试")
        task = str(uuid.uuid4())
        _leases[task] = {
            "deadline": time.monotonic() + TTL,
            "claimed": False,
            "role": norm_role,
            "owner_id": str(owner_id or "")[:64],
            "kind": str(kind or "")[:48],
            "cancel": threading.Event(),
        }
        return task


def claim(task, *, kind=""):
    """Called under the worker state lock, before publishing a running task."""
    if task is None:
        return True
    with _lock:
        entry = _leases.get(task)
        if not entry:
            return False
        if entry["role"] != "owner" or entry["claimed"] or entry["cancel"].is_set():
            return False
        if entry["deadline"] <= time.monotonic():
            _leases.pop(task, None)
            return False
        entry["deadline"] = time.monotonic() + TTL
        entry["claimed"] = True
        if kind:
            entry["kind"] = str(kind)[:48]
        return True


def renew(task):
    with _lock:
        entry = _leases.get(task)
        now = time.monotonic()
        if not entry or entry["deadline"] <= now or entry["cancel"].is_set():
            return False
        entry["deadline"] = now + TTL
        return True


def cancel_event(task):
    """Return the cooperative cancellation event bound to a claimed lease."""
    if task is None:
        return None
    with _lock:
        entry = _leases.get(task)
        return entry["cancel"] if entry else None


def is_cancelled(task):
    if task is None:
        return False
    with _lock:
        entry = _leases.get(task)
        return True if entry is None else bool(entry["cancel"].is_set())


def cancel(task):
    """Signal cooperative cancellation for one owned lease and remove it."""
    if task is None:
        return False
    with _lock:
        entry = _leases.pop(task, None)
        if not entry:
            return False
        entry["cancel"].set()
        return bool(entry["claimed"])


def release(task):
    if task is not None:
        with _lock:
            _leases.pop(task, None)


def expire():
    # Never acquire worker locks while holding the lease lock.
    with _lock:
        now = time.monotonic()
        expired = [key for key, entry in _leases.items() if entry["deadline"] <= now]
        claimed_ids = []
        for key in expired:
            entry = _leases.pop(key)
            entry["cancel"].set()
            if entry["claimed"]:
                claimed_ids.append(key)
        return claimed_ids


def active_leases():
    with _lock:
        now = time.monotonic()
        out = []
        for key, entry in list(_leases.items())[:64]:
            if entry["deadline"] <= now:
                continue
            out.append({
                "popup_task": key,
                "role": entry["role"],
                "owner_id": entry["owner_id"],
                "kind": entry["kind"],
                "claimed": entry["claimed"],
            })
        return out


# ---------------- short-lived popup launch tickets ----------------
# Keeps local absolute paths out of popup URLs, browser history, and screenshots.

def create_launch_ticket(kind, path="", *, role="owner", session_id=""):
    norm_kind = str(kind or "").strip().lower()
    if norm_kind not in ("agent", "model"):
        raise ValueError("不支持的小窗类型")
    norm_role = _valid_role(role)
    now = time.monotonic()
    with _lock:
        for k in [k for k, v in _launch_tickets.items() if v["deadline"] <= now]:
            _launch_tickets.pop(k, None)
        if len(_launch_tickets) >= MAX_LAUNCH_TICKETS:
            oldest = min(_launch_tickets, key=lambda k: _launch_tickets[k]["deadline"])
            _launch_tickets.pop(oldest, None)
        ticket = uuid.uuid4().hex
        _launch_tickets[ticket] = {
            "deadline": now + LAUNCH_TICKET_TTL,
            "kind": norm_kind,
            "path": str(path or ""),
            "role": norm_role,
            "session_id": str(session_id or "")[:64],
        }
        return ticket


def consume_launch_ticket(ticket):
    key = str(ticket or "").strip()
    if not key:
        return None
    now = time.monotonic()
    with _lock:
        entry = _launch_tickets.pop(key, None)
        if not entry or entry["deadline"] <= now:
            return None
        return {
            "kind": entry["kind"],
            "path": entry["path"],
            "role": entry["role"],
            "session_id": entry["session_id"],
        }
