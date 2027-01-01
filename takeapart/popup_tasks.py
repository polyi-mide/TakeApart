"""Single-use launch reservations for independent desktop/browser popups."""
import threading
import time
import uuid

# Background Chromium timers may be throttled to one tick per minute.
TTL = 150
_lock = threading.Lock()
_leases = {}


def reserve():
    with _lock:
        if len(_leases) >= 256:
            raise RuntimeError("小窗任务过多，请稍后再试")
        task = str(uuid.uuid4())
        _leases[task] = (time.monotonic() + TTL, False)
        return task


def claim(task):
    """Called under the worker state lock, before publishing a running task."""
    if task is None:
        return True
    with _lock:
        deadline, claimed = _leases.get(task, (0, False))
        if claimed or deadline <= time.monotonic():
            return False
        _leases[task] = (time.monotonic() + TTL, True)
        return True


def renew(task):
    with _lock:
        deadline, claimed = _leases.get(task, (0, False))
        now = time.monotonic()
        if deadline <= now:
            return False
        _leases[task] = (now + TTL, claimed)
        return True


def release(task):
    if task is not None:
        with _lock:
            _leases.pop(task, None)


def expire():
    # Never acquire worker locks while holding the lease lock.
    with _lock:
        now = time.monotonic()
        expired = [key for key, (deadline, _) in _leases.items() if deadline <= now]
        return [key for key in expired if _leases.pop(key)[1]]
