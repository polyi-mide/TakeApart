"""Resource telemetry and safe cache release smoke test."""

import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from takeapart import lifecycle


def main():
    snap = lifecycle.process_tree_memory(limit=8)
    assert snap["pid"] == os.getpid()
    assert isinstance(snap["rss"], int) and snap["rss"] >= 0
    assert isinstance(snap["total_rss"], int) and snap["total_rss"] >= snap["rss"]
    assert isinstance(snap.get("peak_rss"), int) and snap["peak_rss"] >= 0
    assert isinstance(snap.get("total_peak_rss"), int) and snap["total_peak_rss"] >= 0
    assert isinstance(snap.get("cpu_seconds"), (int, float)) and snap["cpu_seconds"] >= 0
    assert isinstance(snap.get("total_cpu_seconds"), (int, float)) and snap["total_cpu_seconds"] >= 0
    assert len(snap["children"]) <= 8
    assert isinstance(snap.get("children_truncated"), bool)
    current = lifecycle.process_memory_bytes(os.getpid())
    assert isinstance(current, int) and current >= 0
    if snap["rss"] and current:
        assert abs(current - snap["rss"]) < max(snap["rss"] // 2, 8 * 1024 * 1024)
    assert lifecycle.process_memory_bytes(-1) == 0
    current_snapshot = lifecycle.process_snapshot()
    assert current_snapshot["pid"] == os.getpid()
    assert current_snapshot["rss"] >= 0 and current_snapshot["peak_rss"] >= current_snapshot["rss"]
    assert current_snapshot["cpu_seconds"] >= 0
    tracked = lifecycle.tracked_process_snapshot()
    assert tracked["count"] >= tracked["alive"] >= 0
    assert isinstance(tracked.get("truncated"), bool)
    # Keep an exited Popen briefly registered to verify that the observable
    # orphan signal is tied to lifecycle ownership, rather than process names.
    stale_child = subprocess.Popen([sys.executable, "-c", "pass"])
    lifecycle.track(stale_child)
    stale_child.wait(timeout=5)
    stale = lifecycle.tracked_process_snapshot()
    try:
        assert stale["stale"] >= 1
    finally:
        lifecycle.untrack(stale_child)
    kill_child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    lifecycle.track(kill_child)
    try:
        cleanup = lifecycle.kill_tracked()
        assert cleanup["attempted"] >= 1
        assert cleanup["alive_before"] >= 1
        assert cleanup["killed"] + cleanup["failed"] >= 1
        kill_child.wait(timeout=5)
    finally:
        if kill_child.poll() is None:
            lifecycle.kill_tree(kill_child)
        lifecycle.untrack(kill_child)
    # A shutdown deadline must be able to stop the registry sweep before it
    # spends one kill timeout per worker.  A zero budget is deterministic and
    # should preserve the unvisited live owner for a later retry.
    class _HungProcess:
        pid = 0

        @staticmethod
        def poll():
            return None

    hung = _HungProcess()
    lifecycle.track(hung)
    try:
        bounded_started = time.monotonic()
        bounded = lifecycle.kill_tracked(max_seconds=0)
        bounded_elapsed = time.monotonic() - bounded_started
        assert bounded["attempted"] == 0
        assert bounded["failed"] == 1
        assert bounded_elapsed < 0.5
        assert lifecycle.tracked_process_snapshot()["alive"] == 1
    finally:
        lifecycle.untrack(hung)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2)"])
    try:
        for _ in range(10):
            rows = lifecycle.process_tree_memory(limit=16)["children"]
            hit = next((r for r in rows if r.get("pid") == child.pid), None)
            if hit is not None:
                assert hit.get("ppid") == os.getpid()
                assert isinstance(hit.get("name"), str)
                assert isinstance(hit.get("peak_rss"), int) and hit.get("peak_rss") >= 0
                assert isinstance(hit.get("cpu_seconds"), (int, float)) and hit.get("cpu_seconds") >= 0
                if os.name == "nt":
                    assert hit.get("name"), "Windows process name query returned empty"
                break
            time.sleep(0.05)
        else:
            raise AssertionError("child process was not visible in resource tree")
    finally:
        child.terminate()
        child.wait(timeout=5)
    print("RESOURCE SMOKE: PASS", snap["rss"], snap["total_rss"], len(snap["children"]))


if __name__ == "__main__":
    main()
