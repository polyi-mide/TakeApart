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
    assert len(snap["children"]) <= 8
    current = lifecycle.process_memory_bytes(os.getpid())
    assert isinstance(current, int) and current >= 0
    if snap["rss"] and current:
        assert abs(current - snap["rss"]) < max(snap["rss"] // 2, 8 * 1024 * 1024)
    assert lifecycle.process_memory_bytes(-1) == 0
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2)"])
    try:
        for _ in range(10):
            rows = lifecycle.process_tree_memory(limit=16)["children"]
            hit = next((r for r in rows if r.get("pid") == child.pid), None)
            if hit is not None:
                assert hit.get("ppid") == os.getpid()
                assert isinstance(hit.get("name"), str)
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
