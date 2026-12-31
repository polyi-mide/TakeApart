"""Bounded localhost API pressure smoke.

This deliberately exercises only read-only endpoints and the idle-cache release
endpoint.  It never contacts a remote host and stops on the first failure.
"""

import concurrent.futures
import json
import os
import time
from pathlib import Path
from urllib import request


ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("TAKEAPART_PORT", "8721"))
ROUNDS = max(1, min(int(os.environ.get("TAKEAPART_PRESSURE_ROUNDS", "5")), 30))
WORKERS = max(1, min(int(os.environ.get("TAKEAPART_PRESSURE_WORKERS", "4")), 8))
REQUESTS = max(1, min(int(os.environ.get("TAKEAPART_PRESSURE_REQUESTS", "20")), 100))


def call(path, method="GET", body=None):
    token = os.environ.get("TAKEAPART_TOKEN") or (ROOT / "data" / "session.token").read_text(encoding="utf-8").strip()
    req = request.Request(
        f"http://127.0.0.1:{PORT}{path}",
        data=(json.dumps(body).encode() if body is not None else None),
        method=method,
        headers={"X-TakeApart-Token": token, "Content-Type": "application/json"},
    )
    with request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def worker(_index):
    for _ in range(REQUESTS):
        health = call("/api/health")
        resources = call("/api/resources")
        tasks = call("/api/tasks")
        context = call("/api/agent/context?scope=current_target")
        if not health.get("ok") or int(resources.get("total_rss") or 0) < int(resources.get("rss") or 0):
            raise AssertionError("health/resource invariant failed")
        if not isinstance(tasks.get("tasks"), list):
            raise AssertionError("task snapshot shape mismatch")
        if context.get("scope") != "current_target":
            raise AssertionError("context scope mismatch")


def main():
    baseline = call("/api/resources")
    start = time.monotonic()
    samples = []
    for round_no in range(ROUNDS):
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            list(pool.map(worker, range(WORKERS)))
        snap = call("/api/resources")
        samples.append(int(snap.get("total_rss") or 0))
        call("/api/resources/release", method="POST", body={})
        print(f"PRESSURE ROUND {round_no + 1} PASS rss={samples[-1]}")
    final = call("/api/health")
    if not final.get("ok"):
        raise AssertionError("server did not remain healthy")
    growth = max(samples or [0]) - int(baseline.get("total_rss") or 0)
    if growth > 256 * 1024 * 1024:
        raise AssertionError(f"RSS growth exceeded bound: {growth}")
    print(f"API PRESSURE SMOKE: PASS rounds={ROUNDS} workers={WORKERS} requests={REQUESTS} elapsed={time.monotonic() - start:.2f}s growth={growth}")


if __name__ == "__main__":
    main()
