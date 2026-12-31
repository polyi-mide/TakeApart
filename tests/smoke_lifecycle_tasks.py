"""Bounded unified lifecycle task registry smoke tests."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from takeapart import lifecycle


def main():
    task_id = lifecycle.task_start("unit", "测试任务", metadata={"pid": 123, "total": 4})
    assert lifecycle.task_update(task_id, "running", progress=50, current=2)
    snap = lifecycle.task_snapshot()
    row = next(item for item in snap["tasks"] if item["task_id"] == task_id)
    assert row["state"] == "running" and row["progress"] == 50 and row["current"] == 2
    lifecycle.task_finish(task_id, "succeeded")
    row = next(item for item in lifecycle.task_snapshot()["tasks"] if item["task_id"] == task_id)
    assert row["state"] == "succeeded" and row["progress"] == 100
    external = lifecycle.sync_external_task("smoke:static", "static", "running", label="静态分析")
    assert external.startswith("external-")
    lifecycle.sync_external_task("smoke:static", "static", "idle", label="静态分析")
    rows = [item for item in lifecycle.task_snapshot()["tasks"] if item["task_id"] == external]
    assert rows and rows[0]["state"] == "idle"
    for idx in range(lifecycle.MAX_TASK_RECORDS + 20):
        lifecycle.task_start("bounded", str(idx))
    assert len(lifecycle.task_snapshot()["tasks"]) <= lifecycle.MAX_TASK_RECORDS
    assert lifecycle.task_update("missing-task", "failed") is False
    print("lifecycle task smoke ok")


if __name__ == "__main__":
    main()
