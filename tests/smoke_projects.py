"""设备工程存储冒烟：创建 / 更新 / 追加路径 / 读取 / 删除 / 边界与非法 ID。"""

import json
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from takeapart.projects import MAX_LIST, ProjectStore

with tempfile.TemporaryDirectory() as td:
    root = Path(td) / "projects"
    store = ProjectStore(root)

    print("[1] create / list / get")
    doc = store.create("AC1200 路由器")
    pid = doc["id"]
    assert len(pid) == 12 and doc["name"] == "AC1200 路由器"
    listing = store.list()
    assert listing["count"] == 1 and listing["projects"][0]["id"] == pid
    assert (root / f"{pid}.json").is_file()
    print("    created:", pid, "| list:", listing["count"])

    print("[2] update fields + path dedupe")
    doc = store.update(pid, {
        "board": r"C:\boards\ac1200.PcbDoc",
        "firmware": r"C:\fw\ac1200.bin",
        "rootfs": [r"C:\fw\rootfs_a", r"C:\fw\rootfs_a", "", r"C:\fw\rootfs_b"],
        "targets": [r"C:\fw\rootfs_a\usr\sbin\httpd"],
        "notes": "UART 115200 8N1",
    })
    assert doc["board"].endswith("ac1200.PcbDoc")
    assert len(doc["rootfs"]) == 2, doc["rootfs"]
    assert doc["targets"][0].endswith("httpd") and doc["notes"].startswith("UART")
    print("    rootfs:", doc["rootfs"], "| targets:", doc["targets"])

    print("[3] attach kinds + caps")
    for i in range(MAX_LIST + 5):
        store.attach(pid, "rootfs", f"C:/fw/extra_{i}")
    doc = store.get(pid)
    assert len(doc["rootfs"]) == MAX_LIST, len(doc["rootfs"])
    doc = store.attach(pid, "target", "C:/fw/rootfs_a/bin/busybox")
    assert "busybox" in doc["targets"][-1]
    try:
        store.attach(pid, "unknown", "x")
    except RuntimeError as e:
        assert "未知" in str(e)
    print("    rootfs capped at", len(doc["rootfs"]), "| unknown field rejected")

    print("[4] name/path/notes limits")
    doc = store.update(pid, {"name": "x" * 500, "board": "y" * 5000, "notes": "z" * 50000})
    assert len(doc["name"]) == 80 and len(doc["board"]) == 1000 and len(doc["notes"]) == 20000
    print("    limits: name", len(doc["name"]), "board", len(doc["board"]), "notes", len(doc["notes"]))

    print("[5] invalid id / missing project")
    for bad in ("../../etc/passwd", "ABCDEF123456", "", "123"):
        try:
            store.get(bad)
        except RuntimeError as e:
            assert "无效" in str(e) or "不存在" in str(e)
    try:
        store.get("0123456789ab")
    except RuntimeError as e:
        assert "不存在" in str(e)
    print("    traversal / invalid ids rejected")

    print("[6] delete")
    assert store.delete(pid)["deleted"] is True
    assert store.list()["count"] == 0
    try:
        store.get(pid)
    except RuntimeError as e:
        assert "不存在" in str(e)
    # 损坏文件不会让列表崩溃
    (root / "deadbeefcafe.json").write_text("{not json", encoding="utf-8")
    assert store.list()["count"] == 0
    print("    deleted; corrupt file ignored by list()")

print("PROJECTS SMOKE: PASS")
