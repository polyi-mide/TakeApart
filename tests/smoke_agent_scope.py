"""Assistant context-scope preview stays bounded and explicit."""

import tempfile
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.agent import AgentManager


class Dummy:
    meta = None
    path = ""


def main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        target = root / "app.elf"
        target.write_bytes(b"ELF")
        (root / "board.kicad_pcb").write_bytes(b"pcb")
        (root / "firmware.bin").write_bytes(b"fw")
        rootfs = root / "rootfs"
        rootfs.mkdir()
        static = Dummy()
        static.meta = {"path": str(target)}
        mgr = AgentManager(root, root / "config.json", static, Dummy(), Dummy())
        mgr.set_firmware_context(root / "firmware.bin", rootfs)
        one = mgr.context_preview("current_target")
        all_open = mgr.context_preview("current_workspace")
        project = mgr.context_preview("project")
        assert one["count"] == 1 and one["items"][0]["kind"] == "static"
        assert all_open["count"] == 3
        assert project["count"] >= 3
        assert project["truncated"] is False
        assert project["total_bytes"] < project["budget_bytes"]
        fw_items = {item["kind"] for item in all_open["items"]}
        assert {"firmware", "rootfs"}.issubset(fw_items), all_open
        mgr.set_firmware_context("", "")
        assert mgr.state()["has_firmware"] is False
        current_kinds = {item["kind"] for item in mgr.context_preview("current_target")["items"]}
        assert not current_kinds.intersection({"firmware", "rootfs"})
        only_rootfs = AgentManager(root, root / "config2.json", Dummy(), Dummy(), Dummy())
        only_rootfs.set_firmware_context("", rootfs)
        assert only_rootfs.context_preview("current_target")["items"][0]["kind"] == "rootfs"
        model_only = AgentManager(root, root / "config3.json", Dummy(), Dummy(), Dummy())
        model_only._model_data = {
            "path": str(root / "tiny.rkllm"), "name": "tiny.rkllm", "format": "rkllm",
            "format_name": "Rockchip RKLLM", "size": 12, "counts": {"tensors": 0},
            "summary": [("识别", "扩展名")], "findings": [], "notes": ["仅扩展名识别"],
        }
        quick = model_only.quick_overview()
        assert "快速剖析（模型）" in quick["text"] and Path(quick["path"]).is_file(), quick
        firmware_only = AgentManager(root, root / "config4.json", Dummy(), Dummy(), Dummy())
        firmware_only.set_firmware_context(root / "firmware.bin", "")
        fw_quick = firmware_only.quick_overview()
        assert "快速剖析（固件）" in fw_quick["text"] and Path(fw_quick["path"]).is_file(), fw_quick
    print("AGENT SCOPE SMOKE: PASS")


if __name__ == "__main__":
    main()
