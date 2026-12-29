"""Regression checks for the self-owned offline reverse skill planner."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import reverse_skills


def main():
    catalog = reverse_skills.catalog()
    assert len(catalog) >= 8
    assert all(item["id"] and item["tools"] for item in catalog)

    cfg = reverse_skills.plan("红队离线审计 ARM64 ELF 的控制流、寄存器数据流和调用链")
    assert cfg["offline_only"] is True
    ids = {item["id"] for item in cfg["matches"]}
    assert {"cfg_value_flow", "xref_call_path", "redteam_local_audit"} <= ids, cfg
    assert "网络扫描" in " ".join(cfg["limits"])

    firmware = reverse_skills.classify("RK3588 update.img UBIFS 设备树和 SWD 外设映射")
    assert firmware["matches"][0]["id"] in {"firmware_rootfs", "hardware_bridge"}, firmware

    noisy = reverse_skills.plan("A" * 50_000)
    assert len(noisy["query"]) == reverse_skills.MAX_QUERY_CHARS
    json.loads(json.dumps(noisy, ensure_ascii=False))
    print("REVERSE SKILLS SMOKE: PASS")


if __name__ == "__main__":
    main()
