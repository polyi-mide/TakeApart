"""Bounded multi-domain pipeline report diff checks."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart.version_diff import diff_reports


def main():
    left = {
        "stages": {
            "hwmap": {"peripherals": [{"node": "/uart@1", "base": "0x1000", "status": "okay"}]},
            "firmware": {
                "partitions": [{"name": "rootfs", "offset": 128, "size": 64, "format": "squashfs"}],
                "mmio_items": [{"register": "UART_THR", "mmio_hex": "0x1000", "functions": [{"name": "tx", "ea": 4096}]}],
            },
            "models": {"items": [{"path": "old.rknn", "format": "rknn", "tensors_count": 2}]},
        },
        "evidence_graph": {"nodes": [{"evidence_id": "ev-old", "label": "old"}], "edges": []},
    }
    right = {
        "stages": {
            "hwmap": {"peripherals": [{"node": "/uart@1", "base": "0x2000", "status": "okay"},
                                         {"node": "/i2c@2", "base": "0x3000", "status": "okay"}]},
            "firmware": {
                "partitions": [{"name": "rootfs", "offset": 128, "size": 96, "format": "ext4"}],
                "mmio_items": [{"register": "UART_THR", "mmio_hex": "0x1000", "functions": [{"name": "tx2", "ea": 8192}]}],
            },
            "models": {"items": [{"path": "new.rknn", "format": "rknn", "tensors_count": 3}]},
        },
        "evidence_graph": {"nodes": [{"evidence_id": "ev-new", "label": "new"}], "edges": []},
    }
    result = diff_reports(left, right, max_items=64)
    assert result["domains"]["hwmap"]["added"][0]["key"] == "/i2c@2"
    assert result["domains"]["hwmap"]["changed"][0]["key"] == "/uart@1"
    assert result["domains"]["partitions"]["changed"][0]["key"] == "rootfs@128"
    assert result["domains"]["models"]["added"]
    assert result["evidence_graph"]["summary"]["nodes_added"] == 1
    hostile = diff_reports({}, {"stages": {"models": {"items": [
        {"path": f"x{i}"} for i in range(10000)
    ]}}}, max_items=2)
    assert hostile["truncated"]
    json.dumps(hostile, ensure_ascii=False, allow_nan=False)
    print("VERSION DIFF SMOKE: PASS")


if __name__ == "__main__":
    main()
