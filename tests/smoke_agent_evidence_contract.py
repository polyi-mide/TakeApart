"""Bounded assistant evidence contract checks."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart.agent import _attach_evidence_contract  # noqa: E402


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    graph = _attach_evidence_contract(
        "reverse_graph",
        {"nodes": [{"evidence_id": "ev-a", "source_path": "sample.elf",
                    "address": "0x401000", "confidence": 0.91,
                    "provenance": "observed"}]},
        {}, {"path": "sample.elf"})
    refs = graph["evidence_refs"]
    check(len(refs) == 1 and refs[0]["evidence_id"] == "ev-a", "graph IDs must be preserved")
    check(refs[0]["address"] == "0x401000" and refs[0]["confidence"] == 0.91,
          "graph locator fields must be preserved")
    check(graph["evidence_contract"]["version"] == 1, "contract version missing")

    scan = _attach_evidence_contract(
        "fw_scan", {"path": "update.img", "hits": [{"offset": 4096, "type": "squashfs"}]}, {}, {})
    check(scan["evidence_refs"][0]["offset"] == 4096, "firmware offset missing")

    unknown = _attach_evidence_contract("cfg", {"function": {}}, {}, {"path": "a.bin"})
    check(unknown["evidence_refs"][0]["unknown_reason"], "unknown reason must be explicit")
    check(all(set(r) == {"evidence_id", "source", "address", "offset", "confidence",
                    "provenance", "unknown_reason"} for r in unknown["evidence_refs"]),
          "contract fields drifted")
    forged = _attach_evidence_contract(
        "reverse_graph", {"nodes": [{"provenance": "forged", "label": "x"}]}, {}, {})
    check(forged["evidence_refs"][0]["provenance"] == "unknown",
          "contract must keep a fixed provenance vocabulary")
    json.dumps(unknown, ensure_ascii=False, allow_nan=False)

    passthrough = {"plain": True}
    check(_attach_evidence_contract("dbg_status", passthrough) is passthrough,
          "non-analysis tools must not be changed")
    print("assistant evidence contract smoke: PASS")


if __name__ == "__main__":
    main()
