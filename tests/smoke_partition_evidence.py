"""Bounded firmware partition indexing and evidence-graph smoke test."""

import json
import runpy
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.evidence_graph import attach
from takeapart.pipeline import _collect_firmware_partitions


def make_rkaf(path: Path):
    count = 2
    table_end = 140 + 112 * count
    blob = bytearray(768)
    blob[:4] = b"RKAF"
    struct.pack_into("<I", blob, 4, len(blob))
    struct.pack_into("<I", blob, 136, count)
    rows = [(b"boot", 400, 64), (b"rootfs", 512, 128)]
    assert table_end <= rows[0][1]
    for index, (name, pos, size) in enumerate(rows):
        off = 140 + index * 112
        blob[off:off + 32] = name.ljust(32, b"\0")
        struct.pack_into("<I", blob, off + 96, pos)
        struct.pack_into("<I", blob, off + 108, size)
    path.write_bytes(blob)


def main():
    with tempfile.TemporaryDirectory(prefix="takeapart_partition_") as td:
        image = Path(td) / "update.img"
        make_rkaf(image)
        indexed = _collect_firmware_partitions(image)
        assert indexed["format"] == "rkaf", indexed
        assert [p["name"] for p in indexed["partitions"]] == ["boot.img", "rootfs.img"]
        assert indexed["partitions"][1]["offset"] == 512
        assert indexed["partitions"][0]["validation_status"] == "structural"
        assert indexed["partitions"][0]["parent"]["kind"] == "rkaf"
        assert indexed["partitions"][0]["source_range"]["size"] == 64
        assert indexed["partitions"][0]["next_scan"]["offset"] == 400

        report = {
            "chains": [],
            "findings": [],
            "stages": {"firmware": {
                "present": True,
                "firmware_path": str(image),
                "partitions": indexed["partitions"],
            }},
        }
        graph = attach(report)["evidence_graph"]
        nodes = [n for n in graph["nodes"] if n.get("partition")]
        edges = [e for e in graph["edges"] if e.get("relation") == "contains_partition"]
        assert len(nodes) == 2 and len(edges) == 2, (nodes, edges)
        assert all(n.get("validation_status") == "structural" for n in nodes)
        assert nodes[0].get("source_offset") == 400
        json.dumps(graph, ensure_ascii=False, allow_nan=False)

        # Narrative chains are untrusted and may fill the bounded graph.  The
        # layer/container anchors must remain navigable when that happens.
        stress_stages = {
            "hardware": {"present": True, "path": str(Path(td) / "board.kicad_pcb")},
            "hwmap": {"present": True, "path": str(Path(td) / "board.dts")},
            "firmware": {"present": True, "firmware_path": str(image),
                         "partitions": indexed["partitions"]},
            "models": {"present": True, "path": str(Path(td) / "model.rknn")},
        }
        stress_chains = [{
            "id": f"chain-{i}",
            "hops": [{"layer": "narrative", "path": f"/tmp/h{i}-{j}",
                      "label": f"hop {i}/{j}"} for j in range(8)],
        } for i in range(80)]
        stress_graph = attach({"chains": stress_chains, "findings": [],
                               "stages": stress_stages})["evidence_graph"]
        assert stress_graph["truncated"] is True
        assert {n["layer"] for n in stress_graph["nodes"]} >= {
            "hardware", "hwmap", "firmware", "models"}
        assert any(n.get("partition") == "rootfs.img" for n in stress_graph["nodes"])
        json.dumps(stress_graph, ensure_ascii=False, allow_nan=False)

        # Malformed report containers are treated as an empty graph instead of
        # turning a hostile API payload into an internal server error.
        malformed_graph = attach({"stages": {"hardware": {"pin_map": {"bad": "shape"}}}})["evidence_graph"]
        assert malformed_graph["nodes"] == [] and malformed_graph["edges"] == []
        # Stage/dataflow containers are untrusted JSON and must not be assumed
        # to be mappings before calling .items()/.get().
        hostile = attach({
            "stages": ["not-a-map"],
            "chains": [{"hops": [{"action": {"path": "x"}, "dataflow": []}]}],
            "findings": [{"locations": [None, "scalar"]}],
        })["evidence_graph"]
        assert isinstance(hostile, dict) and len(hostile["nodes"]) <= 1
        hostile_anchor = attach({
            "stages": {"firmware": {"present": True, "cfg_anchors": [{"dataflow": "bad"}]}},
        })["evidence_graph"]
        assert isinstance(hostile_anchor, dict)
        assert attach(None) is None

        fixtures = runpy.run_path(str(ROOT / "tests" / "smoke_fw_images.py"))
        ubi_image = Path(td) / "root.ubi"
        ubi_image.write_bytes(fixtures["wrap_ubi"](fixtures["ubifs"]()))
        ubi_index = _collect_firmware_partitions(ubi_image)
        assert ubi_index["format"] == "ubi", ubi_index
        assert len(ubi_index["partitions"]) == 1, ubi_index
        assert ubi_index["partitions"][0]["name"].endswith(".ubifs")
        assert ubi_index["partitions"][0]["validation_status"] == "structural"
        assert ubi_index["partitions"][0]["parent"]["kind"] == "ubi"
        assert ubi_index["partitions"][0]["next_scan"]["size"] > 0

    print("PARTITION EVIDENCE SMOKE: PASS")


if __name__ == "__main__":
    main()
