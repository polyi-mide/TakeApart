"""Evidence provenance contract checks."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from takeapart.evidence_graph import build


def main():
    graph = build({
        "chains": [{"hops": [
            {"layer": "hardware", "path": "board", "label": "J1", "provenance": "observed"},
            {"layer": "hwmap", "path": "board.dts", "label": "uart", "provenance": "provider"},
            {"layer": "firmware", "path": "fw", "label": "driver", "provenance": "inferred"},
            {"layer": "firmware", "path": "fw", "label": "bad", "provenance": "forged"},
        ]}],
        "findings": [{"locations": [{"layer": "firmware", "path": "fw", "label": "finding"}]}],
    })
    allowed = {"observed", "provider", "inferred", "unknown"}
    assert {node["provenance"] for node in graph["nodes"]} <= allowed
    assert any(node["provenance"] == "unknown" for node in graph["nodes"])
    assert all(edge["provenance"] in allowed for edge in graph["edges"])
    assert set(graph["provenance_schema"]) == allowed
    assert graph["schema_version"] == "1.1"
    assert "verification_schema" in graph
    assert all(row["verification_status"] == "unverified" for row in graph["nodes"])
    json.dumps(graph, ensure_ascii=False, allow_nan=False)

    legacy = build({"chains": [{"hops": [{"layer": "firmware", "label": "old"}]}]})
    assert legacy["nodes"][0]["provenance"] == "inferred"
    assert legacy["nodes"][0]["evidence_id"]
    print("EVIDENCE PROVENANCE SMOKE: PASS")


if __name__ == "__main__":
    main()
