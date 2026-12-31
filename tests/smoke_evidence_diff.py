"""Bounded evidence graph version-diff smoke checks."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart.evidence_graph import diff


def main() -> None:
    left = {
        "version": 1,
        "nodes": [
            {"evidence_id": "ev-a", "layer": "firmware", "label": "old", "confidence": 0.5},
            {"evidence_id": "ev-remove", "layer": "firmware", "label": "gone"},
        ],
        "edges": [{"source": "ev-a", "target": "ev-remove", "relation": "causal", "confidence": 0.5}],
    }
    right = {
        "version": 1,
        "nodes": [
            {"evidence_id": "ev-a", "layer": "firmware", "label": "new", "confidence": 0.9,
             "provenance": "observed"},
            {"evidence_id": "ev-add", "layer": "hardware", "label": "fresh"},
        ],
        "edges": [{"source": "ev-a", "target": "ev-add", "relation": "causal", "confidence": 0.7}],
    }
    result = diff({"evidence_graph": left}, right)
    assert result["summary"] == {
        "nodes_added": 1, "nodes_removed": 1, "nodes_changed": 1,
        "edges_added": 1, "edges_removed": 1, "edges_changed": 0,
    }, result
    assert result["nodes"]["changed"][0]["evidence_id"] == "ev-a"
    assert "provenance" in result["nodes"]["changed"][0]["after"]
    assert result["edges"]["added"][0]["target"] == "ev-add"

    hostile = {"nodes": [{"evidence_id": "ev-x", "label": "x" * 10000}] * 10000,
               "edges": []}
    bounded = diff(hostile, hostile, max_items=2)
    assert bounded["summary"] == {"nodes_added": 0, "nodes_removed": 0, "nodes_changed": 0,
                                  "edges_added": 0, "edges_removed": 0, "edges_changed": 0}
    assert not bounded["truncated"]
    assert len(json.dumps(bounded, ensure_ascii=False, allow_nan=False)) < 5000

    capped = diff(left, {"nodes": left["nodes"] + [{"evidence_id": "ev-new", "label": "new"}]}, max_items=1)
    assert capped["truncated"]
    assert len(json.dumps(capped, ensure_ascii=False, allow_nan=False)) < 10000
    inherited = diff({"nodes": [], "edges": [], "truncated": True}, {"nodes": [], "edges": []})
    assert inherited["truncated"] and inherited["input_truncated"]["left"] is True
    print("smoke_evidence_diff: PASS")


if __name__ == "__main__":
    main()
