"""Bounded recoverable analysis-session manifest checks."""

import json
import os
import tempfile
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart.session_manifest import SessionManifestStore, manifest_from_report


def main():
    report = {
        "generated_at": "2026-12-29 23:00:00",
        "summary": {"stages_active": 4, "findings_total": 2, "elapsed_ms": 12.5},
        "stages": {"firmware": {"present": True, "firmware_path": "fw.img", "partitions_truncated": False}},
        "source_identities": {"fw.img": {"digest": "a" * 64, "complete": True, "size": 123}},
        "evidence_graph": {"version": 1, "nodes": [{"evidence_id": "x"}], "edges": [],
                           "truncated": True, "input_truncated": {"chains": True}},
    }
    with tempfile.TemporaryDirectory(prefix="takeapart_session_") as td:
        store = SessionManifestStore(td)
        saved = store.save(report, request={"firmware": "fw.img", "models": ["m.onnx"]}, session_id="0123456789abcdef")
        loaded = store.load(saved["session_id"])
        assert loaded["request"]["firmware"] == "fw.img"
        assert loaded["inputs"][0]["digest"] == "a" * 64
        assert loaded["evidence_graph"]["nodes"] == 1
        assert loaded["evidence_graph"]["input_truncated"]["chains"] is True
        resumed = store.save(report, session_id="fedcba9876543210",
                             resumed_from=saved["session_id"])
        assert store.load(resumed["session_id"])["resumed_from"] == saved["session_id"]
        listed_ids = {item["session_id"] for item in store.list()}
        assert {saved["session_id"], resumed["session_id"]} <= listed_ids
        json.dumps(loaded, ensure_ascii=False, allow_nan=False)
        for i in range(70):
            store.save({"summary": {"findings_total": i}}, session_id=f"{i:016x}")
        assert len(store.list()) <= 64
        class FailingRows:
            def __iter__(self):
                return self
            def __next__(self):
                raise RuntimeError("synthetic iterator failure")
        # Malformed report iterators are treated as bounded incomplete input,
        # rather than crashing session persistence.
        hostile = manifest_from_report({"evidence_graph": {"nodes": FailingRows()}})
        assert hostile["evidence_graph"]["nodes"] == 0
        class HostileText:
            def __str__(self):
                raise RuntimeError("synthetic __str__ failure")
        hostile_text = manifest_from_report({
            "generated_at": HostileText(),
            "summary": {HostileText(): 1},
            "source_identities": {HostileText(): {"digest": "a" * 64}},
        })
        json.dumps(hostile_text, ensure_ascii=False, allow_nan=False)
        class BrokenIter:
            def __iter__(self):
                raise RuntimeError("synthetic iterator construction failure")
        hostile_ctor = manifest_from_report({"evidence_graph": {"nodes": BrokenIter()}})
        assert hostile_ctor["evidence_graph"]["nodes"] == 0
        # Untrusted directory entries must not be followed or make listing
        # fail when a concurrent cleanup leaves a broken link behind.
        (Path(td) / "session_ffffffffffffffff.json").mkdir()
        try:
            os.symlink(Path(td) / "session_0000000000000000.json",
                       Path(td) / "session_eeeeeeeeeeeeeeee.json")
        except (OSError, NotImplementedError):
            pass
        assert len(store.list()) <= 64
    print("SESSION MANIFEST SMOKE: PASS")


if __name__ == "__main__":
    main()
