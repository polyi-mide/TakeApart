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
        "evidence_graph": {"version": 1, "nodes": [{"evidence_id": "x"}], "edges": [], "truncated": False},
    }
    with tempfile.TemporaryDirectory(prefix="takeapart_session_") as td:
        store = SessionManifestStore(td)
        saved = store.save(report, request={"firmware": "fw.img", "models": ["m.onnx"]}, session_id="0123456789abcdef")
        loaded = store.load(saved["session_id"])
        assert loaded["request"]["firmware"] == "fw.img"
        assert loaded["inputs"][0]["digest"] == "a" * 64
        assert loaded["evidence_graph"]["nodes"] == 1
        assert store.list()[0]["session_id"] == saved["session_id"]
        json.dumps(loaded, ensure_ascii=False, allow_nan=False)
        for i in range(70):
            store.save({"summary": {"findings_total": i}}, session_id=f"{i:016x}")
        assert len(store.list()) <= 64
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
