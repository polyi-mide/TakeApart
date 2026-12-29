"""Path-independent evidence identity contract checks."""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart.evidence_graph import build
from takeapart.pipeline import _source_identity


def graph(path, identity):
    return build({
        "source_identities": {str(path): identity},
        "chains": [{"hops": [{"layer": "firmware", "path": str(path),
                                  "label": "函数 0x1000", "confidence": 0.9}]}],
    })


def main():
    with tempfile.TemporaryDirectory(prefix="takeapart_identity_") as td:
        a = Path(td) / "old" / "fw.bin"
        b = Path(td) / "new" / "fw.bin"
        a.parent.mkdir(); b.parent.mkdir()
        a.write_bytes(b"stable fixture\0" * 32)
        b.write_bytes(a.read_bytes())
        ia = _source_identity(a)
        ib = _source_identity(b)
        assert ia["digest"] == ib["digest"] and ia["complete"] is True
        left = graph(a, ia)
        right = graph(b, ib)
        assert left["nodes"][0]["evidence_id"] == right["nodes"][0]["evidence_id"]
        assert left["nodes"][0].get("source_identity", "").startswith("sha256:")
        assert left["nodes"][0].get("legacy_evidence_id")
        assert left["id_scheme"].startswith("sha256(layer|source_identity")
        json.dumps(left, ensure_ascii=False, allow_nan=False)
        # Legacy direct callers keep the old path-based identity contract.
        legacy_a = build({"chains": [{"hops": [{"layer": "firmware", "path": str(a), "label": "x"}]}]})
        legacy_b = build({"chains": [{"hops": [{"layer": "firmware", "path": str(b), "label": "x"}]}]})
        assert legacy_a["nodes"][0]["evidence_id"] != legacy_b["nodes"][0]["evidence_id"]
        # Directory identities are path-independent and include bounded
        # content samples, so a same-sized content change cannot silently
        # reuse the previous evidence IDs.
        tree_a = Path(td) / "tree-a"
        tree_b = Path(td) / "tree-b"
        for tree in (tree_a, tree_b):
            (tree / "nested").mkdir(parents=True)
            (tree / "nested" / "a.bin").write_bytes(b"alpha" * 200)
            (tree / "z.txt").write_text("stable", encoding="utf-8")
        da = _source_identity(tree_a)
        db = _source_identity(tree_b)
        assert da["digest"] == db["digest"] and da["kind"] == "directory_manifest"
        (tree_b / "z.txt").write_text("changed", encoding="utf-8")
        assert _source_identity(tree_b)["digest"] != da["digest"]
    print("EVIDENCE IDENTITY SMOKE: PASS")


if __name__ == "__main__":
    main()
