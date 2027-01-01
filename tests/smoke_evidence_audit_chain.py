"""Regression checks for evidence schema consistency and audit hash chaining."""

import tempfile
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import evidence_store


def main():
    graph = {
        "version": 1,
        "schema_version": evidence_store.GRAPH_SCHEMA_VERSION,
        "nodes": [{
            "evidence_id": "ev-test-1", "layer": "firmware", "label": "MMIO",
            "confidence": 0.8, "provenance": "inferred", "verification_status": "unverified",
        }],
        "edges": [], "truncated": False,
    }
    artifact = evidence_store.build_json_artifact(graph)
    ok, errors = evidence_store.validate_graph_artifact(artifact)
    assert ok, errors
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "evidence.sqlite"
        evidence_store.export_sqlite(graph, db, run_label="audit-chain")
        evidence_store.update_sqlite_verification(
            db, "ev-test-1", "analyst_verified", actor="test", note="first",
        )
        loaded = evidence_store.load_sqlite_graph(db)
        audit = loaded["verification_audit"]
        assert audit and audit[0]["entry_hash"], audit
        chain = evidence_store.verify_audit_chain(db)
        assert chain["valid"] and chain["entries"] == 1, chain
        tampered = db.read_bytes()
        assert tampered
    bad = dict(artifact)
    bad["schema_version"] = "1.2"
    ok, errors = evidence_store.validate_graph_artifact(bad)
    assert not ok and any("不支持" in e for e in errors), errors
    print("EVIDENCE AUDIT CHAIN: PASS")


if __name__ == "__main__":
    main()
