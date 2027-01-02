"""Forensic evidence audit hash chain, manifest tamper detection, and schema negotiation checks."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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
    report_like = {
        "evidence_graph": graph,
        "source_identities": {"/fw.bin": {"algorithm": "sha256", "digest": "a" * 64, "complete": True}},
        "summary": {"soc": "STM32F103"},
    }
    artifact = evidence_store.build_json_artifact(report_like)
    ok, errors = evidence_store.validate_graph_artifact(artifact)
    assert ok, errors
    assert artifact.get("chip_kb_digest", "").startswith("sha256:"), artifact
    assert artifact.get("source_identities", {}).get("/fw.bin"), artifact
    assert artifact.get("schema_negotiation", {}).get("min_compatible_version") == "1.1", artifact

    with tempfile.TemporaryDirectory(prefix="takeapart_audit_") as td:
        base = Path(td)
        db = base / "evidence.sqlite"
        mf_path = base / "evidence.manifest.json"
        evidence_store.export_sqlite(report_like, db, run_label="audit-chain")
        evidence_store.update_sqlite_verification(
            db, "ev-test-1", "analyst_verified", actor="test", note="first",
        )
        evidence_store.update_sqlite_verification(
            db, "ev-test-1", "confirmed_by_runtime", actor="swd", note="second",
        )
        loaded = evidence_store.load_sqlite_graph(db)
        audit = loaded["verification_audit"]
        assert len(audit) == 2 and audit[0]["entry_hash"] and audit[1]["prev_hash"] == audit[0]["entry_hash"], audit
        assert loaded["source_identities"].get("/fw.bin"), loaded
        assert loaded["chip_kb_digest"].startswith("sha256:"), loaded

        chain = evidence_store.verify_audit_chain(db)
        assert chain["valid"] and chain["entries"] == 2 and chain["head"] == audit[1]["entry_hash"], chain

        # Build & verify forensic manifest before tampering.
        mf = evidence_store.build_forensic_manifest(db, out_path=mf_path)
        ver_ok = evidence_store.verify_forensic_manifest(mf_path, db)
        assert ver_ok["valid"], ver_ok

        # CLI verify-chain and capabilities commands must succeed on untampered store.
        # Windows locale is often GBK; force UTF-8 so Chinese CLI JSON is decodable.
        p_ok = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run.py"), "verify-chain", str(db), "--manifest", str(mf_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        assert p_ok.returncode == 0, (p_ok.stderr or "") + (p_ok.stdout or "")

        p_cap = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run.py"), "capabilities"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        assert p_cap.returncode == 0, p_cap.stderr
        cap_doc = json.loads(p_cap.stdout)
        assert cap_doc["policy"] == "tiered_freeze_no_deletion" and cap_doc["capabilities"], cap_doc

        # REAL TAMPER TEST: alter a single audit note directly in SQLite!
        conn = sqlite3.connect(str(db))
        try:
            conn.execute("UPDATE verification_audit SET note = 'forged-after-export' WHERE note = 'first'")
            conn.commit()
        finally:
            conn.close()

        chain_bad = evidence_store.verify_audit_chain(db)
        assert chain_bad["valid"] is False and "哈希不匹配" in (chain_bad.get("error") or ""), chain_bad

        ver_bad = evidence_store.verify_forensic_manifest(mf_path, db)
        assert ver_bad["valid"] is False, ver_bad

        p_bad = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run.py"), "verify-chain", str(db)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        assert p_bad.returncode != 0, "Tampered DB must cause verify-chain CLI to exit non-zero"

    bad = dict(artifact)
    bad["schema_version"] = "1.2"
    ok, errors = evidence_store.validate_graph_artifact(bad)
    assert not ok and any("不支持" in e for e in errors), errors
    print("EVIDENCE AUDIT CHAIN & FORENSIC MANIFEST: PASS")


if __name__ == "__main__":
    main()
