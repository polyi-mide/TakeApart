"""Verify persisted assistant transcripts redact credentials and key material."""

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.agent import AgentManager, _redact_transcript_text


def main():
    raw = (
        'api_key="sk-live-example" password: hunter2 token=abc123 '
        'private_key: -----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY----- '
        'hex=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
    )
    redacted = _redact_transcript_text(raw)
    for secret in ("sk-live-example", "hunter2", "abc123", "BEGIN PRIVATE KEY", "0123456789abcdef"):
        assert secret not in redacted
    assert "[REDACTED]" in redacted
    assert "[REDACTED]" in redacted
    class Static:
        meta = {}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        mgr = AgentManager(root, root / "config.json", Static(), None, {})
        mgr.events = [{"kind": "tool", "name": "test", "args": {"token": "sk-export-secret"},
                       "text": "hex=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]
        out = Path(mgr.export_markdown()["path"]).read_text(encoding="utf-8")
        assert "sk-export-secret" not in out and "0123456789abcdef" not in out, out
    print("AGENT TRANSCRIPT SMOKE: PASS")


if __name__ == "__main__":
    main()
