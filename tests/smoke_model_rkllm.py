"""Bounded RKLLM detection smoke test.

The project intentionally identifies RKLLM by extension only until a stable,
public container specification is available.  This test prevents the UI from
silently presenting guessed tensor metadata for arbitrary files.
"""

from __future__ import annotations

import tempfile
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import modelfmt


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "demo.RKLLM"
        path.write_bytes(b"not a documented RKLLM header\x00" + bytes(range(32)))

        probed = modelfmt.probe(path)
        assert probed["format"] == "rkllm", probed
        assert probed["model"] is True, probed
        assert probed["extension_only"] is True, probed
        assert probed["confidence"] == "extension", probed

        report = modelfmt.analyze(path)
        assert report["format"] == "rkllm", report
        assert report["format_confidence"] == "extension", report
        assert report["extension_only"] is True, report
        assert not report["tensors"], report
        assert any("仅完成扩展名识别" in f.get("title", "") for f in report["findings"]), report

        from takeapart.agent import AgentManager
        brief = AgentManager.__new__(AgentManager)._model_brief(report)
        assert brief["format_confidence"] == "extension" and brief["extension_only"] is True, brief

        # The full pipeline must carry the same low-confidence semantics into
        # its cross-layer model inventory instead of flattening the hint into
        # a seemingly authoritative format label.
        from takeapart import pipeline
        assert pipeline.modelfmt.analyze(path)["format_confidence"] == "extension"

        unknown = Path(td) / "demo.bin"
        unknown.write_bytes(path.read_bytes())
        fallback = modelfmt.probe(unknown)
        assert fallback["format"] == "unknown", fallback
        assert fallback["extension_only"] is False, fallback

    print("rkllm extension-only detection OK")


if __name__ == "__main__":
    main()
