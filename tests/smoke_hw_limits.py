"""Hardware parser resource-budget regression checks."""

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.hardware import (HardwareEngine, _OLE_BUDGET, _OleReadBudget, _ole_read,
                                MAX_OLE_STREAM_BYTES, MAX_PROJECT_TEXT_BYTES,
                                _load_project_impl, _resolve_proj_doc)


class FakeOle:
    def __init__(self, size):
        self.size = size
        self.opened = False

    def get_size(self, _name):
        return self.size

    def openstream(self, _name):
        self.opened = True
        raise AssertionError("openstream must not run past the metadata budget")


class SmallOle:
    def __init__(self, size):
        self.size = size
        self.open_count = 0

    def get_size(self, _name):
        return self.size

    def openstream(self, _name):
        self.open_count += 1
        return self

    def read(self, _limit):
        return b"x" * self.size

    def close(self):
        pass


def main():
    fake = FakeOle(MAX_OLE_STREAM_BYTES + 1)
    try:
        _ole_read(fake, "Board6/Data")
    except RuntimeError as exc:
        assert "安全上限" in str(exc)
    else:
        raise AssertionError("oversized OLE stream was accepted")
    assert not fake.opened
    token = _OLE_BUDGET.set(_OleReadBudget(total=10, streams=2))
    try:
        small = SmallOle(8)
        _ole_read(small, "first")
        try:
            _ole_read(small, "second")
        except RuntimeError as exc:
            assert "累计读取量" in str(exc)
        else:
            raise AssertionError("OLE document total budget was not enforced")
    finally:
        _OLE_BUDGET.reset(token)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        project = root / "oversized.PrjPcb"
        project.write_bytes(b"x" * (MAX_PROJECT_TEXT_BYTES + 1))
        try:
            _load_project_impl(project)
        except RuntimeError as exc:
            assert "工程文件超过" in str(exc)
        else:
            raise AssertionError("oversized project manifest was accepted")
        outside = root.parent / ("outside-" + root.name + ".SchDoc")
        try:
            outside.write_bytes(b"untrusted")
            assert _resolve_proj_doc(root, str(outside)) is None
        finally:
            outside.unlink(missing_ok=True)
        # A failed KiCad/PDF parse must not leave the previous board active.
        import takeapart.hw_import as hw_import
        old_load = hw_import.load
        board = root / "broken.kicad_sch"
        board.write_text("(kicad_sch (version 20231120))", encoding="utf-8")
        engine = HardwareEngine(root / "data")
        engine.path = str(root / "old.kicad_sch")
        engine.model = {"kind": "old"}
        hw_import.load = lambda _path: (_ for _ in ()).throw(RuntimeError("bad fixture"))
        try:
            engine.open(board)
        except RuntimeError:
            pass
        finally:
            hw_import.load = old_load
        assert engine.path is None and not engine.model, "failed hardware load retained stale board state"
    print("HARDWARE LIMIT SMOKE: PASS")


if __name__ == "__main__":
    main()
