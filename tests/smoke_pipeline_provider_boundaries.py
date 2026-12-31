"""Offline provider-boundary regressions for the four-layer pipeline."""
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart import pipeline  # noqa: E402


class Hostile:
    def __str__(self):
        raise RuntimeError("provider __str__ must not escape")

    def __iter__(self):
        raise RuntimeError("provider iterator must be contained")

    def __bool__(self):
        return True


class HostileHardware:
    path = ""
    model = {"summary": {"file": Hostile()}, "documents": Hostile(), "sch_netlist": Hostile()}

    def debug(self):
        return {"mcu": Hostile(), "interfaces": Hostile()}

    def audit(self):
        return {"findings": Hostile()}


def main():
    assert pipeline._source_identity(Hostile()) == {}
    with tempfile.TemporaryDirectory() as td:
        model = pathlib.Path(td) / "sample.onnx"
        model.write_bytes(b"ONNX")
        old_analyze = pipeline.modelfmt.analyze
        try:
            pipeline.modelfmt.analyze = lambda _path: {
                "format": Hostile(), "size": Hostile(), "target_platform": Hostile(),
                "findings": Hostile(), "metadata": Hostile(), "tensors": Hostile(),
            }
            report = pipeline.run_full_pipeline(model_paths=[str(model)])
            assert isinstance(report, dict)
        finally:
            pipeline.modelfmt.analyze = old_analyze

        board = pathlib.Path(td) / "board.kicad_sch"
        board.write_text("synthetic", encoding="utf-8")
        hardware = HostileHardware()
        hardware.path = str(board)
        report = pipeline.run_full_pipeline(hw_engine=hardware)
        assert isinstance(report, dict)
    print("PIPELINE PROVIDER BOUNDARY SMOKE: PASS")


if __name__ == "__main__":
    main()
