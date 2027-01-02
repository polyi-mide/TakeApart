"""Coverage-guided Atheris (libFuzzer) fuzzing harness for TakeApart parsers (Linux / WSL2).

Usage on Linux / WSL2 CI:
    pip install atheris
    python -B tests/fuzz_atheris.py -atheris_runs=50000 -max_len=65536
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests import fuzz_parsers

_TARGETS = sorted(fuzz_parsers.SEEDS.keys())


def main() -> int:
    try:
        import atheris  # type: ignore
    except ImportError:
        print("Atheris is only supported on Linux/macOS (pip install atheris); falling back to structure-aware fuzzer.")
        return fuzz_parsers.main(["--iters", "100"])

    tmpdir = Path(tempfile.mkdtemp(prefix="takeapart_atheris_"))

    def TestOneInput(data: bytes):
        if len(data) < 2:
            return
        target = _TARGETS[data[0] % len(_TARGETS)]
        payload = data[1:]
        try:
            fuzz_parsers._run_target(target, payload, tmpdir)
        except fuzz_parsers.ALLOWED_REJECTIONS:
            return
        except Exception as exc:
            if target == "svd" and ("ParseError" in type(exc).__name__ or "ExpatError" in type(exc).__name__):
                return
            raise

    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
