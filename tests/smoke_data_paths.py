"""Runtime data-root regression checks.

This test never writes to the repository data directory.  It covers the three
supported modes: an explicit override, a portable bundle, and test mode.
"""

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart.runtime_paths import app_data_dir


def main():
    old_override = os.environ.get("TAKEAPART_DATA_DIR")
    old_test = os.environ.get("TAKEAPART_TEST")
    try:
        with tempfile.TemporaryDirectory(prefix="takeapart-data-paths-") as tmp:
            base = Path(tmp) / "bundle"
            (base / "data").mkdir(parents=True)
            (base / "data" / "build.json").write_text(
                json.dumps({"portable": True}), encoding="utf-8"
            )

            os.environ.pop("TAKEAPART_DATA_DIR", None)
            os.environ.pop("TAKEAPART_TEST", None)
            assert app_data_dir(base) == (base / "data").resolve()

            override = Path(tmp) / "managed-state"
            os.environ["TAKEAPART_DATA_DIR"] = str(override)
            assert app_data_dir(base) == override.resolve()

            os.environ.pop("TAKEAPART_DATA_DIR", None)
            os.environ["TAKEAPART_TEST"] = "1"
            assert app_data_dir(base) == (base / "data").resolve()

            os.environ.pop("TAKEAPART_TEST", None)
        print("DATA PATHS SMOKE: PASS")
    finally:
        if old_override is None:
            os.environ.pop("TAKEAPART_DATA_DIR", None)
        else:
            os.environ["TAKEAPART_DATA_DIR"] = old_override
        if old_test is None:
            os.environ.pop("TAKEAPART_TEST", None)
        else:
            os.environ["TAKEAPART_TEST"] = old_test


if __name__ == "__main__":
    main()
