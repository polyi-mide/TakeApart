"""Malformed assistant configuration must degrade to bounded defaults."""
import json
import tempfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart.agent import AgentManager, _config_bool, _config_float, _config_int


class Dummy:
    meta = None


def main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        cfg = root / "config.json"
        cfg.write_text(json.dumps({"agent": {
            "request_timeout": "not-a-number",
            "max_steps": {"unexpected": True},
            "temperature": "NaN",
            "confirm_writes": "false",
            "share_full_results": "false",
        }}), encoding="utf-8")
        mgr = AgentManager(root, cfg, Dummy(), Dummy(), {})
        masked = mgr.masked_config()
        assert masked["request_timeout"] == 120, masked
        assert masked["max_steps"] == 16, masked
        assert masked["confirm_writes"] is False, masked
        assert masked["share_full_results"] is False, masked
        loaded = mgr.load_config()
        assert loaded["max_steps"] == {"unexpected": True}
        # The loop-facing normalization remains bounded even when the file is
        # hand-edited or corrupted.  State rendering must never raise here.
        assert _config_int(loaded["max_steps"], 16, 1, 40) == 16
        assert _config_float(loaded["temperature"], 0.2, 0.0, 2.0) == 0.2
        assert _config_bool("true", False) is True
        assert _config_bool("false", True) is False
    print("AGENT CONFIG SMOKE: PASS")


if __name__ == "__main__":
    main()
