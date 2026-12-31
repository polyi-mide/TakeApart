"""Malformed model runner configuration must remain bounded and harmless."""
import json
import os
import tempfile
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    with tempfile.TemporaryDirectory() as td:
        data = Path(td)
        os.environ["TAKEAPART_DATA_DIR"] = str(data)
        # Import after TAKEAPART_DATA_DIR so MODEL_TEST_PATH is isolated.
        from takeapart import server

        server.MODEL_TEST_PATH.write_text(json.dumps({
            "enabled": "yes",
            "command": "  " + ("x" * 10000) + "  ",
            "threads": True,
            "ctx": -999,
            "max_tokens": {"bad": True},
            "timeout": "infinite",
        }), encoding="utf-8")
        cfg = server._load_model_test()
        assert cfg["enabled"] is False, cfg
        assert len(cfg["command"]) == 4000, cfg
        assert cfg["threads"] == 4, cfg
        assert cfg["ctx"] == 64, cfg
        assert cfg["max_tokens"] == 64, cfg
        assert cfg["timeout"] == 120, cfg

        server.MODEL_TEST_PATH.write_text(json.dumps({
            "enabled": True,
            "command": " llama-cli --model {model} ",
            "threads": 999,
            "ctx": 1,
            "max_tokens": 0,
            "timeout": 9999,
        }), encoding="utf-8")
        cfg = server._load_model_test()
        assert cfg == {
            "enabled": True,
            "command": "llama-cli --model {model}",
            "threads": 64,
            "ctx": 64,
            "max_tokens": 1,
            "timeout": 600,
        }, cfg

        # The optional self-test reference uses the same canonical file
        # boundary as the primary model path.  Quoted paths are accepted and a
        # missing reference is rejected before the parser is called.
        src = data / "model.bin"
        ref = data / "reference.bin"
        src.write_bytes(b"TA-model")
        ref.write_bytes(b"TA-reference")
        result = server.model_selftest(server.ModelSelfTestReq(
            path=f'"{src}"', ref=f'"{ref}"'))
        assert isinstance(result, dict) and "checks" in result, result
        try:
            server.model_selftest(server.ModelSelfTestReq(
                path=str(src), ref=str(data / "missing.bin")))
        except server.HTTPException as exc:
            assert exc.status_code == 404, exc
        else:
            raise AssertionError("missing self-test reference was accepted")
    print("MODEL CONFIG SMOKE: PASS")


if __name__ == "__main__":
    main()
