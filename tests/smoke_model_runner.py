"""Model test-runner policy smoke checks, without executing a model binary."""

import tempfile
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import HTTPException
from takeapart import server


def main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        model = root / "model.gguf"
        model.write_bytes(b"model")
        same_dir = root / "prompt.txt"
        same_dir.write_text("hello", encoding="utf-8")
        with tempfile.TemporaryDirectory() as outside_td:
            outside = Path(outside_td) / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            assert server._runner_input_path(str(model), str(same_dir)) == str(same_dir.resolve())
            try:
                server._runner_input_path(str(model), str(outside))
            except HTTPException as exc:
                assert exc.status_code == 403
            else:
                raise AssertionError("outside runner input was accepted")

            try:
                server._runner_executable([sys.executable])
            except HTTPException as exc:
                assert exc.status_code == 403
            else:
                raise AssertionError("arbitrary interpreter was accepted as model runner")

            for bad in ("--server", "--host=0.0.0.0", "--plugin", "--model-url=https://x"):
                try:
                    server._validate_runner_argv(["llama-cli.exe", bad])
                except HTTPException as exc:
                    assert exc.status_code == 403
                else:
                    raise AssertionError(f"dangerous runner option was accepted: {bad}")
            for bad in ("--hf-repo", "--mmproj", "--image", "--chat-template-file"):
                try:
                    server._validate_runner_argv(["llama-cli.exe", bad])
                except HTTPException as exc:
                    assert exc.status_code == 403
                else:
                    raise AssertionError(f"external model option was accepted: {bad}")
            for bad in (["ollama.exe", "pull", "demo"], ["ollama.exe", "serve"],
                        ["ollama.exe", "run", "demo"]):
                try:
                    server._validate_runner_argv(bad)
                except HTTPException as exc:
                    assert exc.status_code == 403
                else:
                    raise AssertionError(f"unsafe Ollama command was accepted: {bad}")
            public = server._runner_public_argv([str(model), "--model", str(model), "prompt secret"])
            assert public[0] == "model.gguf" and public[1:] == ["--model", "<arg>", "<arg>"]

            fake = root / "llama-cli.exe"
            fake.write_bytes(b"not executed")
            with patch.object(server, "_detect_runners", return_value={"llama_cli": str(fake)}):
                assert server._runner_executable([str(fake)]) == str(fake.resolve())
            fake_server = root / "llama-server.exe"
            fake_server.write_bytes(b"not executed")
            with patch.object(server, "_detect_runners", return_value={"llama_server": str(fake_server)}):
                try:
                    server._runner_executable([str(fake_server)])
                except HTTPException as exc:
                    assert exc.status_code == 403
                else:
                    raise AssertionError("server-style model runner was accepted")

            print("[1] runner cancellation owns only the registered process")

            class FakeProc:
                def __init__(self):
                    self.alive = True

                def poll(self):
                    return None if self.alive else 0

            token, cancel, done = server._model_runner_begin()
            proc = FakeProc()
            with server._MODEL_RUN_STATE_LOCK:
                server._MODEL_RUN_STATE["proc"] = proc
            done.set()
            with patch.object(server.lifecycle, "kill_tree",
                              side_effect=lambda p, **_: setattr(p, "alive", False)) as kill:
                stopped = server._model_runner_stop(wait=0.1)
            assert cancel.is_set() and kill.call_count == 1
            assert stopped["stopped"] and not stopped["alive"]
            server._model_runner_finish(token)

            token, cancel, done = server._model_runner_begin()
            proc = FakeProc()
            with server._MODEL_RUN_STATE_LOCK:
                server._MODEL_RUN_STATE["proc"] = proc
            done.set()
            with patch.object(server.lifecycle, "kill_tree",
                              side_effect=lambda p, **_: setattr(p, "alive", False)) as kill:
                closed = server.model_close()
            assert closed["closed"] and kill.call_count == 1
            server._model_runner_finish(token)

            token, cancel, _ = server._model_runner_begin()
            cancel.set()
            try:
                server._model_runner_cancelled(cancel)
            except HTTPException as exc:
                assert exc.status_code == 409
            else:
                raise AssertionError("cancelled runner was allowed past pre-spawn check")
            server._model_runner_finish(token)
    print("MODEL RUNNER POLICY SMOKE: PASS")


if __name__ == "__main__":
    main()
