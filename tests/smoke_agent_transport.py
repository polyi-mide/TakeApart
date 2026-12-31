"""Bounded model transport and cooperative stop regression checks."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.agent import AgentManager, ModelHTTPError, _is_local_base, _post_json_interruptible


class Handler(BaseHTTPRequestHandler):
    delay = 0.0
    status = 200

    def do_POST(self):  # noqa: N802
        # Consume the request body before replying. Leaving bytes unread can
        # make Windows close the loopback socket with WSAECONNABORTED.
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length:
            self.rfile.read(length)
        if self.delay:
            time.sleep(self.delay)
        body = (json.dumps({"choices": [{"message": {"content": "pong"}}]})
                if self.status == 200 else json.dumps({"error": {"message": "mock failure"}})).encode()
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        if self.status == 429:
            self.send_header("Retry-After", "7")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            # A client timeout intentionally closes the socket while the
            # delayed response is being written.
            pass

    def log_message(self, *_args):
        pass


def main():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    # Give the Windows accept loop a scheduling turn before the first request.
    time.sleep(0.05)
    url = f"http://127.0.0.1:{srv.server_port}/v1/chat/completions"
    def post(timeout=5):
        # Windows can transiently abort a loopback socket while the test HTTP
        # server is handing the previous short-lived connection back. Retry
        # only that transport setup race, never an HTTP response assertion.
        for attempt in range(3):
            try:
                return _post_json_interruptible(
                    url, {"model": "test"}, {"Content-Type": "application/json"}, timeout)
            except (ConnectionAbortedError, ConnectionResetError, ConnectionRefusedError):
                if attempt == 2:
                    raise
                time.sleep(0.05)
    try:
        print("[pre] provider error detail redaction")
        err = ModelHTTPError(401, '{"api_key":"provider-secret", "message":"bad key"}')
        assert "provider-secret" not in err.detail
        assert "[REDACTED]" in err.detail
        class DummyAgent:
            abort = threading.Event()

            def _wire_messages(self, **_kwargs):
                return []

            def _model_tool_specs(self):
                return []

        with patch("takeapart.agent._post_json_interruptible", return_value={
                "error": {"api_key": "provider-secret", "authorization": "Bearer token-secret"}}):
            try:
                AgentManager._complete_openai(DummyAgent(), {
                    "base_url": "http://127.0.0.1:11434/v1", "model": "test"})
            except RuntimeError as exc:
                text = str(exc)
                assert "provider-secret" not in text and "token-secret" not in text
                assert "[REDACTED]" in text
            else:
                raise AssertionError("empty provider response was accepted")
        print("[0] SSRF destination policy")
        assert _is_local_base("http://127.0.0.1:11434/v1")
        assert _is_local_base("http://[::1]:11434/v1")
        assert not _is_local_base("http://127.0.0.1.evil.test/v1")
        assert not _is_local_base("https://127.0.0.1.example/v1")
        for bad in ("http://169.254.169.254/latest/meta-data", "http://10.0.0.1/", "http://127.0.0.1.evil.test/"):
            try:
                _post_json_interruptible(bad, {}, {}, 1)
            except RuntimeError as exc:
                assert "网络策略" in str(exc) or "解析" in str(exc), (bad, exc)
            else:
                raise AssertionError(f"private/metadata endpoint was accepted: {bad}")
        print("    private, metadata, and deceptive local hosts rejected")
        out = post()
        assert out["choices"][0]["message"]["content"] == "pong"
        Handler.status = 401
        try:
            post()
        except ModelHTTPError as exc:
            assert exc.status == 401
        else:
            raise AssertionError("HTTP status was not preserved")
        Handler.status = 429
        try:
            post()
        except ModelHTTPError as exc:
            assert exc.status == 429 and exc.retry_after == 7
        else:
            raise AssertionError("Retry-After was not preserved")
        Handler.status = 200
        Handler.delay = 2.0
        started = time.monotonic()
        try:
            _post_json_interruptible(url, {"model": "test"}, {"Content-Type": "application/json"}, 1)
        except (TimeoutError, RuntimeError):
            pass
        else:
            raise AssertionError("slow response was not bounded")
        assert time.monotonic() - started < 2.5
        # A sub-second caller deadline must not be rounded up to the old
        # one-second floor.  This catches slow local providers that otherwise
        # made a configured 150 ms timeout wait for the full response.
        started = time.monotonic()
        try:
            _post_json_interruptible(url, {"model": "test"},
                                     {"Content-Type": "application/json"}, 0.15)
        except (TimeoutError, RuntimeError, OSError):
            pass
        else:
            raise AssertionError("150 ms response deadline was not enforced")
        assert time.monotonic() - started < 0.8
        print("AGENT TRANSPORT SMOKE: PASS")
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    main()
