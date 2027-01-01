"""Regression tests for graded error responses, correlation IDs, and
Session -> Workspace -> Task hierarchy / session-scoped caching.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart import errors, server, session_state


def _fake_request(path: str = "/api/test") -> Request:
    return Request({
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": [],
        "query_string": b"",
        "scheme": "http",
        "server": ("127.0.0.1", 8721),
    })


def test_graded_errors_and_redaction():
    with tempfile.TemporaryDirectory(prefix="ta_err_log_") as td:
        old_log = errors._LOG_FILE
        errors.configure_log_dir(Path(td))
        try:
            raw_path_err = r"解析失败: C:\Users\alice\Desktop\secret\fw.bin --token=abc123"
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("TAKEAPART_DEBUG_ERRORS", None)
                payload, cid = errors.build_error_payload(400, raw_path_err, path="/api/fw/scan")
                assert cid.startswith("err-") and payload["correlation_id"] == cid
                assert payload["error_code"] == "TA_ERR_INVALID_REQUEST"
                assert "alice" not in payload["detail"] and "abc123" not in payload["detail"], payload
                assert "fw.bin" in payload["detail"], payload
                assert "diagnostic" not in payload

                # Traceback and raw 500 exception must never leak in non-debug mode.
                tb_raw = "Traceback (most recent call last):\n  File \"C:\\secret\\a.py\", line 1\nRuntimeError: boom"
                p500, cid500 = errors.build_error_payload(500, tb_raw, path="/api/internal")
                assert p500["error_code"] == "TA_ERR_INTERNAL"
                assert "Traceback" not in p500["detail"] and "secret" not in p500["detail"]

                # Subprocess command lines are stripped to exit code only.
                cmd_raw = "Command '['C:\\tools\\gdb.exe', '--secret']' returned non-zero exit status 2"
                pcmd, _ = errors.build_error_payload(500, cmd_raw, path="/api/debug/load")
                assert "gdb.exe" not in pcmd["detail"] and "2" in pcmd["detail"], pcmd

                # Local log must record correlation ID and raw detail for diagnostics.
                log_text = (Path(td) / "logs" / "errors.log").read_text(encoding="utf-8")
                assert cid in log_text and "alice" in log_text
                assert cid500 in log_text

            # Debug mode explicitly reveals full detail.
            with patch.dict(os.environ, {"TAKEAPART_DEBUG_ERRORS": "1"}):
                p_dbg, _ = errors.build_error_payload(400, raw_path_err, path="/api/fw/scan")
                assert "alice" in p_dbg["detail"]

            # FastAPI exception handlers return JSON + X-TakeApart-Correlation-Id header.
            resp_404 = asyncio.run(server._http_exception_handler(
                _fake_request("/api/missing"),
                HTTPException(status_code=404, detail=r"文件不存在: C:\Users\bob\x.bin"),
            ))
            assert resp_404.status_code == 404
            cid_hdr = resp_404.headers.get("X-TakeApart-Correlation-Id")
            assert cid_hdr and cid_hdr.startswith("err-")
            import json
            body_404 = json.loads(resp_404.body.decode("utf-8"))
            assert body_404["correlation_id"] == cid_hdr
            assert body_404["error_code"] == "TA_ERR_NOT_FOUND"
            assert "bob" not in body_404["detail"]

            resp_500 = asyncio.run(server._unhandled_exception_handler(
                _fake_request("/api/boom"),
                RuntimeError(r"OSError: [WinError 5] C:\Users\bob\secret.key"),
            ))
            assert resp_500.status_code == 500
            body_500 = json.loads(resp_500.body.decode("utf-8"))
            assert body_500["error_code"] == "TA_ERR_INTERNAL"
            assert "bob" not in body_500["detail"] and "secret.key" not in body_500["detail"]
        finally:
            errors._LOG_FILE = old_log


def test_session_workspace_task_hierarchy():
    session_state.registry.clear()
    with tempfile.TemporaryDirectory(prefix="ta_sess_") as td:
        f_a = Path(td) / "a.bin"
        f_b = Path(td) / "b.bin"
        f_a.write_bytes(b"aaaa")
        f_b.write_bytes(b"bbbbbbbb")

        # Scoped cache keys separate sessions AND file fingerprints.
        k_main = session_state.scoped_cache_key(str(f_a), session_id="main")
        k_pop = session_state.scoped_cache_key(str(f_a), session_id="popup-model-1")
        assert k_main != k_pop and k_main[0] == "main" and k_pop[0] == "popup-model-1"

        # Task lifecycle updates Session -> Workspace -> Task hierarchy.
        t_tok = session_state.bind_request_context("popup-model-1", "owner")
        try:
            tid = session_state.registry.begin_task(
                "model", "model_strings", popup_task="00000000-0000-0000-0000-000000000001",
                target_path=str(f_a),
            )
            snap_running = session_state.registry.snapshot()
            sess_row = next(s for s in snap_running["sessions"] if s["session_id"] == "popup-model-1")
            assert sess_row["role"] == "owner"
            assert len(sess_row["workspaces"]["model"]["active_tasks"]) == 1
            session_state.registry.finish_task(tid, "succeeded")
            snap_done = session_state.registry.snapshot()
            sess_row2 = next(s for s in snap_done["sessions"] if s["session_id"] == "popup-model-1")
            assert not sess_row2["workspaces"]["model"]["active_tasks"]
        finally:
            session_state.reset_request_context(t_tok)

        # /api/tasks exposes sessions and popup_leases without breaking legacy keys.
        tasks_payload = server.tasks()
        assert isinstance(tasks_payload.get("tasks"), list)
        assert isinstance(tasks_payload.get("sessions"), list)
        assert isinstance(tasks_payload.get("popup_leases"), list)
    session_state.registry.clear()


def main():
    test_graded_errors_and_redaction()
    test_session_workspace_task_hierarchy()
    print("ERROR AND SESSION SMOKE: PASS")


if __name__ == "__main__":
    main()
