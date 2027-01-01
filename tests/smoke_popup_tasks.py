"""Popup stop is scoped to a single admitted request, including late delivery."""
import asyncio
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from takeapart import server


async def check_watchdog():
    # Exercise the actual lifespan timer, without touching user files or services.
    with (patch.object(server.lifecycle, "cleanup_stale_temp"),
          patch.object(server, "_prune_drops"), patch.object(server, "shutdown_all"),
          patch.object(server.mcp, "servers", {}),
          patch.object(server.popup_tasks, "TTL", 0.1)):
        async with server.lifespan(server.app):
            task = server.popup_reserve()["popup_task"]
            token, cancel, _ = server._model_runner_begin(task)
            try:
                assert await asyncio.to_thread(cancel.wait, 10), "orphan runner was not cancelled"
            finally:
                server._model_runner_finish(token)


def check_race():
    # Start and close on independent threads. Either admission fails or the
    # registered worker must observe cancellation before both requests return.
    with ThreadPoolExecutor(max_workers=2) as pool:
        for _ in range(100):
            req = server.PopupStopReq(**server.popup_reserve())
            start = pool.submit(server._model_runner_begin, req.popup_task)
            stop = pool.submit(server.popup_stop, req)
            try:
                token, cancel, _ = start.result(timeout=3)
            except HTTPException as exc:
                assert exc.status_code == 409
            else:
                try:
                    assert cancel.wait(3)
                finally:
                    server._model_runner_finish(token)
            stop.result(timeout=3)


def main():
    agent = server.agent
    def reserve():
        return server.PopupStopReq(**server.popup_reserve())

    old = reserve()
    server.popup_stop(old)
    assert not server.popup_heartbeat(old)["active"]
    for start in (lambda: server.agent_chat(server.AgentChatReq(text="test", popup_task=old.popup_task)),
                  lambda: server.model_run(server.ModelRunReq(path="x", popup_task=old.popup_task))):
        try:
            start()
        except HTTPException as exc:
            assert exc.status_code in (400, 409) and "小窗" in exc.detail
        else:
            raise AssertionError("cancelled task was admitted")
    assert not server._MODEL_RUN_LOCK.locked()
    current = reserve()
    with patch.object(agent, "_start_chat", side_effect=RuntimeError("startup failed")):
        try:
            agent.chat("test", popup_task=current.popup_task)
        except RuntimeError as exc:
            assert str(exc) == "startup failed"
        else:
            raise AssertionError("startup failure missing")
    assert not agent.running and agent._popup_task is None

    for owned in (False, True):
        current = reserve()
        task = current.popup_task if owned else None
        with patch.object(agent, "_start_chat", return_value={"started": True}):
            server.agent_chat(server.AgentChatReq(text="test", popup_task=task))
        assert not server.popup_stop(old)["stopping"] and not agent.abort.is_set()
        assert server.popup_stop(current)["stopping"] == bool(task)
        assert agent.abort.is_set() == bool(task)
        with patch.object(agent, "load_config", side_effect=RuntimeError("config")), patch.object(agent, "_event"):
            agent._run()
        assert not agent.running and agent._popup_task is None

    for owned in (False, True):
        current = reserve()
        task = current.popup_task if owned else None
        def run(req, *, token, cancel):
            assert req.popup_task == task
            server.popup_stop(old)
            assert not cancel.is_set()
            server._MODEL_RUN_STATE["done"].set()
            server.popup_stop(current)
            assert cancel.is_set() == bool(task)

        with patch.object(server, "_model_run_impl", side_effect=run), \
                patch.object(server, "_model_close_impl") as close:
            server.model_run(server.ModelRunReq(path="sample.gguf", popup_task=task))
            close.assert_not_called()
        assert server._MODEL_RUN_STATE["popup_task"] is None
    # Force real lease expiry without sleeping. Main tasks have no lease.
    clock = server.popup_tasks
    with patch.object(clock, "time") as timer:
        timer.monotonic.return_value = 1000
        chat, model = reserve(), reserve()
        with patch.object(agent, "_start_chat", return_value={"started": True}):
            agent.chat("test", popup_task=chat.popup_task)
        token, cancel, _ = server._model_runner_begin(model.popup_task)
        try:
            assert not clock.claim(chat.popup_task)
            timer.monotonic.return_value += clock.TTL - 1
            assert server.popup_heartbeat(chat)["active"]
            timer.monotonic.return_value += 2
            server._expire_popup_tasks()
            assert cancel.is_set() and not agent.abort.is_set()
            assert not server.popup_heartbeat(model)["active"]
            timer.monotonic.return_value += clock.TTL
            server._expire_popup_tasks()
            assert agent.abort.is_set()
        finally:
            server._model_runner_finish(token)
            with patch.object(agent, "load_config", return_value={}), patch.object(agent, "_event"):
                agent._run()
        assert not clock._leases
    check_race()
    asyncio.run(check_watchdog())

    # --- P0: agent quick_overview popup lease + close cancellation ---
    import tempfile
    import threading
    from takeapart import session_state

    quick_entered = threading.Event()
    quick_continue = threading.Event()

    def slow_recon(_args):
        quick_entered.set()
        quick_continue.wait(timeout=5.0)
        return {"candidate_functions": []}

    q_lease = reserve()
    with patch.object(agent.static, "meta", {"path": "sample.bin", "format": "ELF64", "arch": "x86-64"}), \
            patch.object(agent, "tool_recon", side_effect=slow_recon):
        err_holder = []

        def run_quick():
            try:
                server.agent_quick(server.AgentQuickReq(popup_task=q_lease.popup_task))
            except HTTPException as exc:
                err_holder.append(exc)

        t = threading.Thread(target=run_quick, daemon=True)
        t.start()
        assert quick_entered.wait(timeout=3.0), "quick_overview did not start"
        # An unrelated popup stop must NOT cancel our quick_overview.
        assert not server.popup_stop(old)["cancelled"]
        assert not agent.abort.is_set()
        # Closing the owner popup cancels quick_overview.
        stop_res = server.popup_stop(q_lease)
        assert stop_res["stopping"] and stop_res["cancelled"], stop_res
        quick_continue.set()
        t.join(timeout=3.0)
        assert not t.is_alive()
        assert err_holder and err_holder[0].status_code == 409, err_holder
        assert not agent.running and agent._popup_task is None
        assert not server.popup_tasks.active_leases()

    # --- P0: model popup strings scan / open / selftest / edit cancellation & isolation ---
    with tempfile.TemporaryDirectory(prefix="ta_popup_mdl_") as td:
        sample = Path(td) / "dummy.bin"
        sample.write_bytes(b"ABCDhello_world_string\x00" * 4000)

        # Closing during model/strings scan aborts cooperatively via lease cancel event.
        scan_entered = threading.Event()
        scan_release = threading.Event()
        orig_extract = server.modelfmt.extract_strings

        def slow_extract(path, max_bytes=8 * 1024 * 1024, limit=3000, *, cancel=None):
            scan_entered.set()
            scan_release.wait(timeout=5.0)
            return orig_extract(path, max_bytes, limit, cancel=cancel)

        m_lease = reserve()
        scan_err = []
        with patch.object(server.modelfmt, "extract_strings", side_effect=slow_extract):
            def run_scan():
                try:
                    server.model_strings(path=str(sample), popup_task=m_lease.popup_task)
                except HTTPException as exc:
                    scan_err.append(exc)

            t = threading.Thread(target=run_scan, daemon=True)
            t.start()
            assert scan_entered.wait(timeout=3.0), "model_strings did not enter"
            assert not server.popup_stop(old)["cancelled"]
            assert server.popup_stop(m_lease)["cancelled"]
            scan_release.set()
            t.join(timeout=3.0)
            assert scan_err and scan_err[0].status_code == 409, scan_err
            assert not server.popup_tasks.active_leases()

        # Model popup open cancelled mid-flight must not overwrite main window model state.
        sentinel_model = {"path": "main_window.gguf", "format": "gguf"}
        agent._model_data = sentinel_model
        open_lease = reserve()
        server.popup_stop(open_lease)
        try:
            server.model_open(server.ModelOpenReq(path=str(sample), popup_task=open_lease.popup_task))
        except HTTPException as exc:
            assert exc.status_code == 409 and "小窗" in exc.detail
        else:
            raise AssertionError("cancelled model_open lease was admitted")
        assert agent._model_data is sentinel_model

        # Valid model popup open must NOT stomp on main window's existing agent._model_data.
        ok_lease = reserve()
        res_open = server.model_open(server.ModelOpenReq(path=str(sample), popup_task=ok_lease.popup_task))
        assert res_open["name"] == "dummy.bin"
        assert agent._model_data is sentinel_model
        assert not server.popup_tasks.active_leases()
        agent._model_data = None

        # Observer role cannot reserve or claim owner tasks.
        obs_tokens = session_state.bind_request_context("popup-agent-obs", "observer")
        try:
            for fn in (
                lambda: server.popup_reserve(server.PopupReserveReq(role="observer")),
                lambda: server.agent_quick(server.AgentQuickReq()),
                lambda: server.model_open(server.ModelOpenReq(path=str(sample))),
                lambda: server.ui_context_set(server.UiContextReq(ws="static")),
            ):
                try:
                    fn()
                except HTTPException as exc:
                    assert exc.status_code == 403 and "观察者" in exc.detail, exc.detail
                else:
                    raise AssertionError("observer role was allowed to mutate/launch owner task")
        finally:
            session_state.reset_request_context(obs_tokens)

        # Short-lived single-use popup launch ticket keeps paths out of URLs.
        created = server.popup_launch_create(server.PopupLaunchReq(kind="model", path=str(sample)))
        lid = created["launch_id"]
        consumed = server.popup_launch_consume(lid)
        assert consumed["kind"] == "model" and consumed["path"] == str(sample)
        try:
            server.popup_launch_consume(lid)
        except HTTPException as exc:
            assert exc.status_code == 404
        else:
            raise AssertionError("launch ticket was reusable")

    print("POPUP TASK ISOLATION: PASS")


if __name__ == "__main__":
    main()
