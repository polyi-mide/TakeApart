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
    print("POPUP TASK ISOLATION: PASS")


if __name__ == "__main__":
    main()
