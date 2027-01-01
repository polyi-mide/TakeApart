"""Regression tests for closing the native assistant/model popup.

The pywebview ``closed`` event is delivered off the WinForms UI thread.  A
synchronous ``Control.Invoke`` from that callback can wait forever while the
window is already tearing down.  These tests use a small WinForms-shaped fake
to make sure popup cleanup only queues UI work and returns promptly.
"""

import sys
import threading
import tempfile
import time
import types
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart import desktop


class _FakeNative:
    InvokeRequired = True
    IsDisposed = False

    def __init__(self):
        self.invoke_called = False
        self.begin_called = False
        self.begin_count = 0
        self.webview = None

    def Invoke(self, _callback):
        self.invoke_called = True
        # This represents the WinForms/UI thread waiting on a closing window.
        time.sleep(3.0)

    def BeginInvoke(self, callback):
        self.begin_called = True
        self.begin_count += 1
        # The real WinForms method only queues this callback.  Execute it on a
        # short-lived worker here so disposal itself is still covered.
        threading.Thread(target=callback, daemon=True).start()


class _FakeWindow:
    def __init__(self):
        self.native = _FakeNative()
        self.destroy_called = False
        self.events = types.SimpleNamespace(loaded=_Signal(), closed=_Signal())

    def restore(self):
        pass

    def show(self):
        pass

    def load_url(self, _url):
        pass

    def destroy(self):
        self.destroy_called = True
        # pywebview's destroy uses a synchronous native Invoke.  If our
        # production code calls it directly from the closing event, this
        # sleep makes the regression obvious.
        time.sleep(3.0)


class _UnhashableWindow:
    __hash__ = None


class _Signal:
    def __init__(self):
        self.handlers = []

    def __iadd__(self, handler):
        self.handlers.append(handler)
        return self

    def fire(self):
        for handler in tuple(self.handlers):
            handler()


def main():
    # Theme persistence must be shared with the native window background and
    # survive geometry writes without accepting arbitrary values.
    old_window_cfg = desktop._WINDOW_CFG
    old_work_area = desktop._work_area
    with tempfile.TemporaryDirectory(prefix="takeapart_window_cfg_") as td:
        desktop._WINDOW_CFG = Path(td) / "window.json"
        desktop._work_area = lambda: None
        assert desktop._window_theme() == "light"
        theme_api = desktop.DesktopApi("http://127.0.0.1:1", "test", set())
        assert theme_api.set_theme("dark")["ok"]
        assert desktop._window_theme() == "dark"
        assert desktop._window_background_color() == "#111215"
        assert not theme_api.set_theme("neon")["ok"]
        assert desktop._window_theme() == "dark"
        desktop._save_window_geometry(types.SimpleNamespace(width=1200, height=760, x=10, y=20))
        state = json.loads(desktop._WINDOW_CFG.read_text(encoding="utf-8"))
        assert state["theme"] == "dark" and state["width"] == 1200
    desktop._WINDOW_CFG = old_window_cfg
    desktop._work_area = old_work_area

    # desktop.py imports pythonnet's System only on Windows with pywebview.
    # Supply the tiny Action adapter so this test also runs in the bundled
    # Python smoke environment without WebView2 installed.
    old_system = sys.modules.get("System")
    old_webview = sys.modules.get("webview")
    old_creation_token = desktop.lifecycle.process_creation_token
    old_process_name = desktop.lifecycle.process_name
    old_alive = desktop.lifecycle.is_pid_alive
    old_kill_tree = desktop.lifecycle.kill_pid_tree
    system = types.ModuleType("System")
    system.Action = lambda fn: fn
    sys.modules["System"] = system
    created_urls = []
    fake_webview = types.ModuleType("webview")
    def _fake_create_window(*args, **kwargs):
        if len(args) >= 2:
            created_urls.append(str(args[1]))
        return _FakeWindow()
    fake_webview.create_window = _fake_create_window
    sys.modules["webview"] = fake_webview
    try:
        # PID cleanup must reject a recycled PID whose creation token differs.
        cleanup_calls = []
        desktop.lifecycle.process_creation_token = lambda pid: {
            1234: "new-token", 5678: "child-token"
        }.get(int(pid))
        desktop.lifecycle.process_name = lambda pid: "msedgewebview2.exe"
        desktop.lifecycle.is_pid_alive = lambda pid: True
        desktop.lifecycle.kill_pid_tree = lambda pid, timeout=2.5: cleanup_calls.append(pid)
        desktop._cleanup_webview_remnants({1234: "old-token", 5678: "child-token", 9012: None})
        assert cleanup_calls == [5678], "recycled or unidentified BrowserProcessId must not be terminated"

        pid_map = {}
        for pid in range(3000, 3300):
            native = types.SimpleNamespace(
                InvokeRequired=False,
                IsDisposed=False,
                webview=types.SimpleNamespace(
                    CoreWebView2=types.SimpleNamespace(BrowserProcessId=pid)
                ),
            )
            desktop._capture_webview_pid(types.SimpleNamespace(native=native), pid_map)
        assert len(pid_map) == 256 and 3000 not in pid_map and 3299 in pid_map, \
            "BrowserProcessId identity map must remain bounded"

        for _ in range(5):
            win = _FakeWindow()
            started = time.monotonic()
            desktop._capture_webview_pid(win, set())
            desktop._dispose_webview_window(win, set())
            elapsed = time.monotonic() - started
            assert elapsed < 0.5, f"popup close cleanup blocked for {elapsed:.3f}s"
            assert win.native.begin_called
            assert not win.native.invoke_called

            # The same bound callback used by DesktopApi after a child window
            # closes must also be safe when executed on its event thread.
            callback_started = time.monotonic()
            thread = threading.Thread(
                target=desktop._dispose_webview_window, args=(win, set()), daemon=True
            )
            thread.start()
            thread.join(0.5)
            assert not thread.is_alive(), "closed callback did not return promptly"
            assert time.monotonic() - callback_started < 0.5

            api = desktop.DesktopApi("http://127.0.0.1:1", "test", set())
            child = _FakeWindow()
            api._children["agent"] = child
            started = time.monotonic()
            api.close_children()
            assert time.monotonic() - started < 0.5, "main close callback blocked on child.destroy"
            assert not child.native.invoke_called

            # Exercise the actual DesktopApi child.closed handler, rather
            # than only calling the cleanup function directly.
            api = desktop.DesktopApi("http://127.0.0.1:1", "test", set())
            assert api.open_popup("agent")["ok"]
            child = api._children["agent"]
            thread = threading.Thread(target=child.events.closed.fire, daemon=True)
            thread.start()
            thread.join(0.5)
            assert not thread.is_alive(), "assistant closed handler blocked"
            assert "agent" not in api._children
            child.events.closed.fire()
            assert child.native.begin_count == 1, "duplicate closed event scheduled duplicate disposal"

            # A close notification can race a second open request.  A child
            # already claimed as closing must never be restored or reused.
            api = desktop.DesktopApi("http://127.0.0.1:1", "test", set())
            assert api.open_popup("agent")["ok"]
            closing = api._children["agent"]
            assert api._claim_closed(closing)
            reopened = api.open_popup("agent")
            assert reopened["ok"] and not reopened["reused"]
            assert api._children["agent"] is not closing

            # Concurrent open requests are serialized to one native child.
            api = desktop.DesktopApi("http://127.0.0.1:1", "test", set())
            results = []
            threads = [threading.Thread(target=lambda: results.append(api.open_popup("model")))
                       for _ in range(8)]
            for worker in threads:
                worker.start()
            for worker in threads:
                worker.join(0.5)
            assert len(results) == 8 and sum(1 for row in results if not row["reused"]) == 1
            assert len(api._children) == 1

            # Backends with an unhashable wrapper use the bounded id fallback.
            # It must suppress duplicate events without retaining every old id.
            fallback_api = desktop.DesktopApi("http://127.0.0.1:1", "test", set())
            first = _UnhashableWindow()
            assert fallback_api._claim_closed(first)
            assert not fallback_api._claim_closed(first)
            fallback_windows = [_UnhashableWindow() for _ in range(300)]
            for item in fallback_windows:
                fallback_api._claim_closed(item)
            assert len(fallback_api._closed_ids) <= 256

        # P1: Desktop model popup must use a short-lived launch ticket instead
        # of placing raw local absolute paths into the popup URL.
        created_urls.clear()
        sec_api = desktop.DesktopApi("http://127.0.0.1:1", "test", set())
        secret_path = r"C:\Users\alice\private\secret_model.gguf"
        assert sec_api.open_popup("model", secret_path)["ok"]
        assert created_urls, "expected popup URL to be created"
        assert "launch=" in created_urls[-1], created_urls[-1]
        assert "path=" not in created_urls[-1] and "alice" not in created_urls[-1], created_urls[-1]
        print("DESKTOP POPUP CLOSE SMOKE: PASS x5")
    finally:
        desktop.lifecycle.process_creation_token = old_creation_token
        desktop.lifecycle.process_name = old_process_name
        desktop.lifecycle.is_pid_alive = old_alive
        desktop.lifecycle.kill_pid_tree = old_kill_tree
        if old_system is None:
            sys.modules.pop("System", None)
        else:
            sys.modules["System"] = old_system
        if old_webview is None:
            sys.modules.pop("webview", None)
        else:
            sys.modules["webview"] = old_webview


if __name__ == "__main__":
    main()
