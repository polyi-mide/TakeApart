"""Regression tests for closing the native assistant/model popup.

The pywebview ``closed`` event is delivered off the WinForms UI thread.  A
synchronous ``Control.Invoke`` from that callback can wait forever while the
window is already tearing down.  These tests use a small WinForms-shaped fake
to make sure popup cleanup only queues UI work and returns promptly.
"""

import sys
import threading
import time
import types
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
        self.webview = None

    def Invoke(self, _callback):
        self.invoke_called = True
        # This represents the WinForms/UI thread waiting on a closing window.
        time.sleep(3.0)

    def BeginInvoke(self, callback):
        self.begin_called = True
        # The real WinForms method only queues this callback.  Execute it on a
        # short-lived worker here so disposal itself is still covered.
        threading.Thread(target=callback, daemon=True).start()


class _FakeWindow:
    def __init__(self):
        self.native = _FakeNative()
        self.destroy_called = False
        self.events = types.SimpleNamespace(loaded=_Signal(), closed=_Signal())

    def destroy(self):
        self.destroy_called = True
        # pywebview's destroy uses a synchronous native Invoke.  If our
        # production code calls it directly from the closing event, this
        # sleep makes the regression obvious.
        time.sleep(3.0)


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
    # desktop.py imports pythonnet's System only on Windows with pywebview.
    # Supply the tiny Action adapter so this test also runs in the bundled
    # Python smoke environment without WebView2 installed.
    old_system = sys.modules.get("System")
    old_webview = sys.modules.get("webview")
    system = types.ModuleType("System")
    system.Action = lambda fn: fn
    sys.modules["System"] = system
    fake_webview = types.ModuleType("webview")
    fake_webview.create_window = lambda *args, **kwargs: _FakeWindow()
    sys.modules["webview"] = fake_webview
    try:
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
        print("DESKTOP POPUP CLOSE SMOKE: PASS x5")
    finally:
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
