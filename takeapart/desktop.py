"""TakeApart 桌面版入口：原生窗口（WebView2）承载界面，后台起本地服务。"""

import ctypes
from collections import deque
import json
import os
import socket
import sys
import threading
import time
import traceback
import urllib.request
import weakref
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import uvicorn

from takeapart import lifecycle, session_auth
from takeapart.runtime_paths import app_data_dir

APP_TITLE = "TakeApart · 逆向工作台"
_SINGLE_MUTEX = "Local\\TakeApart.Desktop.SingleInstance"
_APP_DATA = app_data_dir(ROOT)
_WINDOW_CFG = _APP_DATA / "window.json"
_WINDOW_CFG_LOCK = threading.Lock()
_mutex_handle = None
_log_file = None


def _log_path():
    d = _APP_DATA
    d.mkdir(parents=True, exist_ok=True)
    return d / "desktop.log"


def _ensure_streams():
    # pythonw 下 stdout/stderr 为 None，统一落到日志文件
    global _log_file
    if sys.stdout is None or sys.stderr is None:
        _log_file = open(_log_path(), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stdout or _log_file
        sys.stderr = sys.stderr or _log_file


def _flush_and_release_handles():
    global _mutex_handle, _log_file
    for stream in (sys.stdout, sys.stderr, _log_file):
        if stream is not None:
            try:
                stream.flush()
            except Exception:
                pass
    if _mutex_handle:
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle(_mutex_handle)
        except Exception:
            pass
        _mutex_handle = None


def _msgbox(text, error=False):
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, "TakeApart", 0x10 if error else 0x40)
    except Exception:
        print(text)


def pick_port(preferred=8721):
    for port in range(preferred, preferred + 30):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("找不到可用端口")


def wait_ready(base, token, timeout=20):
    t0 = time.monotonic()
    health = base.rstrip("/") + "/api/health"
    while time.monotonic() - t0 < timeout:
        try:
            req = urllib.request.Request(health, headers={"X-TakeApart-Token": token})
            with urllib.request.urlopen(req, timeout=1) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.15)
    return False


def start_server(port):
    config = uvicorn.Config("takeapart.server:app", host="127.0.0.1", port=port,
                            log_level="warning", access_log=False)
    server = uvicorn.Server(config)
    th = threading.Thread(target=server.run, name="takeapart-http", daemon=True)
    th.start()
    return server, th


def _window_size():
    try:
        rect = wintypes.RECT()
        ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0)  # SPI_GETWORKAREA
        w = min(1500, max(1200, rect.right - rect.left - 60))
        h = min(950, max(760, rect.bottom - rect.top - 60))
        return w, h
    except Exception:
        return 1500, 950


def _work_area():
    try:
        rect = wintypes.RECT()
        if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0):
            return rect.left, rect.top, rect.right, rect.bottom
    except Exception:
        pass
    return None


def _virtual_screen():
    try:
        u32 = ctypes.windll.user32
        return (u32.GetSystemMetrics(76), u32.GetSystemMetrics(77),
                u32.GetSystemMetrics(78), u32.GetSystemMetrics(79))
    except Exception:
        return None


def _read_window_config():
    """Read the small persisted desktop state without trusting its contents."""
    try:
        raw = json.loads(_WINDOW_CFG.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def _write_window_config(patch):
    """Atomically merge a bounded desktop-state patch into window.json."""
    if not isinstance(patch, dict):
        return
    data = {}
    with _WINDOW_CFG_LOCK:
        data.update(_read_window_config())
        data.update(patch)
        _WINDOW_CFG.parent.mkdir(parents=True, exist_ok=True)
        tmp = _WINDOW_CFG.with_name(_WINDOW_CFG.name + ".tmp")
        try:
            tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, _WINDOW_CFG)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass


def _window_theme():
    return "dark" if _read_window_config().get("theme") == "dark" else "light"


def _window_background_color():
    return "#111215" if _window_theme() == "dark" else "#f3f4f6"


def _window_geometry():
    """读取上次窗口位置/大小，按当前屏幕夹取；首次启动或记录无效时用默认尺寸。"""
    w, h = _window_size()
    geo = {"width": w, "height": h}
    raw = _read_window_config()
    try:
        rw, rh = int(raw.get("width") or 0), int(raw.get("height") or 0)
        if rw >= 1200 and rh >= 760:
            geo["width"], geo["height"] = rw, rh
        rx, ry = raw.get("x"), raw.get("y")
        if isinstance(rx, (int, float)) and isinstance(ry, (int, float)):
            geo["x"], geo["y"] = int(rx), int(ry)
    except Exception:
        pass
    wa = _work_area()
    if wa:
        left, top, right, bottom = wa
        geo["width"] = max(1200, min(int(geo["width"]), max(800, right - left)))
        geo["height"] = max(760, min(int(geo["height"]), max(600, bottom - top)))
    vs = _virtual_screen()
    if vs and "x" in geo and "y" in geo:
        vx, vy, vw, vh = vs
        geo["x"] = max(vx - geo["width"] + 160, min(int(geo["x"]), vx + vw - 160))
        geo["y"] = max(vy, min(int(geo["y"]), vy + vh - 120))
    return geo


def _save_window_geometry(win):
    try:
        w, h = int(win.width), int(win.height)
        x, y = int(win.x), int(win.y)
        if w < 400 or h < 300:
            return
        # 最大化时读到的尺寸≈工作区，不覆盖上次保存的普通窗口尺寸
        wa = _work_area()
        if wa:
            aw, ah = wa[2] - wa[0], wa[3] - wa[1]
            if w >= aw - 8 and h >= ah - 8:
                return
        _write_window_config({"width": w, "height": h, "x": x, "y": y})
    except Exception:
        pass


def _focus_existing_window():
    try:
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        u32.FindWindowW.restype = wintypes.HWND
        deadline = time.monotonic() + 3.0
        hwnd = None
        while time.monotonic() < deadline:
            hwnd = u32.FindWindowW(None, APP_TITLE)
            if hwnd:
                break
            time.sleep(0.15)
        if not hwnd:
            return
        if u32.IsIconic(hwnd):
            u32.ShowWindow(hwnd, 9)  # SW_RESTORE
        u32.ShowWindow(hwnd, 5)      # SW_SHOW
        u32.SetForegroundWindow(hwnd)
    except Exception:
        pass


def _acquire_single_instance():
    """已有实例在运行时聚焦它的窗口并返回 False，避免重复起服务与窗口。"""
    global _mutex_handle
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = wintypes.HANDLE
        h = k32.CreateMutexW(None, False, _SINGLE_MUTEX)
        err = ctypes.get_last_error()
        if not h:
            return True  # 创建失败（权限/沙箱）时不阻止启动
        _mutex_handle = h
        if err == 183:  # ERROR_ALREADY_EXISTS
            _focus_existing_window()
            return False
        return True
    except Exception:
        return True


def _edge_exe():
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if not base:
            continue
        exe = Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        if exe.exists():
            return exe
    return None


def open_fallback_window(url):
    """WebView2 不可用时的退路：Edge 应用窗口（无地址栏），进程退出即关闭。"""
    import subprocess
    exe = _edge_exe()
    if exe is None:
        return None
    return subprocess.Popen([
        str(exe), f"--app={url}", "--window-size=1500,950",
        f"--user-data-dir={_APP_DATA / 'edge-profile'}",
    ])


def _capture_webview_pid(win, pid_set):
    """提取 pywebview WinForms 窗口底层 WebView2 的 BrowserProcessId（msedgewebview2.exe）。

    注意：CoreWebView2 属性只能在 WinForms STA UI 线程读取；pywebview 的 loaded/closed 事件跑在后台线程。
    关闭事件不能用同步 ``Invoke``，因为 WinForms 可能正在退出消息循环，调用方会永久等待。
    """
    try:
        native = getattr(win, "native", None)
        if native is None or getattr(native, "IsDisposed", False):
            return

        def _read():
            try:
                wv = getattr(native, "webview", None)
                core = getattr(wv, "CoreWebView2", None) if wv is not None else None
                if core is not None:
                    pid = int(core.BrowserProcessId)
                    if pid > 0:
                        token = lifecycle.process_creation_token(pid)
                        if isinstance(pid_set, dict):
                            # A popup can be opened repeatedly during a long
                            # desktop session.  Keep the identity map bounded
                            # so exited browser PIDs cannot accumulate forever.
                            if pid not in pid_set and len(pid_set) >= 256:
                                pid_set.pop(next(iter(pid_set)), None)
                            pid_set[pid] = token
                        else:
                            # Keep compatibility with callers/tests that pass
                            # the historical set[int] container.
                            pid_set.add(pid)
            except Exception:
                pass

        if getattr(native, "InvokeRequired", False):
            # loaded/closed 都可能由 pywebview 的事件线程触发。BeginInvoke 只排队，
            # 不等待 UI/COM 线程，避免关窗时把事件线程和 WinForms 互相锁住。
            try:
                from System import Action
                begin = getattr(native, "BeginInvoke", None)
                if callable(begin) and not getattr(native, "IsDisposed", False):
                    begin(Action(_read))
            except Exception:
                pass
        else:
            _read()
    except Exception:
        pass


def _dispose_webview_window(win, pid_set=None):
    """彻底释放 pywebview WinForms 窗口的 .NET 静态事件句柄与 WebView2 COM 控件。

    pywebview 在 BrowserForm.__init__ 里订阅了静态事件 SystemEvents.UserPreferenceChanged，
    且在子窗口关闭（仍有主窗口存活）时不会调用 webview.Dispose()，反复开关小窗会泄漏
    BrowserForm + WebView2 渲染进程。这里统一在 UI 线程解绑并 Dispose。
    """
    if win is None:
        return
    try:
        native = getattr(win, "native", None)
        if native is None:
            return

        def _do_dispose():
            try:
                from Microsoft.Win32 import SystemEvents
                SystemEvents.UserPreferenceChanged -= native.on_system_theme_changed
            except Exception:
                pass
            try:
                wv = getattr(native, "webview", None)
                if wv is not None:
                    wv.Dispose()
            except Exception:
                pass
            try:
                if not getattr(native, "IsDisposed", True):
                    native.Dispose()
            except Exception:
                pass

        if getattr(native, "IsDisposed", False):
            return
        if getattr(native, "InvokeRequired", False):
            # Never synchronously Invoke from a pywebview closed callback. The
            # native window may already be waiting for that callback to return.
            try:
                from System import Action
                begin = getattr(native, "BeginInvoke", None)
                if callable(begin):
                    begin(Action(_do_dispose))
            except Exception:
                # The process-level cleanup in main() will still collect the
                # BrowserProcessId. Skipping is safer than blocking shutdown.
                pass
            return
        _do_dispose()
    except Exception:
        pass


def _cleanup_webview_remnants(browser_pids):
    """窗口退出后兜底结束残留的 msedgewebview2 进程树，并清理 pywebview 私有临时目录。"""
    cache_dir = None
    try:
        from webview.platforms import winforms as wf
        cache_dir = getattr(wf, "cache_dir", None)
    except Exception:
        cache_dir = None
    # 合并 UI 线程捕获到的 BrowserProcessId 与当前进程直接派生的 msedgewebview2.exe 子进程（覆盖半初始化即关窗场景）
    legacy_pid_set = not isinstance(browser_pids, dict)
    if isinstance(browser_pids, dict):
        known = {}
        for raw_pid, token in list(browser_pids.items())[-256:]:
            try:
                known[int(raw_pid)] = token
            except (TypeError, ValueError, OverflowError):
                continue
    else:
        known = {}
        for raw_pid in list(browser_pids or ())[-256:]:
            try:
                known[int(raw_pid)] = None
            except (TypeError, ValueError, OverflowError):
                continue
    try:
        for pid in lifecycle.child_pids(os.getpid(), ("msedgewebview2.exe",)):
            try:
                pid = int(pid)
            except (TypeError, ValueError, OverflowError):
                continue
            known.setdefault(pid, lifecycle.process_creation_token(pid))
    except Exception:
        pass
    for pid, expected_token in known.items():
        try:
            if lifecycle.process_name(pid).lower() != "msedgewebview2.exe":
                continue
            current_token = lifecycle.process_creation_token(pid)
            if expected_token is not None:
                if current_token is None or current_token != expected_token:
                    continue
            elif not legacy_pid_set:
                # The new mapping always carries an identity token.  If the
                # OS denied that query, refusing to kill is safer than falling
                # back to a name-only check against a recycled PID.
                continue
            if lifecycle.is_pid_alive(pid):
                lifecycle.kill_pid_tree(pid, timeout=2.5)
        except Exception:
            pass
    if cache_dir and os.path.isdir(cache_dir):
        # 仅清理位于系统临时目录下的 pywebview 一次性缓存目录，绝不误删用户目录
        try:
            import shutil
            import tempfile
            tmp_root = os.path.normcase(os.path.realpath(tempfile.gettempdir()))
            real_cache = os.path.normcase(os.path.realpath(cache_dir))
            if os.path.commonpath([real_cache, tmp_root]) == tmp_root and real_cache != tmp_root:
                shutil.rmtree(cache_dir, ignore_errors=True)
        except Exception:
            pass


class DesktopApi:
    """暴露给前端 window.pywebview.api 的多窗口桥：支持弹出独立的分析助手小窗与模型检视小窗。"""

    def __init__(self, base_url: str, token: str, browser_pids: set):
        self._base = base_url.rstrip("/")
        self._token = token
        self._children = {}
        self._browser_pids = browser_pids
        self._children_lock = threading.Lock()
        self._popup_create_lock = threading.Lock()
        self._closed_children = weakref.WeakSet()
        self._closed_ids = set()
        self._closed_id_order = deque()

    def get_theme(self):
        """Return the last theme chosen in the desktop shell."""
        return {"ok": True, "theme": _window_theme()}

    def set_theme(self, theme):
        """Persist a validated theme so the next native window starts without a white flash."""
        value = str(theme or "").strip().lower()
        if value not in ("light", "dark"):
            return {"ok": False, "error": "unsupported theme"}
        _write_window_config({"theme": value})
        return {"ok": True, "theme": value}

    def _claim_closed(self, child):
        """Return True only for the first close notification for a child window."""
        with self._children_lock:
            try:
                if child in self._closed_children:
                    return False
                self._closed_children.add(child)
                return True
            except TypeError:
                # Keep the fallback for unusual pywebview backends whose Window
                # wrapper does not support weak references.
                key = id(child)
                if key in self._closed_ids:
                    return False
                self._closed_ids.add(key)
                self._closed_id_order.append(key)
                while len(self._closed_id_order) > 256:
                    self._closed_ids.discard(self._closed_id_order.popleft())
                return True

    def open_popup(self, kind: str, target_path: str = ""):
        kind = str(kind or "").strip().lower()
        if kind not in ("agent", "model"):
            return {"ok": False, "error": "unsupported popup kind"}
        # Serialise the check/create window so two UI callbacks cannot both
        # observe an empty slot and leave duplicate native children behind.
        with self._popup_create_lock:
            return self._open_popup_locked(kind, target_path)

    def _open_popup_locked(self, kind: str, target_path: str = ""):
        import urllib.parse
        import webview
        with self._children_lock:
            existing = self._children.get(kind)
            if existing is not None:
                try:
                    closed = existing in self._closed_children
                except TypeError:
                    closed = id(existing) in self._closed_ids
                if closed and self._children.get(kind) is existing:
                    self._children.pop(kind, None)
                    existing = None
        from . import popup_tasks
        if existing is not None:
            try:
                if kind == "model" and target_path:
                    ticket = popup_tasks.create_launch_ticket("model", str(target_path), role="owner")
                    qs = urllib.parse.urlencode({"popup": "model", "token": self._token, "launch": ticket})
                    existing.load_url(f"{self._base}/?{qs}")
                existing.restore()
                existing.show()
                _capture_webview_pid(existing, self._browser_pids)
                return {"ok": True, "reused": True}
            except Exception:
                with self._children_lock:
                    if self._children.get(kind) is existing:
                        self._children.pop(kind, None)
        params = {"popup": kind, "token": self._token}
        if target_path:
            params["launch"] = popup_tasks.create_launch_ticket(kind, str(target_path), role="owner")
        url = f"{self._base}/?{urllib.parse.urlencode(params)}"
        if kind == "agent":
            title, w, h, min_sz = "TakeApart · 分析助手小窗", 540, 820, (400, 520)
        else:
            title, w, h, min_sz = "TakeApart · 模型分析小窗", 960, 720, (680, 500)
        child = webview.create_window(
            title, url, width=w, height=h, min_size=min_sz,
            text_select=True, zoomable=False, background_color=_window_background_color(),
            js_api=self,
        )
        with self._children_lock:
            self._children[kind] = child

        def _on_loaded(w_ref=child):
            _capture_webview_pid(w_ref, self._browser_pids)

        def _on_closed(k=kind, w_ref=child):
            if not self._claim_closed(w_ref):
                return
            with self._children_lock:
                if self._children.get(k) is w_ref:
                    self._children.pop(k, None)
            # Do not capture the PID here. The closed callback is raised from
            # pywebview's event thread and CoreWebView2 access would require a
            # synchronous UI Invoke at exactly the point the window is closing.
            _dispose_webview_window(w_ref, self._browser_pids)

        child.events.loaded += _on_loaded
        child.events.closed += _on_closed
        return {"ok": True, "reused": False}

    def close_children(self):
        with self._children_lock:
            items = list(self._children.values())
            self._children.clear()
        for child in items:
            if not self._claim_closed(child):
                continue
            _capture_webview_pid(child, self._browser_pids)
            def _destroy(w_ref=child):
                try:
                    w_ref.destroy()
                except Exception:
                    pass

            # ``pywebview.Window.destroy`` itself performs a synchronous
            # WinForms Invoke.  The main ``closing`` event is also delivered
            # from an event thread, so queue the destroy onto the native UI
            # control instead of blocking the close callback here.
            native = getattr(child, "native", None)
            if native is not None and getattr(native, "InvokeRequired", False):
                try:
                    from System import Action
                    begin = getattr(native, "BeginInvoke", None)
                    if callable(begin):
                        begin(Action(_destroy))
                except Exception:
                    pass
            else:
                _destroy()
            _dispose_webview_window(child, self._browser_pids)


def run_window(url, base_url="", token="", browser_pids=None):
    if browser_pids is None:
        browser_pids = set()
    try:
        import webview
        geo = _window_geometry()
        api_bridge = DesktopApi(base_url or url.split("/?", 1)[0], token, browser_pids)
        win = webview.create_window(
            APP_TITLE, url,
            width=geo["width"], height=geo["height"],
            x=geo.get("x"), y=geo.get("y"),
            min_size=(1200, 760),
            text_select=True, zoomable=False,
            background_color=_window_background_color(),
            js_api=api_bridge,
        )

        def _on_main_loaded():
            _capture_webview_pid(win, browser_pids)

        def _on_main_closing():
            _capture_webview_pid(win, browser_pids)
            _save_window_geometry(win)
            # 一旦用户关闭主窗口，立即启动硬退出看门狗：即使 WinForms/WebView2 COM 终结器或后台线程卡住，
            # 也保证主进程在上限时间内必定退出、关闭内核 Job Object 并释放全部子进程内存。
            lifecycle.start_exit_watchdog(12.0, 0)
            api_bridge.close_children()

        def _on_main_closed():
            _dispose_webview_window(win, browser_pids)

        win.events.loaded += _on_main_loaded
        win.events.closing += _on_main_closing
        win.events.closed += _on_main_closed
        webview.start(debug=bool(os.environ.get("TAKEAPART_WEBVIEW_DEBUG")))
        return True
    except Exception:
        traceback.print_exc()
        return False


def main():
    _ensure_streams()
    if not _acquire_single_instance():
        return 0
    os.chdir(ROOT)
    lifecycle.install_job_object(
        process_memory_limit=lifecycle.configured_job_memory_limit())
    lifecycle.cleanup_stale_temp()
    try:
        port = pick_port(8721)
    except RuntimeError as e:
        _msgbox(str(e), error=True)
        return 1
    token = session_auth.get_token()
    base = f"http://127.0.0.1:{port}"
    url = f"{base}/?token={token}"
    # Keep PID plus creation token so a recycled PID cannot make shutdown kill
    # an unrelated process.  _capture_webview_pid still accepts set[int] for
    # compatibility with tests and older embedders.
    browser_pids = {}
    fallback_proc = None
    server, th = start_server(port)
    try:
        if not wait_ready(base, token):
            _msgbox(f"本地服务启动失败，详情见 {_log_path()}", error=True)
            return 1
        if not run_window(url, base, token, browser_pids):
            fallback_proc = open_fallback_window(url)
            if fallback_proc is None:
                _msgbox("无法创建程序窗口（缺少 WebView2/Edge）。\n"
                        "可改用浏览器模式：vendor\\python\\python.exe run.py", error=True)
                return 1
            lifecycle.track(fallback_proc)
            try:
                fallback_proc.wait()
            finally:
                lifecycle.untrack(fallback_proc)
        return 0
    finally:
        lifecycle.start_exit_watchdog(10.0, 0)
        if fallback_proc is not None:
            lifecycle.kill_tree(fallback_proc, timeout=2.5, wait=0.8)
        _cleanup_webview_remnants(browser_pids)
        server.should_exit = True
        th.join(timeout=3.0)
        if th.is_alive():
            server.force_exit = True
            th.join(timeout=2.0)
        # 正常路径由 lifespan 里的 shutdown_all 收尾；这里兜底服务线程卡住/提前返回的情况
        try:
            from takeapart import server as server_module
            lifecycle.run_bounded(server_module.shutdown_all, 6.0, "desktop-shutdown")
        except Exception:
            pass
        _cleanup_webview_remnants(browser_pids)
        _flush_and_release_handles()


if __name__ == "__main__":
    rc = 1
    try:
        rc = int(main() or 0)
    except SystemExit as e:
        rc = int(e.code) if isinstance(e.code, int) else 0
    except Exception:
        traceback.print_exc()
        rc = 1
    finally:
        _flush_and_release_handles()
    # 绕过 Py_FinalizeEx 中无超时的 ThreadPoolExecutor join 与 pythonnet CLR COM 终结死锁：
    # 所有业务清理（shutdown_all / window.json / 日志刷盘）已在 main() 的 finally 中有界完成，
    # 此处直接 os._exit 立即归还主进程虚拟内存并触发内核 Job Object 同步终结全部残余子进程。
    os._exit(rc)
