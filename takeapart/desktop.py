"""TakeApart 桌面版入口：原生窗口（WebView2）承载界面，后台起本地服务。"""

import ctypes
import json
import os
import socket
import sys
import threading
import time
import traceback
import urllib.request
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import uvicorn

from takeapart import lifecycle, session_auth

APP_TITLE = "TakeApart · 逆向工作台"
_SINGLE_MUTEX = "Local\\TakeApart.Desktop.SingleInstance"
_WINDOW_CFG = ROOT / "data" / "window.json"
_mutex_handle = None


def _log_path():
    d = ROOT / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d / "desktop.log"


def _ensure_streams():
    # pythonw 下 stdout/stderr 为 None，统一落到日志文件
    if sys.stdout is None or sys.stderr is None:
        f = open(_log_path(), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stdout or f
        sys.stderr = sys.stderr or f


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
    t0 = time.time()
    health = base.rstrip("/") + "/api/health"
    while time.time() - t0 < timeout:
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


def _window_geometry():
    """读取上次窗口位置/大小，按当前屏幕夹取；首次启动或记录无效时用默认尺寸。"""
    w, h = _window_size()
    geo = {"width": w, "height": h}
    try:
        raw = json.loads(_WINDOW_CFG.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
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
        data = {"width": w, "height": h, "x": x, "y": y}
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
    except Exception:
        pass


def _focus_existing_window():
    try:
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        u32.FindWindowW.restype = wintypes.HWND
        deadline = time.time() + 3.0
        hwnd = None
        while time.time() < deadline:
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
        f"--user-data-dir={ROOT / 'data' / 'edge-profile'}",
    ])


def run_window(url):
    try:
        import webview
        geo = _window_geometry()
        win = webview.create_window(
            APP_TITLE, url,
            width=geo["width"], height=geo["height"],
            x=geo.get("x"), y=geo.get("y"),
            min_size=(1200, 760),
            text_select=True, zoomable=False,
            background_color="#0e1117",
        )
        win.events.closing += lambda: _save_window_geometry(win)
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
    lifecycle.install_job_object()
    lifecycle.cleanup_stale_temp()
    try:
        port = pick_port(8721)
    except RuntimeError as e:
        _msgbox(str(e), error=True)
        return 1
    token = session_auth.get_token()
    base = f"http://127.0.0.1:{port}"
    url = f"{base}/?token={token}"
    server, th = start_server(port)
    try:
        if not wait_ready(base, token):
            _msgbox("本地服务启动失败，详情见 data\\desktop.log", error=True)
            return 1
        if not run_window(url):
            proc = open_fallback_window(url)
            if proc is None:
                _msgbox("无法创建程序窗口（缺少 WebView2/Edge）。\n"
                        "可改用浏览器模式：vendor\\python\\python.exe run.py", error=True)
                return 1
            proc.wait()
        return 0
    finally:
        server.should_exit = True
        th.join(timeout=10)
        # 正常路径由 lifespan 里的 shutdown_all 收尾；这里兜底服务线程卡住/提前返回的情况
        try:
            from takeapart import server as server_module
            lifecycle.run_bounded(server_module.shutdown_all, 9.0, "desktop-shutdown")
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
