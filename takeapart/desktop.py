"""TakeApart 桌面版入口：原生窗口（WebView2）承载界面，后台起本地服务。"""

import os
import socket
import sys
import threading
import time
import traceback
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import uvicorn

from takeapart import lifecycle, session_auth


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
        import ctypes
        from ctypes import wintypes
        rect = wintypes.RECT()
        ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0)  # SPI_GETWORKAREA
        w = min(1500, max(1200, rect.right - rect.left - 60))
        h = min(950, max(760, rect.bottom - rect.top - 60))
        return w, h
    except Exception:
        return 1500, 950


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
        w, h = _window_size()
        webview.create_window(
            "TakeApart · 逆向工作台", url,
            width=w, height=h, min_size=(1200, 760),
            text_select=True, zoomable=False,
            background_color="#0e1117",
        )
        webview.start(debug=bool(os.environ.get("TAKEAPART_WEBVIEW_DEBUG")))
        return True
    except Exception:
        traceback.print_exc()
        return False


def main():
    _ensure_streams()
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
