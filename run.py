"""TakeApart launcher: starts the local server and opens the browser."""

import argparse
import socket
import sys
import threading
import webbrowser

from pathlib import Path

# 嵌入式 Python 的 _pth 隔离模式不会把脚本目录加入 sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent))

import uvicorn

from takeapart import lifecycle, session_auth


def pick_port(preferred: int) -> int:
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


def main():
    ap = argparse.ArgumentParser(description="TakeApart · 逆向工作台")
    ap.add_argument("--port", type=int, default=8721)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()

    lifecycle.install_job_object(
        process_memory_limit=lifecycle.configured_job_memory_limit())
    lifecycle.cleanup_stale_temp()
    port = pick_port(args.port)
    token = session_auth.get_token()
    url = f"http://127.0.0.1:{port}/?token={token}"
    print("=" * 58)
    print("  TakeApart · 静态分析 + 动态调试")
    print(f"  打开浏览器访问: {url}")
    print("  （token 每次启动随机生成，仅本次会话有效）")
    print("  按 Ctrl+C 退出")
    print("=" * 58)

    timer = None
    if not args.no_browser:
        timer = threading.Timer(1.6, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()

    try:
        uvicorn.run("takeapart.server:app", host="127.0.0.1", port=port,
                    log_level="warning", timeout_graceful_shutdown=6)
    finally:
        if timer is not None:
            timer.cancel()
        lifecycle.start_exit_watchdog(10.0, 0)
        try:
            from takeapart import server as server_module
            lifecycle.run_bounded(server_module.shutdown_all, 6.0, "cli-shutdown")
        except Exception:
            pass


if __name__ == "__main__":
    main()
