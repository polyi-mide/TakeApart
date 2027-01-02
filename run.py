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
    # Support headless CLI commands (`python run.py pipeline ...` / `diff` / `verify` / `verify-chain` / `chipkb` / `capabilities`)
    # without launching Uvicorn or opening a browser window.
    if len(sys.argv) >= 2 and sys.argv[1] in ("pipeline", "diff", "verify", "verify-chain", "chipkb", "capabilities"):
        from takeapart import headless
        # headless.main forces UTF-8; do it here too so early argparse errors stay decodable.
        for _s in (sys.stdout, sys.stderr):
            if _s is not None:
                try:
                    _s.reconfigure(encoding="utf-8", errors="replace")
                except (AttributeError, OSError, ValueError):
                    pass
        raise SystemExit(headless.main(sys.argv[1:]))

    ap = argparse.ArgumentParser(description="TakeApart · 逆向工作台")
    ap.add_argument("--port", type=int, default=8721)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()

    lifecycle.install_job_object(
        process_memory_limit=lifecycle.configured_job_memory_limit())
    lifecycle.cleanup_stale_temp()
    port = pick_port(args.port)
    session_auth.get_token()
    boot_code = session_auth.issue_bootstrap_code(ttl_seconds=300.0)
    url = f"http://127.0.0.1:{port}/?code={boot_code}"
    print("=" * 58)
    print("  TakeApart · 静态分析 + 动态调试")
    print(f"  打开浏览器访问: {url}")
    print("  （一次性短时启动码，页面加载后自动换取本地会话令牌并从地址栏清除）")
    print("  按 Ctrl+C 退出")
    print("=" * 58)

    timer = None
    if not args.no_browser:
        timer = threading.Timer(1.6, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()

    try:
        uvicorn.run("takeapart.server:app", host="127.0.0.1", port=port,
                    log_level="warning", access_log=False,
                    timeout_graceful_shutdown=6)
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
