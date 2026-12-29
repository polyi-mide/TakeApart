"""每次启动生成的本地会话令牌。

- 服务端只在 127.0.0.1 监听，且校验 Host 头（防 DNS 重绑定）；
- 页面入口 `/` 允许 ?token= 查询参数（desktop.py / run.py 注入窗口 URL），
  页面脚本读取后立刻用 history.replaceState 从地址栏去掉；
- 其余 /api/* 请求只认 X-TakeApart-Token 请求头，不接受查询参数，
  避免令牌残留在 URL / 历史记录 / 日志里；
- 仅在设置了环境变量 TAKEAPART_TEST=1 时才把令牌写到 data/session.token，
  供自动化测试与调试脚本读取；正常使用时磁盘上不留令牌。
"""

import os
import secrets
from pathlib import Path
from .runtime_paths import app_data_dir

BASE = Path(__file__).resolve().parent.parent
TOKEN_FILE = app_data_dir(BASE) / "session.token"
_TOKEN = None


def test_mode():
    return (os.environ.get("TAKEAPART_TEST") or "").strip().lower() in ("1", "true", "yes", "on")


def get_token():
    global _TOKEN
    if _TOKEN is None:
        token = (os.environ.get("TAKEAPART_TOKEN") or "").strip()
        _TOKEN = token or secrets.token_urlsafe(24)
        if test_mode():
            try:
                TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
                TOKEN_FILE.write_text(_TOKEN, encoding="utf-8")
            except OSError:
                pass
    return _TOKEN


def check_token(supplied):
    if not supplied:
        return False
    return secrets.compare_digest(str(supplied), get_token())
