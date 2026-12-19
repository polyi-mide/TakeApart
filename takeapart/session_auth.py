"""每次启动生成的本地会话令牌。

- 服务端只在 127.0.0.1 监听，且校验 Host 头（防 DNS 重绑定）；
- 所有 /api/* 请求必须带 X-TakeApart-Token 头（或 ?token= 查询参数），
  令牌由 desktop.py / run.py 注入窗口 URL，不落进网页静态资源。
- 令牌同时写到 data/session.token，供本机自动化测试和调试脚本读取。
"""

import os
import secrets
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
TOKEN_FILE = BASE / "data" / "session.token"
_TOKEN = None


def get_token():
    global _TOKEN
    if _TOKEN is None:
        token = (os.environ.get("TAKEAPART_TOKEN") or "").strip()
        _TOKEN = token or secrets.token_urlsafe(24)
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
