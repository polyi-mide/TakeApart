"""每次启动生成的本地会话令牌与一次性短时启动码。

- 服务端只在 127.0.0.1 监听，且校验 Host 头（防 DNS 重绑定）；
- 推荐入口通过一次性短时启动码 `?code=<one-time>` 访问页面，页面脚本启动后立刻通过
  `POST /api/auth/exchange` 换取会话令牌并从地址栏抹掉参数，避免长期会话令牌进入
  浏览器历史、Referer 或启动命令行；
- 兼容入口 `/` 仍允许 `?token=`（用于测试脚本及旧版直连），读取后立即用
  `history.replaceState` 清除；
- 其余 `/api/*` 请求只认 `X-TakeApart-Token` 请求头，不接受查询参数；
- 仅在设置了环境变量 `TAKEAPART_TEST=1` 时才把令牌写到 `data/session.token`，
  供自动化测试与调试脚本读取；正常使用时磁盘上不留令牌。
"""

import os
import secrets
import threading
import time
from pathlib import Path
from .runtime_paths import app_data_dir

BASE = Path(__file__).resolve().parent.parent
TOKEN_FILE = app_data_dir(BASE) / "session.token"
_TOKEN = None
_BOOT_LOCK = threading.Lock()
_BOOT_CODES: dict[str, float] = {}
_MAX_BOOT_CODES = 64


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


def _prune_codes_locked(now: float):
    expired = [k for k, exp in _BOOT_CODES.items() if exp <= now]
    for k in expired:
        _BOOT_CODES.pop(k, None)
    if len(_BOOT_CODES) > _MAX_BOOT_CODES:
        oldest = sorted(_BOOT_CODES.items(), key=lambda kv: kv[1])
        for k, _ in oldest[: len(_BOOT_CODES) - _MAX_BOOT_CODES]:
            _BOOT_CODES.pop(k, None)


def issue_bootstrap_code(ttl_seconds: float = 120.0) -> str:
    """Issue a short-lived, single-use bootstrap code exchangeable for the session token."""
    ttl = max(5.0, min(float(ttl_seconds or 120.0), 600.0))
    now = time.monotonic()
    code = secrets.token_urlsafe(24)
    with _BOOT_LOCK:
        _prune_codes_locked(now)
        _BOOT_CODES[code] = now + ttl
    return code


def peek_bootstrap_code(code: str) -> bool:
    """Check whether a bootstrap code is currently live without consuming it."""
    if not code:
        return False
    now = time.monotonic()
    supplied = str(code)
    with _BOOT_LOCK:
        _prune_codes_locked(now)
        for stored, exp in _BOOT_CODES.items():
            if secrets.compare_digest(stored, supplied) and exp > now:
                return True
    return False


def redeem_bootstrap_code(code: str) -> str | None:
    """Atomically consume a valid single-use bootstrap code and return the session token."""
    if not code:
        return None
    now = time.monotonic()
    supplied = str(code)
    with _BOOT_LOCK:
        _prune_codes_locked(now)
        matched = None
        for stored, exp in _BOOT_CODES.items():
            if secrets.compare_digest(stored, supplied) and exp > now:
                matched = stored
                break
        if matched is None:
            return None
        _BOOT_CODES.pop(matched, None)
    return get_token()
