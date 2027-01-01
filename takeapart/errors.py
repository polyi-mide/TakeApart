"""Graded HTTP error responses, path/traceback redaction, and correlation IDs.

Every HTTP error carries a stable ``error_code``, a per-error ``correlation_id``
(also returned in ``X-TakeApart-Correlation-Id``), and a user-safe ``detail``.
Full exception text and tracebacks are written only to the local server log
(and optionally surfaced in a ``diagnostic`` field when explicit debug mode is
enabled via ``TAKEAPART_DEBUG_ERRORS=1`` or settings ``debug_errors=True``).
"""

from __future__ import annotations

import logging
import os
import re
import threading
import traceback
import uuid
from pathlib import Path
from typing import Any

_LOG_LOCK = threading.Lock()
_LOGGER = logging.getLogger("takeapart.errors")
_LOG_FILE: Path | None = None
_MAX_LOG_BYTES = 4 * 1024 * 1024
_MAX_PUBLIC_DETAIL = 360

# Stable error code mapping by HTTP status.
_STATUS_CODES = {
    400: "TA_ERR_INVALID_REQUEST",
    401: "TA_ERR_UNAUTHORIZED",
    403: "TA_ERR_FORBIDDEN",
    404: "TA_ERR_NOT_FOUND",
    408: "TA_ERR_TIMEOUT",
    409: "TA_ERR_CONFLICT",
    413: "TA_ERR_PAYLOAD_TOO_LARGE",
    422: "TA_ERR_UNPROCESSABLE",
    429: "TA_ERR_BUSY",
    500: "TA_ERR_INTERNAL",
    502: "TA_ERR_UPSTREAM",
    503: "TA_ERR_UNAVAILABLE",
    504: "TA_ERR_UPSTREAM_TIMEOUT",
}

_RE_WIN_PATH = re.compile(r"(?:\\\\\?\\)?[A-Za-z]:\\[^\s'\",;)\]}<>]+")
_RE_POSIX_HOST_PATH = re.compile(
    r"(?<![A-Za-z0-9_.:])/(?:Users|home|var|etc|tmp|opt|mnt|root|private)/[^\s'\",;)\]}<>]+"
)
_RE_TRACEBACK = re.compile(r"Traceback \(most recent call last\):.*", re.S)
_RE_SUBPROCESS_CMD = re.compile(r"Command\s+'?\[[^\]]+\]'?\s+returned non-zero exit status\s+(-?\d+)", re.I)
_RE_CLI_FLAGS = re.compile(r"(?:--?(?:token|key|password|secret|auth|cookie)\s*[=\s]\s*\S+)", re.I)


def configure_log_dir(data_dir: Path) -> None:
    global _LOG_FILE
    try:
        log_dir = Path(data_dir) / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        _LOG_FILE = log_dir / "errors.log"
    except OSError:
        _LOG_FILE = None


def new_correlation_id() -> str:
    return "err-" + uuid.uuid4().hex[:12]


def debug_errors_enabled(settings: dict[str, Any] | None = None) -> bool:
    env_flag = str(os.environ.get("TAKEAPART_DEBUG_ERRORS") or "").strip().lower()
    if env_flag in ("1", "true", "yes", "on"):
        return True
    if isinstance(settings, dict) and settings.get("debug_errors") is True:
        return True
    return False


def error_code_for(status_code: int, detail: Any = "") -> str:
    code = _STATUS_CODES.get(int(status_code), "TA_ERR_REQUEST")
    if isinstance(detail, str):
        low = detail.lower()
        if status_code == 409 and ("小窗" in detail or "取消" in detail):
            return "TA_ERR_TASK_CANCELLED"
        if status_code == 422 and ("fscrypt" in low or "密钥" in detail):
            return "TA_ERR_KEY_MISMATCH"
        if status_code == 408 or "超时" in detail or "timeout" in low:
            return "TA_ERR_TIMEOUT"
    return code


def _replace_path(match: re.Match) -> str:
    raw = match.group(0)
    # Keep only the filename so users still know which artifact failed without
    # leaking local usernames, home directories, or drive layouts.
    leaf = raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not leaf or len(leaf) > 80:
        return "<local-path>"
    return f"<path>/{leaf}"


def sanitize_error_detail(detail: Any, *, status_code: int = 400, debug: bool = False) -> Any:
    """Redact host paths, tracebacks, and raw tool command lines unless debug=True."""
    if isinstance(detail, (dict, list)):
        # Preserve structured error contracts (e.g. session resume change lists).
        return detail
    text = str(detail or "").strip()
    if not text:
        return "服务内部错误，请查看本地日志" if status_code >= 500 else f"请求失败 (HTTP {status_code})"
    if debug:
        return text[:2048]
    if _RE_TRACEBACK.search(text):
        return "服务内部处理异常，请查看本地日志"
    sub = _RE_SUBPROCESS_CMD.search(text)
    if sub:
        return f"外部工具执行失败（退出码 {sub.group(1)}），请查看本地日志"
    cleaned = _RE_CLI_FLAGS.sub("[redacted-arg]", text)
    cleaned = _RE_WIN_PATH.sub(_replace_path, cleaned)
    cleaned = _RE_POSIX_HOST_PATH.sub(_replace_path, cleaned)
    if status_code >= 500:
        # Never expose raw Python exception reprs or multi-line tool dumps on 5xx.
        first_line = cleaned.splitlines()[0].strip() if cleaned.splitlines() else ""
        if (not first_line
                or re.match(r"^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception):", first_line)
                or "[WinError" in first_line
                or "[Errno" in first_line):
            return "服务内部错误，请查看本地日志"
        cleaned = first_line
    cleaned = " ".join(cleaned.splitlines()).strip()
    if len(cleaned) > _MAX_PUBLIC_DETAIL:
        cleaned = cleaned[:_MAX_PUBLIC_DETAIL - 1].rstrip() + "…"
    return cleaned


def log_error(correlation_id: str, status_code: int, error_code: str,
              path: str, raw_detail: Any, exc: BaseException | None = None) -> None:
    line = f"[{correlation_id}] status={status_code} code={error_code} path={path} detail={str(raw_detail)[:2000]}"
    if exc is not None:
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        line = f"{line}\n{tb.rstrip()}"
    _LOGGER.warning("%s", line)
    log_file = _LOG_FILE
    if log_file is None:
        return
    with _LOG_LOCK:
        try:
            if log_file.exists() and log_file.stat().st_size > _MAX_LOG_BYTES:
                rotated = log_file.with_suffix(".log.1")
                try:
                    os.replace(log_file, rotated)
                except OSError:
                    pass
            with open(log_file, "a", encoding="utf-8", errors="replace") as fh:
                fh.write(line + "\n")
        except OSError:
            pass


def build_error_payload(status_code: int, raw_detail: Any, *, path: str = "",
                        settings: dict[str, Any] | None = None,
                        exc: BaseException | None = None,
                        error_code: str = "") -> tuple[dict[str, Any], str]:
    cid = new_correlation_id()
    code = error_code or error_code_for(status_code, raw_detail)
    debug = debug_errors_enabled(settings)
    safe_detail = sanitize_error_detail(raw_detail, status_code=status_code, debug=debug)
    log_error(cid, status_code, code, path, raw_detail, exc=exc)
    payload: dict[str, Any] = {
        "detail": safe_detail,
        "error_code": code,
        "correlation_id": cid,
    }
    if debug and isinstance(raw_detail, str) and raw_detail.strip() and raw_detail.strip() != safe_detail:
        payload["diagnostic"] = raw_detail.strip()[:4096]
    return payload, cid
