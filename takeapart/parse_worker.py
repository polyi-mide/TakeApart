"""Isolated read-only parser worker for untrusted firmware, model and hwmap inputs.

Privilege-separation boundary:
- Runs in a dedicated child Python process launched with ``-I`` (isolated mode,
  ignoring user site-packages and untrusted PYTHON* env vars).
- Inherits NO GDB session, NO hardware probe / serial handles, NO Ghidra JVM,
  and NO project-write state.
- Communicates strictly via bounded JSON over stdin (<= 64 KiB) and stdout
  (<= 16 MiB), tracked by ``lifecycle`` (Job Object + process-tree kill on
  timeout or shutdown).

Enable transparently for API parsing routes via ``TAKEAPART_ISOLATED_PARSE=1``
or invoke explicitly via ``run_isolated(op, payload)``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from . import lifecycle
from .safe_text import safe_text

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT = 60.0
ALLOWED_OPS = frozenset({
    "model_analyze",
    "model_probe",
    "hwmap_load",
    "firmware_scan",
    "native_header",
})

_REPO_ROOT = Path(__file__).resolve().parent.parent


def isolated_enabled() -> bool:
    return (os.environ.get("TAKEAPART_ISOLATED_PARSE") or "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def _dispatch(op: str, payload: dict) -> dict:
    if op not in ALLOWED_OPS:
        raise ValueError(f"不支持的隔离解析操作: {op}")
    path = safe_text(payload.get("path"), 4096, strip=True)
    if not path:
        raise ValueError("缺少解析目标路径")
    if op == "model_analyze":
        from . import modelfmt
        return modelfmt.analyze(path)
    if op == "model_probe":
        from . import modelfmt
        return modelfmt.probe(path)
    if op == "hwmap_load":
        from . import svd_dtb
        offset = int(payload.get("offset") or 0)
        return svd_dtb.load_hw_map(path, offset=offset)
    if op == "firmware_scan":
        from . import firmware
        return firmware.scan_firmware(path)
    if op == "native_header":
        from . import native_core
        return native_core.native_header_path(path)
    raise ValueError(f"未实现的隔离解析操作: {op}")


def _worker_main() -> int:
    """Entrypoint executed inside the isolated low-privilege child process."""
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        sys.stdout.buffer.write(json.dumps(
            {"ok": False, "error": "解析请求超过 64 KiB 上限"}, ensure_ascii=False
        ).encode("utf-8"))
        return 2
    try:
        req = json.loads(raw.decode("utf-8"))
        if not isinstance(req, dict):
            raise ValueError("请求体必须是 JSON 对象")
        op = safe_text(req.get("op"), 64, strip=True)
        payload = req.get("payload") if isinstance(req.get("payload"), dict) else {}
        data = _dispatch(op, payload)
        encoded = json.dumps({"ok": True, "result": data}, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(encoded) > MAX_RESPONSE_BYTES:
            raise ValueError("解析响应超过 16 MiB 上限")
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        return 0
    except Exception as exc:
        err = json.dumps(
            {"ok": False, "error": safe_text(exc, 400), "error_type": type(exc).__name__},
            ensure_ascii=False,
        ).encode("utf-8")
        sys.stdout.buffer.write(err)
        sys.stdout.buffer.flush()
        return 1


def _minimal_env() -> dict[str, str]:
    env: dict[str, str] = {
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TAKEAPART_PARSE_WORKER": "1",
    }
    for key in ("SystemRoot", "WINDIR", "TEMP", "TMP", "TAKEAPART_DTS_INCLUDE_DIRS", "TAKEAPART_CHIP_KB_DIRS"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    return env


def run_isolated(op: str, payload: dict, *, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Execute a read-only parser operation in an isolated child process."""
    if op not in ALLOWED_OPS:
        raise ValueError(f"不支持的隔离解析操作: {op}")
    req_bytes = json.dumps({"op": op, "payload": payload or {}}, ensure_ascii=False).encode("utf-8")
    if len(req_bytes) > MAX_REQUEST_BYTES:
        raise ValueError("隔离解析请求超过 64 KiB 上限")
    run_timeout = max(2.0, min(float(timeout or DEFAULT_TIMEOUT), 300.0))
    creation = (0x08000000 | 0x00000200) if os.name == "nt" else 0
    # Launch via inline bootstrap that adds only the repo root before running
    # ``_worker_main``; ``-I`` blocks user site-packages and ambient PYTHONPATH.
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "from takeapart.parse_worker import _worker_main; "
        "raise SystemExit(_worker_main())"
    )
    argv = [sys.executable, "-I", "-B", "-c", code, str(_REPO_ROOT)]
    with tempfile.TemporaryDirectory(prefix="takeapart_parse_sandbox_") as sandbox_cwd:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=sandbox_cwd,
            env=_minimal_env(),
            creationflags=creation,
            start_new_session=(os.name != "nt"),
        )
        lifecycle.track(proc)
        try:
            try:
                out, err = proc.communicate(input=req_bytes, timeout=run_timeout)
            except subprocess.TimeoutExpired:
                lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
                raise TimeoutError(f"隔离解析进程超时（{run_timeout:.0f}s），已终止")
        finally:
            try:
                if proc.poll() is None:
                    lifecycle.kill_tree(proc, timeout=2.0, wait=1.0)
            finally:
                if proc.poll() is not None:
                    lifecycle.untrack(proc)
    if len(out) > MAX_RESPONSE_BYTES:
        raise ValueError("隔离解析进程输出超过 16 MiB 上限")
    if not out:
        stderr_hint = safe_text(err.decode("utf-8", "replace"), 240)
        raise RuntimeError(f"隔离解析进程异常退出 (code={proc.returncode}): {stderr_hint}")
    try:
        reply = json.loads(out.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(f"隔离解析进程返回非 JSON 数据: {safe_text(exc, 160)}") from exc
    if not isinstance(reply, dict):
        raise RuntimeError("隔离解析进程返回结构无效")
    if not reply.get("ok"):
        etype = reply.get("error_type") or ""
        msg = safe_text(reply.get("error") or "隔离解析失败", 400)
        if etype == "ValueError":
            raise ValueError(msg)
        if etype == "FileNotFoundError":
            raise FileNotFoundError(msg)
        raise RuntimeError(msg)
    return reply["result"]


if __name__ == "__main__":
    raise SystemExit(_worker_main())
