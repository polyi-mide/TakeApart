"""Bounded, read-only serial diagnostics for an embedded target.

The probe deliberately exposes a fixed command set.  It never accepts a shell
command from the caller, never persists credentials, and closes the serial
device before returning.  The result is meant to be joined with the active
device-tree and schematic correlation in ``server.py``.
"""

from __future__ import annotations

import re
import secrets
import time
from typing import Any


MAX_OUTPUT_BYTES = 256 * 1024
MAX_COMMANDS = 8
MAX_TOTAL_OUTPUT_BYTES = 768 * 1024
MAX_PASSWORD_BYTES = 128
MIN_BAUD = 1_200
MAX_BAUD = 4_000_000
READ_TIMEOUT = 0.15
COMMAND_TIMEOUT = 8.0
LOGIN_TIMEOUT = 4.0
TOTAL_TIMEOUT = 45.0
PORT_RE = re.compile(r"^(?:COM[1-9][0-9]{0,4}|/dev/tty[A-Za-z0-9._-]{1,96})$", re.I)
USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SECRET_RE = re.compile(
    r"(?i)(\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)\b\s*[=:]\s*)([^\s,;]+)"
)
_SECRET_JSON_RE = re.compile(
    r"(?i)([\"'](?:password|passwd|secret|token|api[_-]?key|private[_-]?key)[\"']\s*:\s*[\"'])([^\"']+)([\"'])"
)
_URL_AUTH_RE = re.compile(r"(?i)(://[^/\s:@]+:)([^@\s/]+)(@)")

# These commands are intentionally literal.  A serial probe must not become a
# local API for arbitrary commands on a board connected to the user's machine.
READ_ONLY_COMMANDS = (
    ("kernel", "uname -a"),
    ("compatible", "printf 'COMPAT='; cat /proc/device-tree/compatible 2>/dev/null | tr '\\000' ' '; echo"),
    ("model", "printf 'MODEL='; cat /proc/device-tree/model 2>/dev/null | tr '\\000' ' '; echo"),
    ("cpu", "sed -n '1,48p' /proc/cpuinfo"),
    ("mounts", "mount | head -n 80"),
    ("disk", "df -h | head -n 40"),
    ("serial_devices", "ls -l /dev/tty* 2>/dev/null | head -n 40"),
)
DMESG_COMMAND = ("dmesg", "dmesg | tail -n 80")


class SerialProbeError(RuntimeError):
    """A user-facing serial probe failure without raw device data."""


def _open_error(port: str, exc: Exception) -> str:
    """Map platform/pyserial errors to an actionable, non-sensitive hint."""
    text = str(exc).lower()
    if isinstance(exc, PermissionError) or "access is denied" in text or "permission" in text:
        return f"串口 {port} 无法打开，可能已被其他程序占用"
    if (isinstance(exc, FileNotFoundError) or "file not found" in text
            or "cannot find the file" in text or "no such file" in text):
        return f"串口 {port} 不存在或设备尚未连接"
    return f"无法打开串口 {port}，请检查设备连接、占用状态和波特率"


def validate_port(port: str) -> str:
    value = str(port or "").strip()
    if not PORT_RE.fullmatch(value):
        raise SerialProbeError("串口名称无效，只允许 COMn 或 /dev/tty*")
    return value


def validate_baud(baud: int | str) -> int:
    try:
        value = int(baud)
    except (TypeError, ValueError, OverflowError) as exc:
        raise SerialProbeError("波特率无效") from exc
    if not MIN_BAUD <= value <= MAX_BAUD:
        raise SerialProbeError(f"波特率应在 {MIN_BAUD}-{MAX_BAUD} 之间")
    return value


def _serial_module():
    try:
        import serial  # type: ignore
    except ImportError as exc:
        raise SerialProbeError("串口探测需要 pyserial，请先安装项目依赖") from exc
    return serial


def _ansi_clean(text: str) -> str:
    return re.sub(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))", "", text)


def _text(data: bytes) -> str:
    return _ansi_clean(data.decode("utf-8", "replace")).replace("\r", "")


def _quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _printf_marker(value: str) -> str:
    """Encode a marker so terminal command echo cannot mimic its frame."""
    return "".join(f"\\{ord(char):03o}" for char in value)


def _redact(text: str) -> str:
    """Remove common credentials from diagnostic output before returning it."""
    value = _SECRET_JSON_RE.sub(r"\1<redacted>\3", str(text))
    value = _SECRET_RE.sub(r"\1<redacted>", value)
    return _URL_AUTH_RE.sub(r"\1<redacted>\3", value)


def _read_for(ser: Any, seconds: float, limit: int = MAX_OUTPUT_BYTES) -> bytes:
    deadline = time.monotonic() + max(0.05, float(seconds))
    out = bytearray()
    while time.monotonic() < deadline and len(out) < limit:
        try:
            chunk = ser.read(min(4096, limit - len(out)))
        except Exception as exc:
            raise SerialProbeError("读取串口失败") from exc
        if chunk:
            out.extend(chunk)
        else:
            time.sleep(0.01)
    return bytes(out)


def _read_until_any(ser: Any, seconds: float, needles: tuple[bytes, ...],
                    limit: int = MAX_OUTPUT_BYTES) -> bytes:
    """Read until one of the expected login markers appears or the bound ends."""
    deadline = time.monotonic() + max(0.05, float(seconds))
    wanted = tuple(x.lower() for x in needles if x)
    out = bytearray()
    while time.monotonic() < deadline and len(out) < limit:
        try:
            chunk = ser.read(min(4096, limit - len(out)))
        except Exception as exc:
            raise SerialProbeError("读取串口失败") from exc
        if chunk:
            out.extend(chunk)
            lower = bytes(out).lower()
            if any(marker in lower for marker in wanted):
                return bytes(out)
        else:
            time.sleep(0.01)
    return bytes(out)


def _read_until(ser: Any, marker: bytes, deadline: float) -> bytes:
    out = bytearray()
    while time.monotonic() < deadline and len(out) < MAX_OUTPUT_BYTES:
        try:
            chunk = ser.read(min(4096, MAX_OUTPUT_BYTES - len(out)))
        except Exception as exc:
            raise SerialProbeError("读取串口失败") from exc
        if chunk:
            out.extend(chunk)
            if marker in out:
                return bytes(out)
        else:
            time.sleep(0.01)
    raise SerialProbeError("串口命令超时，未收到完整只读结果")


def _write(ser: Any, data: bytes) -> None:
    try:
        ser.write(data)
    except Exception as exc:
        raise SerialProbeError("写入串口失败") from exc


def _login(ser: Any, username: str, password: str, deadline: float | None = None) -> None:
    # Wake an already logged-in shell first.  Login prompts are handled only
    # when the board explicitly asks for them.
    if deadline is not None and time.monotonic() >= deadline:
        raise SerialProbeError("串口探测超过总耗时限制")
    _write(ser, b"\n")
    first_wait = 0.8 if deadline is None else min(0.8, max(0.05, deadline - time.monotonic()))
    transcript = _read_until_any(ser, first_wait, (b"login:", b"username:", b"password:"))
    lower = transcript.lower()
    if b"login:" not in lower and b"username:" not in lower:
        if b"password:" in lower:
            if not password:
                raise SerialProbeError("板端要求密码，请提供仅用于本次探测的密码")
            _write(ser, password.encode("utf-8") + b"\n")
            wait = 0.8 if deadline is None else min(0.8, max(0.05, deadline - time.monotonic()))
            result = _read_until_any(
                ser, wait,
                (b"login incorrect", b"authentication failure", b"login:", b"username:", b"# ", b"$ "),
            ).lower()
            if (b"login incorrect" in result or b"authentication failure" in result
                    or b"login:" in result or b"username:" in result):
                raise SerialProbeError("板端登录失败")
        return
    if not username or not USER_RE.fullmatch(username):
        raise SerialProbeError("板端要求登录，请提供仅用于本次探测的用户名")
    _write(ser, username.encode("utf-8") + b"\n")
    wait = LOGIN_TIMEOUT if deadline is None else min(LOGIN_TIMEOUT, max(0.05, deadline - time.monotonic()))
    prompt = _read_until_any(ser, wait, (b"password:", b"login:", b"username:"))
    if b"password:" not in prompt.lower():
        raise SerialProbeError("串口登录未进入密码提示")
    if len(password.encode("utf-8", "replace")) > MAX_PASSWORD_BYTES:
        raise SerialProbeError("密码长度超过限制")
    _write(ser, password.encode("utf-8") + b"\n")
    wait = LOGIN_TIMEOUT if deadline is None else min(LOGIN_TIMEOUT, max(0.05, deadline - time.monotonic()))
    result = _read_until_any(
        ser, wait,
        (b"login incorrect", b"authentication failure", b"login:", b"username:", b"# ", b"$ "),
    ).lower()
    if (b"login incorrect" in result or b"authentication failure" in result
            or b"login:" in result or b"username:" in result):
        raise SerialProbeError("板端登录失败")


def _command(ser: Any, command: str, timeout: float = COMMAND_TIMEOUT) -> str:
    token = secrets.token_hex(6)
    begin = f"__TA_BEGIN_{token}__"
    end = f"__TA_END_{token}__"
    # Do not place literal markers in the command line. Many UART consoles
    # echo the line before executing it, which can otherwise make the echo's
    # end marker look like a completed frame. Octal escapes keep the marker
    # visible only in command output.
    line = (f"printf '{_printf_marker(begin)}\\n'; {command}; "
            f"printf '{_printf_marker(end)}\\n'\n")
    _write(ser, line.encode("utf-8"))
    raw = _read_until(ser, end.encode("ascii"), time.monotonic() + timeout)
    text = _text(raw)
    # Locate the end first. A terminal may echo the command again after its
    # output, leaving a second begin marker after the end marker. Only a begin
    # that precedes this command's end marker is a valid frame boundary.
    end_at = text.find(end)
    start_at = text.rfind(begin, 0, end_at if end_at >= 0 else len(text))
    if end_at >= 0 and start_at < 0:
        # Some high-speed UART bridges can drop the first echoed line while
        # retaining the final marker. The marker is a fresh random token, so
        # the bytes before it are still from this fixed read-only command.
        return text[:end_at].strip()[-MAX_OUTPUT_BYTES:]
    if start_at < 0 or end_at < 0:
        raise SerialProbeError("串口返回缺少边界标记")
    return text[start_at + len(begin):end_at].strip()[:MAX_OUTPUT_BYTES]


def _parse_fields(outputs: dict[str, str]) -> dict[str, Any]:
    kernel = outputs.get("kernel", "").strip()
    model = ""
    compatible: list[str] = []
    for line in outputs.get("model", "").splitlines():
        if line.startswith("MODEL="):
            model = line[6:].strip()
    for line in outputs.get("compatible", "").splitlines():
        if line.startswith("COMPAT="):
            compatible = [x.strip() for x in line[7:].split() if x.strip()]
    arch = ""
    if "aarch64" in kernel.lower() or "arm64" in kernel.lower():
        arch = "aarch64"
    elif "armv7" in kernel.lower():
        arch = "arm"
    elif "x86_64" in kernel.lower():
        arch = "x86_64"
    return {"kernel": kernel, "arch": arch, "model": model, "compatible": compatible}


def probe(port: str, baud: int | str, username: str = "", password: str = "",
          include_dmesg: bool = False) -> dict[str, Any]:
    """Collect a bounded, read-only board snapshot and close the port."""
    port = validate_port(port)
    baud = validate_baud(baud)
    if username and not USER_RE.fullmatch(username):
        raise SerialProbeError("用户名格式无效")
    if not isinstance(password, str):
        raise SerialProbeError("密码格式无效")
    if len(password.encode("utf-8", "replace")) > MAX_PASSWORD_BYTES:
        raise SerialProbeError("密码长度超过限制")
    serial = _serial_module()
    commands = list(READ_ONLY_COMMANDS)
    if include_dmesg:
        commands.append(DMESG_COMMAND)
    if len(commands) > MAX_COMMANDS:
        raise SerialProbeError("只读命令集合超出上限")
    ser = None
    deadline = time.monotonic() + TOTAL_TIMEOUT
    try:
        try:
            ser = serial.Serial(port=port, baudrate=baud, timeout=READ_TIMEOUT,
                                write_timeout=1)
        except Exception as exc:
            raise SerialProbeError(_open_error(port, exc)) from exc
        try:
            ser.reset_input_buffer()
            ser.reset_output_buffer()
        except Exception:
            pass
        _login(ser, username, password, deadline=deadline)
        outputs: dict[str, str] = {}
        total_bytes = 0
        for name, command in commands:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SerialProbeError("串口探测超过总耗时限制")
            value = _command(ser, command, timeout=min(COMMAND_TIMEOUT, remaining))
            total_bytes += len(value.encode("utf-8", "replace"))
            if total_bytes > MAX_TOTAL_OUTPUT_BYTES:
                raise SerialProbeError("串口返回总量超过限制")
            outputs[name] = value
        fields = _parse_fields(outputs)
        safe_outputs = {name: _redact(value) for name, value in outputs.items()}
        fields["kernel"] = _redact(fields.get("kernel", ""))
        fields["model"] = _redact(fields.get("model", ""))
        fields["compatible"] = [_redact(value) for value in fields.get("compatible", [])]
        return {
            "read_only": True,
            "port": port,
            "baud": baud,
            "fields": fields,
            "commands": safe_outputs,
            "command_count": len(safe_outputs),
        }
    finally:
        if ser is not None:
            try:
                ser.close()
            except Exception:
                pass

