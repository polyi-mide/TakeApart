"""Private, writable paths for native tools with restricted Windows path support."""
import hashlib
import json
import os
import tempfile
from pathlib import Path


def _truthy(value):
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _portable_build(base_dir):
    """Return whether ``base_dir`` is an explicitly built portable package."""
    if _truthy(os.environ.get("TAKEAPART_PORTABLE")):
        return True
    try:
        marker = Path(base_dir) / "data" / "build.json"
        if not marker.is_file() or marker.stat().st_size > 256 * 1024:
            return False
        payload = json.loads(marker.read_text(encoding="utf-8"))
        return isinstance(payload, dict) and bool(payload.get("portable"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return False


def app_data_dir(base_dir=None):
    """Return the writable runtime data root without polluting the source tree.

    ``TAKEAPART_DATA_DIR`` is an explicit override for CI and managed installs.
    Portable release bundles keep their relative ``data`` directory so the whole
    bundle remains movable.  A source checkout uses the per-user application
    data directory.  Test mode keeps the historical project directory because
    the smoke harness intentionally reads ``data/session.token``.
    """
    base = Path(base_dir or Path(__file__).resolve().parent.parent).absolute()
    override = str(os.environ.get("TAKEAPART_DATA_DIR") or "").strip()
    if override:
        root = Path(os.path.expandvars(override)).expanduser()
        if not root.is_absolute():
            raise RuntimeError("TAKEAPART_DATA_DIR 必须是绝对路径")
    elif _truthy(os.environ.get("TAKEAPART_TEST")):
        root = base / "data"
    elif _portable_build(base):
        root = base / "data"
    elif os.name == "nt":
        parent = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        root = Path(parent) / "TakeApart" / "data"
    else:
        parent = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
        root = Path(parent) / "TakeApart" / "data"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def compatible(path):
    path = Path(path)
    return str(path).isascii() and not any(part.startswith(".") for part in path.parts)


def runtime_dir():
    candidates = [os.getenv("LOCALAPPDATA"), tempfile.gettempdir(), Path.home() / "AppData/Local"]
    errors = []
    for base in candidates:
        if not base:
            continue
        root = Path(base).absolute() / "TakeApart" / "runtime"
        try:
            if os.name == "nt" and not compatible(root):
                root.mkdir(parents=True, exist_ok=True)
                import ctypes
                buf = ctypes.create_unicode_buffer(32768)
                n = ctypes.windll.kernel32.GetShortPathNameW(str(root), buf, len(buf))
                if not 0 < n < len(buf) or not compatible(buf.value):
                    continue
                root = Path(buf.value)
            root.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tempfile.TemporaryFile(dir=root):
                pass
            return root
        except OSError as exc:
            errors.append(str(exc))
    raise RuntimeError("找不到可写的 ASCII 工作目录，请将 TEMP 指向可写英文目录。" + " ".join(errors))


def directory_alias(directory):
    """Return a stable alias per source. Never replace a junction owned by another install."""
    source = Path(directory).absolute()
    if compatible(source):
        return source
    key = hashlib.sha256(os.fsencode(os.path.normcase(str(source)))).hexdigest()[:24]
    link = runtime_dir() / ("dir-" + key)
    if not link.exists():
        try:
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(str(source), str(link))
            else:
                link.symlink_to(source, target_is_directory=True)
        except OSError:
            if not link.exists():
                raise
    if not link.samefile(source):
        raise OSError(f"工作目录联接与目标不符: {link}")
    return link
