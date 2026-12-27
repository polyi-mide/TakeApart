"""Private, writable paths for native tools with restricted Windows path support."""
import hashlib
import os
import tempfile
from pathlib import Path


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
