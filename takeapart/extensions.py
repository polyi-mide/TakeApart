"""Bounded read-only extension contract.

Extensions are registered by trusted in-process code.  They never receive an
arbitrary path or file object.  The registry resolves one existing file below
an explicitly supplied root, exposes only bounded reads, and collects bounded
JSON evidence.  There is deliberately no dynamic import or HTTP registration
path in this module.
"""

from __future__ import annotations

import json
import itertools
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path, PurePath

from .safe_text import safe_text, safe_int

MAX_EXTENSIONS = 64
MAX_INPUT_BYTES = 16 * 1024 * 1024 * 1024
MAX_OUTPUT_ITEMS = 256
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_ITEM_BYTES = 64 * 1024
MAX_ROOTS = 16
MAX_READ_CALLS = 512
# A read-only extension is trusted code, but every read boundary still gets a
# monotonic deadline.  This prevents a runner that repeatedly performs I/O
# from occupying the API thread forever.  A runner that never returns or reads
# remains visible as a trusted in-process limitation and is handled by the
# server's concurrency gate.
MAX_EXTENSION_SECONDS = 10.0
_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
_STANDARD_PATH_TYPES = tuple({type(Path()), type(PurePath())})


class ExtensionError(RuntimeError):
    """A malformed or out-of-policy extension request."""


def _bounded_int(value, default, maximum, minimum=1):
    number = safe_int(value, None, minimum=minimum, maximum=maximum)
    if number is None:
        number = safe_int(default, minimum, minimum=minimum, maximum=maximum)
    return number if number is not None else minimum


def _safe_json(value, limit=MAX_ITEM_BYTES, depth=0):
    """Copy a JSON-like provider value without invoking custom stringifiers."""
    limit = safe_int(limit, MAX_ITEM_BYTES, minimum=0, maximum=MAX_ITEM_BYTES) or 0
    if depth >= 8:
        return "<nested>"
    if value is None or type(value) in (bool, int):
        return value
    if type(value) is float:
        return value if value == value and abs(value) != float("inf") else None
    if isinstance(value, str):
        return safe_text(value, limit, clean=True)
    if isinstance(value, (bytes, bytearray, memoryview)):
        # Do not call bytes(value) on a bytearray subclass. Its __bytes__ may
        # allocate an unbounded copy before the result is truncated. A bounded
        # buffer view reads only the prefix needed for UTF-8 conversion.
        try:
            bounded = memoryview(value)[:limit * 4].tobytes()
        except Exception:
            return ""
        return safe_text(bounded, limit, clean=True)
    if type(value) is dict:
        result = {}
        try:
            items = iter(value.items())
        except Exception:
            return {}
        for _ in range(64):
            try:
                key, item = next(items)
            except StopIteration:
                break
            except Exception:
                break
            key_text = safe_text(key, 128, clean=True)
            if key_text:
                result[key_text] = _safe_json(item, limit, depth + 1)
        return result
    if type(value) in (list, tuple):
        out = []
        try:
            items = iter(value)
        except Exception:
            return out
        for _ in range(64):
            try:
                item = next(items)
            except StopIteration:
                break
            except Exception:
                break
            out.append(_safe_json(item, limit, depth + 1))
        return out
    return safe_text(value, 128, clean=True)


@dataclass(frozen=True)
class ExtensionSpec:
    name: str
    version: str = "1"
    input_types: tuple[str, ...] = ()
    max_input_bytes: int = MAX_INPUT_BYTES
    max_output_items: int = MAX_OUTPUT_ITEMS
    max_output_bytes: int = MAX_OUTPUT_BYTES
    evidence_kind: str = "extension"

    def __post_init__(self):
        name = safe_text(self.name, 64, strip=True, clean=True)
        if not _NAME_RE.fullmatch(name):
            raise ExtensionError("扩展名必须是小写字母开头的安全标识")
        if isinstance(self.input_types, str):
            raw_types = (self.input_types,)
        else:
            try:
                raw_types = itertools.islice(iter(self.input_types or ()), 16)
            except Exception:
                raw_types = ()
        types = tuple(safe_text(item, 32, strip=True, clean=True)
                      for item in raw_types)
        if any(not item or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", item) for item in types):
            raise ExtensionError("扩展输入类型无效")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "version", safe_text(self.version, 24, strip=True, clean=True) or "1")
        object.__setattr__(self, "input_types", types)
        object.__setattr__(self, "max_input_bytes",
                           _bounded_int(self.max_input_bytes, MAX_INPUT_BYTES, MAX_INPUT_BYTES))
        object.__setattr__(self, "max_output_items",
                           _bounded_int(self.max_output_items, MAX_OUTPUT_ITEMS, MAX_OUTPUT_ITEMS))
        object.__setattr__(self, "max_output_bytes",
                           _bounded_int(self.max_output_bytes, MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES))
        object.__setattr__(self, "evidence_kind",
                           safe_text(self.evidence_kind, 48, strip=True, clean=True) or "extension")

    def as_dict(self):
        return {"name": self.name, "version": self.version,
                "input_types": list(self.input_types),
                "max_input_bytes": self.max_input_bytes,
                "max_output_items": self.max_output_items,
                "max_output_bytes": self.max_output_bytes,
                "evidence_kind": self.evidence_kind,
                "read_only": True}


class ReadonlyInput:
    """A bounded read view handed to one extension invocation."""

    def __init__(self, path: Path, limit: int):
        self._path = path
        self._limit = _bounded_int(limit, MAX_INPUT_BYTES, MAX_INPUT_BYTES)
        self._read_calls = 0
        self._total_read = 0
        self._deadline = time.monotonic() + MAX_EXTENSION_SECONDS
        try:
            # Keep one validated descriptor for the invocation. Re-opening by
            # pathname on every read creates a symlink/race window where an
            # attacker could replace the allowed file with another target.
            self._stream = path.open("rb")
            self._size = int(os.fstat(self._stream.fileno()).st_size)
        except (OSError, ValueError, TypeError) as exc:
            raise ExtensionError("扩展输入无法打开") from exc

    @property
    def name(self):
        return self._path.name

    @property
    def size(self):
        return self._size

    def read(self, offset=0, size=None):
        if time.monotonic() > self._deadline:
            raise ExtensionError("扩展执行超过时间预算")
        if self._read_calls >= MAX_READ_CALLS:
            raise ExtensionError("扩展读取次数超过预算")
        offset = safe_int(offset, None, minimum=0, maximum=self._limit)
        if offset is None:
            raise ExtensionError("扩展读取偏移无效")
        if offset < 0 or offset > self._limit:
            raise ExtensionError("扩展读取偏移超出预算")
        remaining = max(0, self._limit - offset)
        if size is None:
            size = remaining
        size = safe_int(size, None, minimum=0, maximum=remaining)
        if size is None:
            raise ExtensionError("扩展读取长度无效")
        if self._total_read + size > self._limit:
            raise ExtensionError("扩展累计读取量超过预算")
        self._read_calls += 1
        try:
            self._stream.seek(offset)
            data = self._stream.read(size)
        except (OSError, ValueError) as exc:
            raise ExtensionError("扩展输入读取失败") from exc
        self._total_read += len(data)
        return data

    def close(self):
        try:
            self._stream.close()
        except (OSError, ValueError):
            pass

    @property
    def read_calls(self):
        return self._read_calls

    @property
    def total_read_bytes(self):
        return self._total_read


class EvidenceSink:
    """Bounded evidence collector passed to a read-only extension."""

    def __init__(self, spec: ExtensionSpec):
        self.spec = spec
        self.items = []
        self.truncated = False
        self._bytes = 0

    def add(self, item):
        if len(self.items) >= self.spec.max_output_items:
            self.truncated = True
            return False
        safe = _safe_json(item)
        try:
            encoded = json.dumps(safe, ensure_ascii=False, allow_nan=False,
                                 separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, OverflowError):
            self.truncated = True
            return False
        if self._bytes + len(encoded) > self.spec.max_output_bytes:
            self.truncated = True
            return False
        self.items.append(safe)
        self._bytes += len(encoded)
        return True


class ReadonlyExtensionRegistry:
    def __init__(self, roots=()):
        if isinstance(roots, (str, bytes, os.PathLike)):
            raw_roots = (roots,)
        else:
            try:
                raw_roots = itertools.islice(iter(roots or ()), MAX_ROOTS)
            except Exception:
                raw_roots = ()
        resolved = []
        for item in raw_roots:
            # Avoid invoking a provider-defined __bool__ while filtering.  The
            # resolver performs the strict type and existence checks.
            if item is None or (type(item) is str and item == "") or (type(item) is bytes and item == b""):
                continue
            resolved.append(self._resolve_root(item))
        self._roots = tuple(resolved)
        self._entries = {}

    @staticmethod
    def _resolve_root(value):
        if type(value) not in (str, bytes) and type(value) not in _STANDARD_PATH_TYPES:
            raise ExtensionError("扩展根目录类型无效")
        try:
            root = Path(value).expanduser().resolve(strict=True)
        except Exception as exc:
            raise ExtensionError("扩展根目录无法解析") from exc
        if not root.is_dir():
            raise ExtensionError("扩展根目录不是目录")
        return root

    def register(self, spec: ExtensionSpec, runner):
        if not isinstance(spec, ExtensionSpec) or not callable(runner):
            raise ExtensionError("扩展必须提供 ExtensionSpec 和可调用的只读 runner")
        if len(self._entries) >= MAX_EXTENSIONS and spec.name not in self._entries:
            raise ExtensionError("扩展数量超过上限")
        if spec.name in self._entries:
            raise ExtensionError("扩展名已注册")
        self._entries[spec.name] = (spec, runner)
        return spec

    def describe(self):
        return [self._entries[name][0].as_dict() for name in sorted(self._entries)]

    def _resolve_input(self, path, spec):
        if not self._roots:
            raise ExtensionError("未配置扩展允许根目录")
        if type(path) not in (str, bytes) and type(path) not in _STANDARD_PATH_TYPES:
            raise ExtensionError("扩展输入路径类型无效")
        try:
            target = Path(path).expanduser().resolve(strict=True)
        except Exception as exc:
            raise ExtensionError("扩展输入无法解析") from exc
        if not target.is_file():
            raise ExtensionError("扩展输入不是普通文件")
        if not any(target == root or root in target.parents for root in self._roots):
            raise ExtensionError("扩展输入不在允许根目录")
        if spec.input_types:
            suffix = target.suffix.lower().lstrip(".")
            if suffix not in {item.casefold().lstrip(".") for item in spec.input_types}:
                raise ExtensionError("扩展输入类型不匹配")
        try:
            size = target.stat().st_size
        except OSError as exc:
            raise ExtensionError("扩展输入无法读取元数据") from exc
        if size > spec.max_input_bytes:
            raise ExtensionError("扩展输入超过资源预算")
        return target

    def run(self, name, path):
        key = safe_text(name, 64, strip=True, clean=True)
        entry = self._entries.get(key)
        if entry is None:
            raise ExtensionError("未知扩展")
        spec, runner = entry
        target = self._resolve_input(path, spec)
        source = ReadonlyInput(target, spec.max_input_bytes)
        sink = EvidenceSink(spec)
        try:
            runner(source, sink)
        except ExtensionError:
            raise
        except Exception as exc:
            raise ExtensionError("扩展执行失败") from exc
        finally:
            source.close()
        return {"extension": spec.as_dict(),
                "input": {"name": source.name, "size": source.size,
                          "read_calls": source.read_calls,
                          "read_bytes": source.total_read_bytes},
                "evidence": sink.items, "truncated": sink.truncated}


__all__ = ["ExtensionError", "ExtensionSpec", "ReadonlyInput", "EvidenceSink",
           "ReadonlyExtensionRegistry"]
