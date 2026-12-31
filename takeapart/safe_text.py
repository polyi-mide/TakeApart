"""Small, allocation-bounded text coercion helpers.

Analysis providers and model responses are untrusted.  Calling ``str(value)``
on an arbitrary object can execute attacker-controlled code or create a huge
temporary string before the caller gets a chance to truncate it.  The helpers
below accept common scalar values directly and deliberately refuse custom
objects.  Exception arguments are retained only when they are already safe
scalar values.
"""

from __future__ import annotations

import math
import os
import re
from pathlib import Path, PurePath


_STANDARD_PATH_TYPES = tuple({type(Path()), type(PurePath())})
_INTEGER_RE = re.compile(r"^[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+)$")


def _cap(value, default):
    result = safe_int(value, None, minimum=0)
    if result is None:
        result = safe_int(default, 0, minimum=0)
    return result


def safe_int(value, default=None, *, minimum=None, maximum=None):
    """Parse a bounded integer without invoking provider-defined conversions."""
    if type(value) is bool:
        result = default
    elif type(value) is int:
        result = value
    elif type(value) is str:
        text = value.strip()[:128]
        if not _INTEGER_RE.fullmatch(text):
            result = default
        else:
            try:
                result = int(text, 0 if text.lower().lstrip("+").lstrip("-").startswith("0x") else 10)
            except (TypeError, ValueError, OverflowError):
                result = default
    elif type(value) is bytes:
        try:
            result = safe_int(value.decode("ascii", "strict"), default,
                              minimum=minimum, maximum=maximum)
        except (UnicodeDecodeError, ValueError):
            result = default
    else:
        result = default
    if result is None:
        return None
    if minimum is not None and result < minimum:
        return default
    if maximum is not None and result > maximum:
        return default
    return result


def safe_float(value, default=None, *, minimum=None, maximum=None):
    """Parse a finite float without invoking provider-defined conversions."""
    if type(value) is bool:
        result = default
    elif type(value) in (int, float):
        try:
            result = float(value)
        except (TypeError, ValueError, OverflowError):
            result = default
    elif type(value) is str:
        try:
            result = float(value.strip()[:128])
        except (TypeError, ValueError, OverflowError):
            result = default
    else:
        result = default
    if result is None or not math.isfinite(result):
        return default
    if minimum is not None and result < minimum:
        return minimum
    if maximum is not None and result > maximum:
        return maximum
    return result


def _scalar_text(value, cap):
    if value is None:
        return ""
    if isinstance(value, str):
        # A str subclass may override __getitem__ or __str__.  Call the
        # built-in descriptor explicitly so truncation cannot execute a
        # provider-defined method.
        try:
            base_text = str.__str__(value)
            return str.__getitem__(base_text, slice(0, cap))
        except Exception:
            return ""
    if type(value) is bytes:
        # Decode only the bounded prefix.  This never materialises a complete
        # attacker-controlled bytes object as text.
        try:
            bounded = memoryview(value)[:cap * 4].tobytes()
        except Exception:
            return ""
        return bounded.decode("utf-8", "replace")[:cap]
    if type(value) is bool:
        return "True" if value else "False"
    if type(value) is int:
        # Avoid asking Python to render an attacker-controlled multi-megabyte
        # integer.  Addresses and ordinary counters are far below this cap.
        if value.bit_length() > max(128, min(cap * 3, 12_000)):
            return "<int>"[:cap]
        try:
            return str(value)[:cap]
        except (ValueError, OverflowError):
            return "<int>"[:cap]
    if type(value) is float:
        if not math.isfinite(value):
            return ""
        return repr(value)[:cap]
    if type(value) in _STANDARD_PATH_TYPES:
        # pathlib paths use the standard implementation and are bounded before
        # they enter the report.  Arbitrary PathLike implementations are not
        # invoked because their __fspath__ may be attacker-controlled.
        try:
            return type(value).__str__(value)[:cap]
        except Exception:
            return ""
    if isinstance(value, BaseException):
        parts = []
        try:
            raw_args = BaseException.args.__get__(value, type(value))
        except Exception:
            raw_args = ()
        for item in tuple(raw_args or ())[:4]:
            if type(item) in (str, bytes, bool, int, float):
                piece = _scalar_text(item, cap)
                if piece:
                    parts.append(piece)
        return ": ".join(parts)[:cap]
    # A type marker is deterministic and does not execute the object's custom
    # ``__str__``.  It keeps malformed-but-present provider rows distinguishable
    # without copying arbitrary object contents into a report.
    try:
        value_type = type(value)
        # The default object representation is bounded and does not execute
        # provider code.  A class with any custom __str__ is rejected instead
        # of guessing whether that method is expensive or side-effectful.
        if getattr(value_type, "__str__", object.__str__) is not object.__str__:
            return ""
        name = value_type.__name__
    except Exception:
        return ""
    return ("<" + str(name) + ">")[:cap]


def safe_text(value, limit=1024, *, strip=False, clean=False):
    """Return bounded text without invoking an arbitrary object's ``__str__``."""
    cap = _cap(limit, 1024)
    if cap == 0:
        return ""
    text = _scalar_text(value, cap)
    if clean:
        text = text.replace("\x00", "")
        text = "".join(ch for ch in text if ord(ch) >= 0x20 or ch in "\t\r\n")
    if strip:
        text = text.strip()
    return text[:cap]


def bounded_text(value, limit=1024, *, strip=False, clean=False):
    """Alias used at boundaries where a descriptive name is useful."""
    return safe_text(value, limit, strip=strip, clean=clean)


__all__ = ["safe_text", "bounded_text", "safe_int", "safe_float"]
