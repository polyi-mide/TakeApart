"""模型文件通用静态解析（只读，纯标准库，不执行模型中的任何代码）。

覆盖 GGUF / safetensors / ONNX / Pickle / PyTorch zip / TFLite / RKNN /
ncnn / HDF5 / NPY / NPZ / Paddle / CoreML / 旧版 GGML，未知格式走通用探测
（熵、内嵌签名、字符串）。所有读取都有边界检查。
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import math
import mmap
import os
import pickletools
import re
import struct
import time
import zipfile
from collections import Counter
from pathlib import Path

MAX_TENSOR_ROWS = 30000
MAX_META_ROWS = 4000
MAX_FINDINGS = 200
MAX_EVENTS = 300
MAX_GLOBALS = 300
MAX_STORAGES = 5000
MAX_ZIP_MEMBERS = 100_000
MAX_ZIP_CENTRAL_BYTES = 64 * 1024 * 1024
MAX_EXT_OPS = 50
MAX_GGUF_HEADERS = 20_000
MAX_GGUF_ARRAY_ITEMS = 200_000
MAX_GGUF_TOTAL_ITEMS = 500_000
MAX_GGUF_TOTAL_STR_BYTES = 128 * 1024 * 1024
MAX_ONNX_PB_FIELDS = 500_000
MAX_TFLITE_TABLE_STEPS = 400_000
MAX_ZIP_RATIO = 120.0
MAX_ZIP_TOTAL_UNCOMPRESSED = 8 * 1024 ** 3
MAX_PARSE_BUDGET_SECONDS = 30.0
MAX_SAFETENSORS_HEADER_BYTES = 32 * 1024 * 1024


class ModelParseBudget:
    """Unified resource budget (steps, decoded bytes, wall time) for untrusted model parsers."""

    __slots__ = ("max_steps", "max_bytes", "deadline", "steps", "decoded_bytes", "label")

    def __init__(self, label: str, *, max_steps: int = 500_000,
                 max_bytes: int = 128 * 1024 * 1024,
                 max_seconds: float = MAX_PARSE_BUDGET_SECONDS):
        self.label = label
        self.max_steps = int(max_steps)
        self.max_bytes = int(max_bytes)
        self.deadline = time.monotonic() + float(max_seconds)
        self.steps = 0
        self.decoded_bytes = 0

    def tick(self, steps: int = 1, nbytes: int = 0):
        self.steps += int(steps)
        if self.steps > self.max_steps:
            raise ValueError(f"{self.label} 结构条目/遍历步数超过安全预算上限 ({self.max_steps:,})")
        if nbytes:
            self.decoded_bytes += int(nbytes)
            if self.decoded_bytes > self.max_bytes:
                raise ValueError(f"{self.label} 元数据解码体积超过安全预算上限")
        if (self.steps & 4095) == 0 and time.monotonic() > self.deadline:
            raise ValueError(f"{self.label} 解析超过安全时间预算，已中止")
# Shape metadata is untrusted.  Saturating parameter counts prevents a small
# header containing enormous dimensions from forcing huge Python integers or
# expensive decimal formatting.
MAX_PARAM_COUNT = (1 << 63) - 1
MAX_SHAPE_DIM = 1 << 32
MAX_PICKLE_ARG_BYTES = 16 * 1024 * 1024
MAX_PICKLE_FILE_BYTES = 64 * 1024 * 1024
MAX_PADDLE_VARS = 30_000
MAX_PADDLE_OPS = 30_000

_FORMAT_LABELS = {
    "gguf": "GGUF 模型（llama.cpp）",
    "ggml": "GGML 旧格式（llama.cpp 早期）",
    "safetensors": "Safetensors 权重",
    "onnx": "ONNX 计算图",
    "pickle": "Python Pickle（反序列化可执行代码）",
    "torch_zip": "PyTorch 检查点（zip）",
    "tflite": "TensorFlow Lite",
    "rknn": "Rockchip RKNN",
    # RKLLM is a vendor-specific container whose public header is not stable
    # across releases.  We only identify the extension and never claim that
    # the bytes have been structurally decoded.
    "rkllm": "Rockchip RKLLM（仅扩展名识别）",
    "ncnn_param": "ncnn 模型参数",
    "ncnn_bin": "ncnn 权重",
    "hdf5": "HDF5 / Keras",
    "npy": "NumPy 数组",
    "npz": "NumPy 压缩包",
    "paddle_proto": "PaddlePaddle 模型（protobuf）",
    "paddle_params": "PaddlePaddle 推理权重（pdiparams）",
    "protobuf": "Protobuf 容器",
    "zip": "ZIP 容器",
    "unknown": "未识别二进制",
}

GGUF_META_TYPES = {
    0: "UINT8", 1: "INT8", 2: "UINT16", 3: "INT16", 4: "UINT32",
    5: "INT32", 6: "FLOAT32", 7: "BOOL", 8: "STRING", 9: "ARRAY",
    10: "UINT64", 11: "INT64", 12: "FLOAT64",
}
GGUF_META_FMT = {
    0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i",
    6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d",
}

GGML_TYPES = {
    0: ("F32", 1, 4), 1: ("F16", 1, 2), 2: ("Q4_0", 32, 18), 3: ("Q4_1", 32, 20),
    6: ("Q5_0", 32, 22), 7: ("Q5_1", 32, 24), 8: ("Q8_0", 32, 34), 9: ("Q8_1", 32, 36),
    10: ("Q2_K", 256, 84), 11: ("Q3_K", 256, 110), 12: ("Q4_K", 256, 144),
    13: ("Q5_K", 256, 176), 14: ("Q6_K", 256, 210), 15: ("Q8_K", 256, 292),
    16: ("IQ2_XXS", 256, 66), 17: ("IQ2_XS", 256, 74), 18: ("IQ3_XXS", 256, 98),
    19: ("IQ1_S", 256, 50), 20: ("IQ4_NL", 32, 18), 21: ("IQ3_S", 256, 110),
    22: ("IQ2_S", 256, 82), 23: ("IQ4_XS", 256, 136), 24: ("I8", 1, 1),
    25: ("I16", 1, 2), 26: ("I32", 1, 4), 27: ("I64", 1, 8), 28: ("F64", 1, 8),
    29: ("IQ1_M", 256, 56), 30: ("BF16", 1, 2),
    31: ("Q4_0_4_4", 32, 18), 32: ("Q4_0_4_8", 32, 18), 33: ("Q4_0_8_8", 32, 18),
    34: ("TQ1_0", 256, 54), 35: ("TQ2_0", 256, 66),
    36: ("IQ4_NL_4_4", 32, 18), 37: ("IQ4_NL_4_8", 32, 18), 38: ("IQ4_NL_8_8", 32, 18),
}

GGUF_FTYPE = {
    0: "ALL_F32", 1: "MOSTLY_F16", 2: "MOSTLY_Q4_0", 3: "MOSTLY_Q4_1",
    7: "MOSTLY_Q8_0", 8: "MOSTLY_Q5_0", 9: "MOSTLY_Q5_1", 10: "MOSTLY_Q2_K",
    11: "MOSTLY_Q3_K_S", 12: "MOSTLY_Q3_K_M", 13: "MOSTLY_Q3_K_L",
    14: "MOSTLY_Q4_K_S", 15: "MOSTLY_Q4_K_M", 16: "MOSTLY_Q5_K_S",
    17: "MOSTLY_Q5_K_M", 18: "MOSTLY_Q6_K", 19: "MOSTLY_IQ2_XXS",
    20: "MOSTLY_IQ2_XS", 21: "MOSTLY_Q2_K_S", 22: "MOSTLY_IQ3_XS",
    23: "MOSTLY_IQ3_XXS", 24: "MOSTLY_IQ1_S", 25: "MOSTLY_IQ4_NL",
    26: "MOSTLY_IQ3_S", 27: "MOSTLY_IQ3_M", 28: "MOSTLY_IQ2_S",
    29: "MOSTLY_IQ2_M", 30: "MOSTLY_IQ4_XS", 31: "MOSTLY_IQ1_M",
    32: "MOSTLY_BF16",
}

ONNX_DTYPES = {
    1: ("FLOAT", 4), 2: ("UINT8", 1), 3: ("INT8", 1), 4: ("UINT16", 2),
    5: ("INT16", 2), 6: ("INT32", 4), 7: ("INT64", 8), 8: ("STRING", 0),
    9: ("BOOL", 1), 10: ("FLOAT16", 2), 11: ("DOUBLE", 8), 12: ("UINT32", 4),
    13: ("UINT64", 8), 14: ("COMPLEX64", 8), 15: ("COMPLEX128", 16),
    16: ("BFLOAT16", 2), 17: ("FLOAT8E4M3FN", 1), 18: ("FLOAT8E4M3FNUZ", 1),
    19: ("FLOAT8E5M2", 1), 20: ("FLOAT8E5M2FNUZ", 1),
}

_DANGEROUS_EXACT = {
    "os.system", "os.popen", "os.execv", "os.execve", "os.execvp", "os.execvpe",
    "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe", "os.spawnv",
    "os.spawnve", "os.spawnvp", "os.spawnvpe", "os.startfile", "os.fork", "os._exit",
    "posix.system", "posix.popen", "posix.fork", "posix._exit",
    # Windows' native ``nt`` module is what pickle emits for many ``os``
    # calls on Windows.  Keep process execution and destructive filesystem
    # operations at the same severity as their POSIX counterparts so a
    # platform-dependent pickle cannot downgrade the audit result.
    "nt.system", "nt.popen", "nt.startfile", "nt._exit",
    "nt.unlink", "nt.remove", "nt.rmdir", "nt.rename", "nt.replace",
    "nt.mkdir", "nt.makedirs",
    "_winapi.CreateProcess", "_winapi.CreateProcessAsUser",
    "subprocess.Popen", "subprocess.call", "subprocess.run",
    "subprocess.check_call", "subprocess.check_output",
    "subprocess.getoutput", "subprocess.getstatusoutput",
    "eval", "exec", "compile", "__import__",
    "builtins.eval", "builtins.exec", "builtins.compile", "builtins.__import__",
    "builtins.breakpoint",
    "__builtin__.eval", "__builtin__.exec", "__builtin__.compile", "__builtin__.__import__",
    "importlib.import_module", "importlib.__import__",
    "runpy.run_path", "runpy.run_module", "runpy._run_module_code",
    "pty.spawn", "commands.getoutput", "commands.getstatusoutput",
    "platform.popen", "platform.system",
    "code.interact", "code.InteractiveInterpreter", "code.InteractiveConsole", "code.compile_command",
    "pdb.run", "pdb.runeval", "pdb.runcall", "pdb.set_trace",
    "webbrowser.open", "webbrowser.open_new", "webbrowser.open_new_tab",
    "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell",
    "idlelib.run.Executive.runcode",
}
_DANGEROUS_PREFIX = (
    "os.exec", "os.spawn", "posix.exec", "posix.spawn", "nt.exec", "nt.spawn",
    "_winapi.", "subprocess.",
    "importlib.", "runpy.", "pty.", "command.", "commands.",
)
_SUSPICIOUS_EXACT = {
    "builtins.getattr", "builtins.setattr", "builtins.globals", "builtins.locals",
    "builtins.vars", "builtins.open", "builtins.delattr",
    "__builtin__.getattr", "__builtin__.setattr", "__builtin__.globals", "__builtin__.locals",
    "__builtin__.vars", "__builtin__.open",
    "sys.modules", "io.open", "_io.open",
    "os.unlink", "os.remove", "posix.unlink", "posix.remove", "nt.unlink", "nt.remove",
    "getattr", "setattr", "globals", "locals", "vars",
    "operator.methodcaller", "operator.attrgetter", "operator.itemgetter",
    "functools.reduce", "functools.partial", "types.FunctionType",
    "types.CodeType", "ctypes.CDLL", "ctypes.WinDLL", "ctypes.cdll",
    "ctypes.LoadLibrary", "socket.socket", "socket.create_connection",
    "marshal.loads", "codecs.decode", "pickle.loads", "pickle.load",
    "torch.load", "joblib.load", "dill.loads",
}
_SUSPICIOUS_ROOTS = {
    "socket", "ctypes", "multiprocessing", "pty", "commands", "importlib",
    "runpy", "operator", "functools", "msvcrt", "winreg", "shutil",
}
_ALLOW_ROOTS = {
    "torch", "numpy", "scipy", "collections", "builtins", "_codecs",
    "argparse", "datetime", "pathlib", "enum", "functools", "itertools",
    "copy", "copyreg", "types", "pickle", "pandas", "sklearn", "transformers",
    "google", "tensorflow", "paddle", "six", "typing", "abc", "io", "re",
    "json", "decimal", "fractions", "uuid", "random", "string", "struct",
    "codecs", "warnings", "contextlib", "dataclasses", "os", "posix",
    "sys", "time", "_io", "_pickle", "pkg_resources", "packaging",
}
_SAFE_BUILTINS = {
    "set", "slice", "bytes", "bytearray", "complex", "dict", "frozenset",
    "list", "tuple", "int", "float", "str", "bool", "object", "range",
}
_ALLOW_ROOTS = _ALLOW_ROOTS - {"os", "posix", "sys"}


def _clip(s, n=400):
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


def _prod(seq):
    n = 1
    for x in seq:
        try:
            value = int(x)
        except (TypeError, ValueError, OverflowError):
            return 0
        if value <= 0:
            return 0
        if isinstance(value, int) and value.bit_length() > 63:
            return MAX_PARAM_COUNT
        if n > MAX_PARAM_COUNT // value:
            return MAX_PARAM_COUNT
        n *= value
    return n


def _bounded_shape(values, limit=12):
    """Return a small, sane shape summary for untrusted model metadata."""
    out = []
    try:
        for raw in values or ():
            if len(out) >= limit:
                break
            value = int(raw)
            if value < 0 or value > MAX_SHAPE_DIM:
                return []
            out.append(value)
    except (TypeError, ValueError, OverflowError):
        return []
    return out


def _align(n, a):
    return ((n + a - 1) // a) * a


def _fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024


def _entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    h = 0.0
    for c in counts.values():
        p = c / total
        h -= p * math.log2(p)
    return round(h, 3)


# ------------------------------ 探测 ------------------------------

def _read_head(path, n=65536):
    with open(path, "rb") as f:
        return f.read(n)


def _preflight_zip(path, max_members=MAX_ZIP_MEMBERS, *, check_ratios=False):
    size = Path(path).stat().st_size
    tail_len = min(size, 65_557)
    with open(path, "rb") as f:
        f.seek(size - tail_len)
        tail = f.read(tail_len)
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        raise ValueError("ZIP 缺少有效的结束目录")
    members = int.from_bytes(tail[pos + 10:pos + 12], "little")
    central_size = int.from_bytes(tail[pos + 12:pos + 16], "little")
    central_offset = int.from_bytes(tail[pos + 16:pos + 20], "little")
    if members == 0xffff or central_size == 0xffffffff or central_offset == 0xffffffff:
        raise ValueError("暂不支持超大 ZIP64 中央目录")
    if members > max_members or central_size > MAX_ZIP_CENTRAL_BYTES:
        raise ValueError("ZIP 中央目录超过安全上限")
    if central_offset + central_size > size:
        raise ValueError("ZIP 中央目录越界")
    if check_ratios:
        total_uncompressed = 0
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                usize = int(info.file_size or 0)
                csize = max(1, int(info.compress_size or 0))
                total_uncompressed += usize
                if total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED:
                    raise ValueError("ZIP/NPZ 解压后总大小超过安全上限（疑似压缩炸弹）")
                if usize > 1024 * 1024 and (usize / csize) > MAX_ZIP_RATIO:
                    raise ValueError(
                        f"ZIP/NPZ 成员 {info.filename[:80]} 压缩比异常 ({usize // csize}x > {int(MAX_ZIP_RATIO)}x)，已拒绝"
                    )


def _zip_kind(p):
    try:
        _preflight_zip(p)
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
    except Exception:
        return None
    lower = [n.lower() for n in names]
    if any(n.endswith("data.pkl") or n.endswith("constants.pkl") for n in lower):
        return "torch_zip"
    if any(n.endswith(".npy") for n in lower):
        return "npz"
    return "zip"


def _looks_like_safetensors(head, size):
    if len(head) < 10:
        return False
    hlen = struct.unpack_from("<Q", head, 0)[0]
    if hlen <= 2 or hlen > 100 * 1024 * 1024 or hlen > size - 8:
        return False
    return head[8:9] == b"{"


_PICKLE_V01_STARTERS = frozenset({
    "GLOBAL", "INST", "MARK", "EMPTY_DICT", "EMPTY_LIST", "EMPTY_TUPLE",
    "DICT", "LIST", "TUPLE", "INT", "BININT", "BININT1", "BININT2",
    "STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE",
    "FLOAT", "BINFLOAT", "LONG", "NONE",
})


def _looks_like_pickle_v01(head, size):
    """Detect protocol 0/1 pickle streams (which lack the 0x80 PROTO header)."""
    if not head or size <= 0:
        return False
    sample = head[:4096]
    ops = 0
    first = ""
    saw_stop = False
    try:
        for op, _arg, _pos in pickletools.genops(_PickleGuardedReader(io.BytesIO(sample))):
            if not first:
                first = op.name
                if first not in _PICKLE_V01_STARTERS:
                    return False
            ops += 1
            if op.name == "STOP":
                saw_stop = True
                break
            if ops >= 64:
                break
    except Exception as exc:
        msg = str(exc).lower()
        if size > len(sample) and ops >= 3 and ("exhausted" in msg or "eof" in msg or "not enough" in msg or "no newline" in msg):
            return True
        return False
    return (saw_stop and ops >= 2) or (ops >= 3 and size > len(sample))


def _detect(p: Path, size: int):
    """返回 (format_id, label, is_model)。"""
    head = _read_head(p)
    if head[:4] == b"GGUF":
        return "gguf", _FORMAT_LABELS["gguf"], True
    if head[:4] in (b"ggml", b"ggjt", b"ggmf", b"ggla"):
        return "ggml", _FORMAT_LABELS["ggml"], True
    if head[:4] == b"RKNN":
        return "rknn", _FORMAT_LABELS["rknn"], True
    if len(head) >= 8 and head[4:8] == b"TFL3":
        return "tflite", _FORMAT_LABELS["tflite"], True
    if head[:8] == b"\x89HDF\r\n\x1a\n":
        return "hdf5", _FORMAT_LABELS["hdf5"], True
    if head[:6] == b"\x93NUMPY":
        return "npy", _FORMAT_LABELS["npy"], True
    if head[:4] == b"PK\x03\x04":
        kind = _zip_kind(p)
        if kind:
            return kind, _FORMAT_LABELS[kind], kind in ("torch_zip", "npz")
    if head[:1] == b"\x80":
        return "pickle", _FORMAT_LABELS["pickle"], True
    if _looks_like_safetensors(head, size):
        return "safetensors", _FORMAT_LABELS["safetensors"], True
    first_line = head.split(b"\n", 1)[0].strip()
    if first_line == b"7767517":
        return "ncnn_param", _FORMAT_LABELS["ncnn_param"], True
    if p.suffix.lower() == ".bin" and p.with_suffix(".param").is_file():
        return "ncnn_bin", _FORMAT_LABELS["ncnn_bin"], True
    if _onnx_probe(p, size):
        return "onnx", _FORMAT_LABELS["onnx"], True
    suffix = p.suffix.lower()
    if suffix == ".pdiparams":
        return "paddle_params", _FORMAT_LABELS["paddle_params"], True
    if suffix in (".pdmodel", ".mlmodel", ".caffemodel"):
        label = {"paddle_proto": _FORMAT_LABELS["paddle_proto"],
                 "protobuf": _FORMAT_LABELS["protobuf"]}[
                     "paddle_proto" if suffix == ".pdmodel" else "protobuf"]
        return ("paddle_proto" if suffix == ".pdmodel" else "protobuf"), label, True
    if suffix == ".pdparams":
        return "pickle", _FORMAT_LABELS["pickle"], True
    if suffix in (".pkl", ".pickle", ".pt", ".pth", ".ckpt") and _looks_like_pickle_v01(head, size):
        return "pickle", _FORMAT_LABELS["pickle"], True
    if suffix == ".rkllm":
        # Do not infer a header or tensor layout here.  Different Rockchip
        # toolchains have shipped incompatible RKLLM containers, so this is a
        # safe extension hint only.  The caller receives extension_only=True.
        return "rkllm", _FORMAT_LABELS["rkllm"], True
    if suffix in (".h5", ".hdf5"):
        return "hdf5", _FORMAT_LABELS["hdf5"], True
    if suffix == ".param":
        return "unknown", _FORMAT_LABELS["unknown"], False
    return "unknown", _FORMAT_LABELS["unknown"], False


def probe(path):
    p = Path(path)
    st = p.stat()
    if p.is_dir():
        return {"format": "unknown", "label": "目录（请选择文件）", "size": 0, "model": False}
    fmt, label, model = _detect(p, st.st_size)
    extension_only = fmt == "rkllm"
    return {"format": fmt, "label": label, "size": st.st_size, "model": model,
            "confidence": "extension" if extension_only else ("unknown" if fmt == "unknown" else "header"),
            "extension_only": extension_only}


# ------------------------------ 通用读取 ------------------------------

def _check_cancel(cancel):
    if cancel is not None and cancel.is_set():
        raise InterruptedError("小窗任务已取消")


def read_hex(path, offset, size, *, cancel=None):
    _check_cancel(cancel)
    offset = int(offset)
    if not 0 <= offset <= 0x7fffffffffffffff:
        raise ValueError("偏移超出范围")
    size = int(size)
    if not 1 <= size <= 65536:
        raise ValueError("读取长度必须在 1 到 65536 字节之间")
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read(size)
    _check_cancel(cancel)
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        lines.append({
            "addr": offset + i,
            "hex": " ".join(f"{b:02x}" for b in chunk),
            "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk),
        })
    return {"offset": offset, "size": len(data), "file_size": os.path.getsize(path), "lines": lines}


_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract_strings(path, max_bytes=8 * 1024 * 1024, limit=3000, *, cancel=None):
    _check_cancel(cancel)
    size = os.path.getsize(path)
    max_bytes = max(65536, min(int(max_bytes), 64 * 1024 * 1024))
    limit = max(1, min(int(limit), 20000))
    chunks = []
    remaining = max_bytes
    with open(path, "rb") as f:
        while remaining > 0:
            _check_cancel(cancel)
            part = f.read(min(256 * 1024, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
    data = b"".join(chunks)
    rows = []
    seen = set()
    for idx, m in enumerate(_ASCII_RE.finditer(data)):
        if (idx & 63) == 0:
            _check_cancel(cancel)
        s = m.group().decode("latin-1")
        if s in seen:
            continue
        seen.add(s)
        rows.append({"offset": m.start(), "text": _clip(s, 300), "enc": "ascii"})
        if len(rows) >= limit:
            break
    if len(rows) < limit:
        for idx, m in enumerate(_UTF16_RE.finditer(data)):
            if (idx & 63) == 0:
                _check_cancel(cancel)
            try:
                s = m.group().decode("utf-16le")
            except UnicodeDecodeError:
                continue
            if s in seen:
                continue
            seen.add(s)
            rows.append({"offset": m.start(), "text": _clip(s, 300), "enc": "utf16le"})
            if len(rows) >= limit:
                break
    _check_cancel(cancel)
    return {"scanned": len(data), "file_size": size, "truncated": size > len(data), "strings": rows}


# ------------------------------ GGUF ------------------------------

class _GGUFArray:
    __slots__ = ("etype", "count", "samples")

    def __init__(self, etype, count, samples):
        self.etype = etype
        self.count = count
        self.samples = samples


class _Cur:
    def __init__(self, f, size):
        self.f = f
        self.size = size
        self.pos = 0

    def read(self, n):
        if n < 0 or self.pos + n > self.size:
            raise ValueError(f"读取越界 @ {self.pos}（需要 {n} 字节）")
        b = self.f.read(n)
        if len(b) != n:
            raise ValueError("文件被截断")
        self.pos += n
        return b

    def u32(self):
        return struct.unpack("<I", self.read(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.read(8))[0]

    def s(self, maxlen=32 * 1024 * 1024):
        n = self.u64()
        if n > maxlen:
            raise ValueError(f"字符串长度异常: {n}")
        return self.read(n).decode("utf-8", "replace")


def _gguf_read_value(cur, vtype, depth=0, budget=None):
    if budget is not None:
        budget.tick(1)
    if vtype == 8:
        s = cur.s()
        if budget is not None:
            budget.tick(0, len(s))
        return s
    if vtype == 9:
        if depth > 0:
            raise ValueError("不支持嵌套数组")
        etype = cur.u32()
        count = cur.u64()
        if count > MAX_GGUF_ARRAY_ITEMS:
            raise ValueError(f"数组长度异常: {count}")
        if budget is not None and count:
            # Reserve array-item budget up front so 20,000 x 200,000 KV bombs fail immediately.
            budget.tick(count)
        samples = []
        for i in range(count):
            v = _gguf_read_value(cur, etype, depth + 1, budget=budget)
            if i < 8:
                samples.append(_clip(v if isinstance(v, str) else str(v), 90))
        return _GGUFArray(GGUF_META_TYPES.get(etype, f"TYPE_{etype}"), count, samples)
    fmt = GGUF_META_FMT.get(vtype)
    if not fmt:
        raise ValueError(f"未知 GGUF 元数据类型 {vtype}")
    return struct.unpack(fmt, cur.read(struct.calcsize(fmt)))[0]


def _gguf_preview(v):
    if isinstance(v, _GGUFArray):
        head = f"[{v.etype} × {v.count}]"
        if v.samples:
            head += " " + ", ".join(v.samples[:6])
            if v.count > len(v.samples[:6]):
                head += " …"
        return head
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        return f"{v:.6g}"
    return _clip(v)


def _analyze_gguf(p: Path):
    size = p.stat().st_size
    notes = []
    meta_rows = []
    meta_map = {}
    findings = []
    with open(p, "rb") as f:
        cur = _Cur(f, size)
        magic = cur.read(4)
        if magic != b"GGUF":
            raise ValueError("不是 GGUF 文件")
        version = cur.u32()
        if version not in (2, 3):
            notes.append(f"GGUF 版本 {version} 不在已知范围（2/3），按 v3 结构尝试解析")
        tensor_count = cur.u64()
        kv_count = cur.u64()
        if kv_count > MAX_GGUF_HEADERS or tensor_count > MAX_GGUF_HEADERS:
            raise ValueError("头部的 KV / 张量数量异常")
        budget = ModelParseBudget(
            "GGUF", max_steps=MAX_GGUF_TOTAL_ITEMS, max_bytes=MAX_GGUF_TOTAL_STR_BYTES,
        )
        for _ in range(kv_count):
            key = cur.s(1 * 1024 * 1024)
            budget.tick(1, len(key))
            vtype = cur.u32()
            value = _gguf_read_value(cur, vtype, budget=budget)
            if isinstance(value, (str, int, float, bool)) and not isinstance(value, _GGUFArray):
                if not isinstance(value, str) or len(value) <= 1024:
                    meta_map[key] = value
            if len(meta_rows) < MAX_META_ROWS:
                meta_rows.append({"key": key, "type": GGUF_META_TYPES.get(vtype, str(vtype)),
                                  "value": _gguf_preview(value)})
        infos = []
        for _ in range(tensor_count):
            name = cur.s(4096)
            nd = cur.u32()
            if nd > 8:
                raise ValueError(f"张量 {name} 维数异常: {nd}")
            dims = [cur.u64() for _ in range(nd)]
            ttype = cur.u32()
            off = cur.u64()
            infos.append((name, dims, ttype, off))
        alignment = meta_map.get("general.alignment") or 32
        if not isinstance(alignment, int) or alignment <= 0 or alignment > (1 << 24):
            alignment = 32
        data_start = _align(cur.pos, alignment)

    tensors = []
    type_hist = Counter()
    type_bytes = Counter()
    total_params = 0
    total_bytes = 0
    bad = 0
    intervals = []
    for name, dims, ttype, off in infos:
        tname, blocks, tsize = GGML_TYPES.get(ttype, (f"TYPE_{ttype}", 0, 0))
        n = _prod(dims)
        total_params += n
        if blocks:
            b = ((n + blocks - 1) // blocks) * tsize
        else:
            b = 0
        abs_off = data_start + off
        type_hist[tname] += 1
        type_bytes[tname] += b
        total_bytes += b
        if b and (abs_off + b > size or abs_off < data_start):
            bad += 1
        if len(tensors) < MAX_TENSOR_ROWS:
            tensors.append({"name": name, "dtype": tname, "shape": dims, "params": n,
                            "bytes": b, "offset": abs_off})
            intervals.append((abs_off, abs_off + b, name))
    tensors.sort(key=lambda t: t["offset"])
    truncated = len(infos) > len(tensors)

    if bad:
        findings.append({"level": "high",
                         "title": f"{bad} 个张量的数据区间越界",
                         "detail": "张量偏移/尺寸超出文件范围，文件可能被截断或被构造过。"})
    intervals.sort()
    prev_end, prev_name = -1, ""
    for s, e, n in intervals:
        if s < prev_end:
            findings.append({"level": "high", "title": "张量数据区间重叠",
                             "detail": f"{n} 与 {prev_name} 的数据区间重叠，偏移表不可信。"})
            break
        if e > prev_end:
            prev_end, prev_name = e, n
    if alignment != 32:
        notes.append(f"数据对齐 general.alignment = {alignment}")

    arch = meta_map.get("general.architecture") or ""
    ftype = meta_map.get("general.file_type")
    ftype_s = GGUF_FTYPE.get(ftype, str(ftype)) if ftype is not None else "?"
    summary = [["版本", f"GGUF v{version}"], ["架构", arch or "?"],
               ["名称", meta_map.get("general.name", "?")],
               ["量化类型", ftype_s], ["张量数", tensor_count],
               ["参数量", f"{total_params:,}"],
               ["权重字节", _fmt_bytes(total_bytes)],
               ["数据起始", f"0x{data_start:x}（对齐 {alignment}）"]]
    for key, label in (("context_length", "上下文长度"), ("block_count", "层数"),
                       ("embedding_length", "嵌入维度"), ("feed_forward_length", "FFN 维度"),
                       ("attention.head_count", "注意力头数"),
                       ("attention.head_count_kv", "KV 头数"),
                       ("vocab_size", "词表大小")):
        k = f"{arch}.{key}" if arch else key
        if k in meta_map:
            summary.append([label, meta_map[k]])
    if "tokenizer.ggml.model" in meta_map:
        summary.append(["分词器", meta_map["tokenizer.ggml.model"]])
    if "tokenizer.chat_template" in meta_map:
        summary.append(["聊天模板", "已内嵌"])

    hist_rows = [[k, f"{type_hist[k]} 个 / {_fmt_bytes(type_bytes[k])}"]
                 for k in sorted(type_hist, key=lambda x: -type_bytes[x])]
    return {"summary": summary, "metadata": meta_rows, "tensors": tensors,
            "tensor_types": hist_rows, "findings": findings, "notes": notes,
            "truncated": truncated, "counts": {"tensors": tensor_count}}


# ------------------------------ safetensors ------------------------------

def _analyze_safetensors(p: Path):
    size = p.stat().st_size
    with open(p, "rb") as f:
        prefix = f.read(16)
        if len(prefix) < 8:
            raise ValueError("文件过短")
        hlen = struct.unpack("<Q", prefix[:8])[0]
        if hlen > MAX_SAFETENSORS_HEADER_BYTES or not _looks_like_safetensors(prefix, size):
            raise ValueError(f"头部长度异常: {hlen}")
        f.seek(8)
        raw = f.read(hlen)
    try:
        head = json.loads(raw.decode("utf-8", "replace"))
    except Exception as e:
        raise ValueError(f"头部 JSON 解析失败: {e}")
    if not isinstance(head, dict):
        raise ValueError("头部不是 JSON 对象")
    data_len = size - 8 - hlen
    meta_rows = []
    md = head.pop("__metadata__", None)
    if isinstance(md, dict):
        for k, v in list(md.items())[:MAX_META_ROWS]:
            meta_rows.append({"key": str(k), "type": "string", "value": _clip(v, 400)})
    tensors = []
    type_hist = Counter()
    type_bytes = Counter()
    total_params = 0
    total_bytes = 0
    intervals = []
    bad = 0
    findings = []
    for name, info in head.items():
        if not isinstance(info, dict):
            bad += 1
            continue
        dtype = str(info.get("dtype") or "?")
        shape = _bounded_shape(info.get("shape") or [], limit=12)
        offs = info.get("data_offsets") or [0, 0]
        try:
            s, e = int(offs[0]), int(offs[1])
        except Exception:
            s, e = 0, 0
        n = _prod(shape)
        b = max(0, e - s)
        total_params += n
        total_bytes += b
        type_hist[dtype] += 1
        type_bytes[dtype] += b
        if s < 0 or e < s or e > data_len:
            bad += 1
        if len(tensors) < MAX_TENSOR_ROWS:
            tensors.append({"name": str(name), "dtype": dtype, "shape": shape,
                            "params": n, "bytes": b, "offset": 8 + hlen + s})
            intervals.append((s, e, str(name)))
    tensors.sort(key=lambda t: t["offset"])
    truncated = len(head) > len(tensors)
    if bad:
        findings.append({"level": "high",
                         "title": f"{bad} 个张量头信息异常",
                         "detail": "shape / data_offsets 超出数据段范围，文件可能被截断或构造过。"})
    intervals.sort()
    prev_end, prev_name = -1, ""
    for s, e, n in intervals:
        if s < prev_end:
            findings.append({"level": "high", "title": "张量数据区间重叠",
                             "detail": f"{n} 与 {prev_name} 的区间重叠。"})
            break
        if e > prev_end:
            prev_end, prev_name = e, n
    if prev_end > data_len:
        findings.append({"level": "high", "title": "数据段被截断",
                         "detail": f"头部声明的数据长度 {prev_end} 超过实际 {data_len}。"})
    hist_rows = [[k, f"{type_hist[k]} 个 / {_fmt_bytes(type_bytes[k])}"]
                 for k in sorted(type_hist, key=lambda x: -type_bytes[x])]
    summary = [["格式", "Safetensors"], ["头部长度", f"{hlen} B"],
               ["张量数", len(head)], ["参数量", f"{total_params:,}"],
               ["数据字节", _fmt_bytes(data_len)],
               ["元数据键", len(meta_rows)],
               ["数据起始", f"0x{8 + hlen:x}"]]
    notes = []
    if "format" in {str(k) for k in (md or {})}:
        notes.append(f"training format = {md.get('format')}")
    return {"summary": summary, "metadata": meta_rows, "tensors": tensors,
            "tensor_types": hist_rows, "findings": findings, "notes": notes,
            "truncated": truncated, "counts": {"tensors": len(head)}}


# ------------------------------ Protobuf ------------------------------

class _PBError(Exception):
    pass


def _pb_varint(buf, pos, end):
    shift = 0
    val = 0
    while pos < end and shift < 70:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, pos
        shift += 7
    raise _PBError("varint 越界")


def _pb_fields(buf, start, end, *, budget=None):
    pos = start
    while pos < end:
        if budget is not None:
            budget.tick(1)
        key_pos = pos
        key, pos = _pb_varint(buf, pos, end)
        fn = key >> 3
        wt = key & 7
        if fn <= 0 or fn > 536870911:
            raise _PBError(f"字段号异常: {key}")
        if wt == 0:
            val, pos = _pb_varint(buf, pos, end)
        elif wt == 1:
            if pos + 8 > end:
                raise _PBError("fixed64 越界")
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
        elif wt == 2:
            ln, pos = _pb_varint(buf, pos, end)
            if ln < 0 or pos + ln > end:
                raise _PBError("长度越界")
            val = (pos, pos + ln)
            pos += ln
        elif wt == 5:
            if pos + 4 > end:
                raise _PBError("fixed32 越界")
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
        else:
            raise _PBError(f"不支持的 wire type {wt}")
        yield fn, wt, val, key_pos


def _pb_text(buf, span, cap=200000):
    a, b = span
    if b - a > cap:
        return bytes(buf[a:a + cap]).decode("utf-8", "replace") + "…"
    return bytes(buf[a:b]).decode("utf-8", "replace")


def _onnx_probe(p, size):
    if size < 16:
        return False
    try:
        with open(p, "rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                ir = 0
                graph = None
                fields = 0
                for fn, wt, val, _ in _pb_fields(mm, 0, size):
                    fields += 1
                    if fields > 64:
                        return False
                    if fn == 1 and wt == 0:
                        ir = val
                    elif fn == 7 and wt == 2:
                        graph = val
                if not graph or not (1 <= ir <= 100):
                    return False
                nodes = 0
                op_hits = 0
                inits = 0
                for fn, wt, val, _ in _pb_fields(mm, graph[0], graph[1]):
                    if fn == 1 and wt == 2:
                        nodes += 1
                        if nodes <= 8:
                            for f2, w2, v2, _ in _pb_fields(mm, val[0], val[1]):
                                if f2 == 4 and w2 == 2:
                                    op_hits += 1
                                    break
                    elif fn == 5 and wt == 2:
                        inits += 1
                    if nodes > 8 and inits:
                        break
                return op_hits > 0 or inits > 0
            finally:
                mm.close()
    except Exception:
        return False


def _onnx_tensor(mm, span):
    dims = []
    dtype = 0
    name = ""
    raw = None
    ext = []
    for fn, wt, val, _ in _pb_fields(mm, span[0], span[1]):
        if fn == 1:
            if wt == 0:
                dims.append(val)
            elif wt == 2:
                pos = val[0]
                while pos < val[1] and len(dims) < 16:
                    v, pos = _pb_varint(mm, pos, val[1])
                    dims.append(v)
        elif fn == 2 and wt == 0:
            dtype = val
        elif fn == 8 and wt == 2:
            name = _pb_text(mm, val, 1000)
        elif fn == 9 and wt == 2:
            raw = val
        elif fn == 13 and wt == 2:
            k = v = ""
            for f2, w2, v2, _ in _pb_fields(mm, val[0], val[1]):
                if f2 == 1 and w2 == 2:
                    k = _pb_text(mm, v2, 300)
                elif f2 == 2 and w2 == 2:
                    v = _pb_text(mm, v2, 300)
            ext.append((k, v))
    return {"name": name, "dims": dims[:16], "dtype": dtype, "raw": raw, "ext": ext}


def _onnx_value_info(mm, span):
    name = ""
    etype = 0
    dims = []
    try:
        for fn, wt, val, _ in _pb_fields(mm, span[0], span[1]):
            if fn == 1 and wt == 2:
                name = _pb_text(mm, val, 500)
            elif fn == 2 and wt == 2:
                for f2, w2, v2, _ in _pb_fields(mm, val[0], val[1]):
                    if f2 == 1 and w2 == 2:
                        for f3, w3, v3, _ in _pb_fields(mm, v2[0], v2[1]):
                            if f3 == 1 and w3 == 0:
                                etype = v3
                            elif f3 == 2 and w3 == 2:
                                for f4, w4, v4, _ in _pb_fields(mm, v3[0], v3[1]):
                                    if f4 == 1 and w4 == 2 and len(dims) < 12:
                                        dv = None
                                        dp = ""
                                        for f5, w5, v5, _ in _pb_fields(mm, v4[0], v4[1]):
                                            if f5 == 1 and w5 == 0:
                                                dv = v5
                                            elif f5 == 2 and w5 == 2:
                                                dp = _pb_text(mm, v5, 100)
                                        dims.append(dv if dv is not None else (dp or "?"))
    except _PBError:
        pass
    return {"name": name, "dtype": ONNX_DTYPES.get(etype, (f"TYPE_{etype}", 0))[0], "shape": dims}


def _analyze_onnx(p: Path, size: int):
    if size < 16:
        raise ValueError("文件过短")
    notes = []
    findings = []
    with open(p, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            ir = 0
            producer = ""
            producer_ver = ""
            domain = ""
            graph = None
            opsets = []
            budget = ModelParseBudget("ONNX", max_steps=MAX_ONNX_PB_FIELDS)
            for fn, wt, val, _ in _pb_fields(mm, 0, size, budget=budget):
                if fn == 1 and wt == 0:
                    ir = val
                elif fn == 2 and wt == 2:
                    producer = _pb_text(mm, val, 500)
                elif fn == 3 and wt == 2:
                    producer_ver = _pb_text(mm, val, 200)
                elif fn == 4 and wt == 2:
                    domain = _pb_text(mm, val, 200)
                elif fn == 7 and wt == 2:
                    graph = val
                elif fn == 8 and wt == 2 and len(opsets) < 16:
                    od, ov = "", 0
                    for f2, w2, v2, _ in _pb_fields(mm, val[0], val[1], budget=budget):
                        if f2 == 1 and w2 == 2:
                            od = _pb_text(mm, v2, 200)
                        elif f2 == 2 and w2 == 0:
                            ov = v2
                    opsets.append((od or "ai.onnx", ov))
            if not graph:
                raise ValueError("缺少计算图（graph）")

            gname = ""
            nodes = 0
            ops = Counter()
            init_count = 0
            init_rows = []
            total_bytes = 0
            total_params = 0
            external = 0
            inputs = []
            outputs = []
            for fn, wt, val, _ in _pb_fields(mm, graph[0], graph[1], budget=budget):
                if fn == 1 and wt == 2:
                    nodes += 1
                    op = ""
                    ndomain = ""
                    for f2, w2, v2, _ in _pb_fields(mm, val[0], val[1], budget=budget):
                        if f2 == 4 and w2 == 2:
                            op = _pb_text(mm, v2, 200)
                        elif f2 == 7 and w2 == 2:
                            ndomain = _pb_text(mm, v2, 200)
                    ops[(ndomain + "::" if ndomain and ndomain != "ai.onnx" else "") + (op or "?")] += 1
                elif fn == 2 and wt == 2:
                    gname = _pb_text(mm, val, 500)
                elif fn == 5 and wt == 2:
                    init_count += 1
                    ti = _onnx_tensor(mm, val)
                    esize = ONNX_DTYPES.get(ti["dtype"], ("?", 0))[1]
                    n = _prod(ti["dims"])
                    b = (ti["raw"][1] - ti["raw"][0]) if ti["raw"] else n * esize
                    total_params += n
                    total_bytes += b
                    if ti["ext"]:
                        external += 1
                    if len(init_rows) < MAX_TENSOR_ROWS:
                        init_rows.append({
                            "name": ti["name"] or f"initializer_{init_count}",
                            "dtype": ONNX_DTYPES.get(ti["dtype"], (f"TYPE_{ti['dtype']}", 0))[0],
                            "shape": ti["dims"], "params": n, "bytes": b,
                            "offset": ti["raw"][0] if ti["raw"] else 0,
                        })
                elif fn == 11 and wt == 2 and len(inputs) < 64:
                    inputs.append(_onnx_value_info(mm, val))
                elif fn == 12 and wt == 2 and len(outputs) < 64:
                    outputs.append(_onnx_value_info(mm, val))
            init_rows.sort(key=lambda t: t["offset"])
            if external:
                findings.append({"level": "warn", "title": f"{external} 个张量使用外部权重文件",
                                 "detail": "external_data 引用了同目录数据文件，分析时需要一并提供。"})
            custom = [o for o in ops if "::" in o]
            if custom:
                notes.append(f"自定义算子域: {', '.join(sorted({o.split('::')[0] for o in custom})[:6])}")
            if init_count > len(init_rows):
                notes.append(f"初始值张量过多，仅列出前 {len(init_rows)} 个")
            top_ops = [[k, v] for k, v in ops.most_common(40)]
            summary = [["格式", "ONNX"], ["IR 版本", ir],
                       ["生成器", (producer + (" " + producer_ver if producer_ver else "")).strip() or "?"],
                       ["opset", ", ".join(f"{d}:{v}" for d, v in opsets) or "?"],
                       ["计算图", gname or "?"],
                       ["节点数", nodes], ["初始值张量", init_count],
                       ["权重字节", _fmt_bytes(total_bytes)],
                       ["输入 / 输出", f"{len(inputs)} / {len(outputs)}"],
                       ["外部权重", "是" if external else "否"]]
            io_summary = []
            for item in inputs[:16]:
                io_summary.append(f"入 {item['name']}  {item['dtype']}{item['shape']}")
            for item in outputs[:16]:
                io_summary.append(f"出 {item['name']}  {item['dtype']}{item['shape']}")
            if io_summary:
                summary.append(["IO 预览", "\n".join(io_summary)])
            return {"summary": summary, "metadata": [], "tensors": init_rows,
                    "tensor_types": top_ops, "findings": findings, "notes": notes,
                    "graph": {"nodes": nodes, "ops": top_ops, "inputs": inputs, "outputs": outputs},
                    "truncated": init_count > len(init_rows), "counts": {"tensors": init_count}}
        finally:
            mm.close()


# ------------------------------ Pickle 审计 ------------------------------

class _Obj:
    __slots__ = ("desc",)

    def __init__(self, desc):
        self.desc = desc

    def __repr__(self):
        return self.desc[:256]


_MARK = object()


def _sname(arg):
    if not isinstance(arg, str):
        return ""
    return arg.replace(" ", ".", 1) if " " in arg else arg


def _classify(name):
    root = name.split(".")[0]
    if name in _DANGEROUS_EXACT or any(name.startswith(p) for p in _DANGEROUS_PREFIX):
        return "danger"
    if name in _SUSPICIOUS_EXACT or root in _SUSPICIOUS_ROOTS:
        return "warn"
    if root == "builtins" and name.split(".")[-1] in _SAFE_BUILTINS:
        return "ok"
    if root in _ALLOW_ROOTS:
        return "ok"
    return "external"


class _PickleGuardedReader:
    """Prevent pickletools from materializing a declared multi-gigabyte arg."""
    def __init__(self, raw):
        self.raw = raw

    def read(self, size=-1):
        if size is None or size < 0:
            size = MAX_PICKLE_ARG_BYTES
        if size > MAX_PICKLE_ARG_BYTES:
            raise ValueError("pickle 单个 bytes/string 参数超过 16 MiB，已拒绝审计")
        return self.raw.read(size)

    def readline(self, size=-1):
        if size is None or size < 0:
            size = MAX_PICKLE_ARG_BYTES
        if size > MAX_PICKLE_ARG_BYTES:
            raise ValueError("pickle 单行超过安全上限，已拒绝审计")
        return self.raw.readline(size)

    def __getattr__(self, name):
        return getattr(self.raw, name)


def _audit_pickle(fp, max_ops=500_000):
    stack = []
    memo = {}
    calls = []
    events = []
    global_hits = Counter()
    global_pos = {}
    pids = []
    ext_ops = []
    ops = 0
    error = None
    truncated = False
    dirty = False

    def push(v):
        nonlocal dirty
        if len(stack) > 20000:
            stack.clear()
            dirty = True
        stack.append(v)

    def pop():
        return stack.pop() if stack else None

    def pop_to_mark():
        if _MARK not in stack:
            return []
        i = len(stack) - 1
        while i >= 0 and stack[i] is not _MARK:
            i -= 1
        if i < 0:
            return []
        items = stack[i + 1:]
        del stack[i:]
        return items

    def note_global(name, pos):
        if not name:
            return
        if name not in global_hits and len(global_hits) >= 20000:
            return
        global_hits[name] += 1
        global_pos.setdefault(name, pos)
        if len(events) < MAX_EVENTS:
            events.append({"pos": pos, "op": "GLOBAL", "detail": name})

    try:
        for op, arg, pos in pickletools.genops(_PickleGuardedReader(fp)):
            ops += 1
            if ops > max_ops:
                truncated = True
                break
            n = op.name
            try:
                if n in ("PROTO", "FRAME", "STOP"):
                    pass
                elif n == "POP":
                    pop()
                elif n == "POP_MARK":
                    pop_to_mark()
                elif n == "MARK":
                    push(_MARK)
                elif n in ("EMPTY_TUPLE",):
                    push(())
                elif n in ("EMPTY_LIST", "EMPTY_DICT", "EMPTY_SET", "FROZENSET"):
                    push(_Obj(n.lower()))
                elif n in ("BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8", "UNICODE",
                           "STRING", "BINSTRING", "SHORT_BINSTRING"):
                    push(_clip(arg, 200))
                elif n in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"):
                    push(_Obj("bytes"))
                elif n in ("BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "INT"):
                    push(int(arg) if arg is not None else 0)
                elif n in ("BINFLOAT", "FLOAT"):
                    push(float(arg))
                elif n == "BOOL":
                    push(bool(arg))
                elif n == "NEWTRUE":
                    push(True)
                elif n == "NEWFALSE":
                    push(False)
                elif n in ("NONE",):
                    push(None)
                elif n in ("GLOBAL", "INST"):
                    name = _sname(arg)
                    if n == "INST":
                        pop_to_mark()
                    note_global(name, pos)
                    push(_Obj(name))
                elif n == "STACK_GLOBAL":
                    name = pop()
                    module = pop()
                    full = ""
                    if isinstance(name, str) and isinstance(module, str):
                        full = module + "." + name
                    elif isinstance(module, _Obj) and isinstance(name, str):
                        full = module.desc + "." + name
                    if full:
                        note_global(full, pos)
                    else:
                        dirty = True
                        if len(events) < MAX_EVENTS:
                            events.append({"pos": pos, "op": "STACK_GLOBAL", "detail": "<unresolved>"})
                    push(_Obj(full or "STACK_GLOBAL"))
                elif n in ("REDUCE", "NEWOBJ", "NEWOBJ_EX", "OBJ"):
                    if n == "REDUCE":
                        args = pop()
                        func = pop()
                        fname = func.desc if isinstance(func, _Obj) else (func if isinstance(func, str) else "?")
                        if len(calls) < MAX_EVENTS:
                            calls.append({"pos": pos, "op": n, "callable": fname,
                                          "arg": _clip(repr(args) if args is not _MARK else "?", 180)})
                            events.append({"pos": pos, "op": n, "detail": fname})
                        push(_Obj(f"result<{fname}>"))
                    elif n == "NEWOBJ":
                        args = pop()
                        cls = pop()
                        cname = cls.desc if isinstance(cls, _Obj) else "?"
                        if len(events) < MAX_EVENTS:
                            events.append({"pos": pos, "op": n, "detail": cname})
                        push(_Obj(f"new<{cname}>"))
                    elif n == "NEWOBJ_EX":
                        pop()
                        pop()
                        cls = pop()
                        cname = cls.desc if isinstance(cls, _Obj) else "?"
                        if len(events) < MAX_EVENTS:
                            events.append({"pos": pos, "op": n, "detail": cname})
                        push(_Obj(f"new<{cname}>"))
                    else:
                        pop_to_mark()
                        push(_Obj("obj"))
                elif n == "BUILD":
                    pop()
                elif n in ("BINPERSID", "PERSID"):
                    pid = pop() if n == "BINPERSID" else arg
                    if isinstance(pid, tuple) and pid and pid[0] == "storage" and len(pid) >= 5:
                        ptype = pid[1].desc if isinstance(pid[1], _Obj) else _sname(pid[1]) if isinstance(pid[1], str) else "?"
                        key = str(pid[2])[:256] if isinstance(pid[2], (str, int)) else "?"
                        count = pid[4] if isinstance(pid[4], int) else 0
                        if len(pids) < MAX_STORAGES * 2:
                            pids.append({"key": key, "dtype": ptype,
                                         "numel": int(pid[4]) if isinstance(pid[4], int) else 0})
                        if len(events) < MAX_EVENTS:
                            events.append({"pos": pos, "op": n,
                                           "detail": f"storage {key} {ptype} numel={count}"})
                    push(_Obj("persid"))
                elif n in ("TUPLE", "LIST"):
                    items = pop_to_mark()
                    push(tuple(items[:64]) if n == "TUPLE" else _Obj("list"))
                elif n in ("TUPLE1", "TUPLE2", "TUPLE3"):
                    k = {"TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}[n]
                    items = [pop() for _ in range(k)][::-1]
                    push(tuple(items))
                elif n == "DICT":
                    pop_to_mark()
                    push(_Obj("dict"))
                elif n in ("APPEND", "SETITEM", "ADDITEMS"):
                    if n == "SETITEM":
                        pop(); pop()
                    else:
                        pop()
                elif n in ("APPENDS", "SETITEMS"):
                    pop_to_mark()
                elif n in ("MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT"):
                    idx = arg if arg is not None else (len(memo) if n == "MEMOIZE" else 0)
                    if n == "MEMOIZE":
                        idx = len(memo)
                    if stack:
                        if len(memo) >= 50000:
                            memo.clear()
                        memo[idx] = stack[-1]
                elif n in ("BINGET", "LONG_BINGET", "GET"):
                    push(memo.get(arg))
                elif n == "DUP":
                    if stack:
                        push(stack[-1])
                elif n in ("EXT1", "EXT2", "EXT4"):
                    if len(ext_ops) < MAX_EXT_OPS:
                        ext_ops.append({"pos": pos, "op": n, "detail": str(arg)})
                    if len(events) < MAX_EVENTS:
                        events.append({"pos": pos, "op": n, "detail": f"copyreg 扩展 {arg}"})
                    push(_Obj("ext"))
                elif n == "READONLY_BUFFER":
                    pass
                else:
                    push(_Obj(n.lower()))
            except (IndexError, TypeError, ValueError):
                dirty = True
                stack.clear()
    except Exception as e:
        error = _clip(str(e), 200)

    rows = []
    for name, count in global_hits.most_common(MAX_GLOBALS):
        rows.append({"name": name, "level": _classify(name), "count": count,
                     "pos": global_pos.get(name, 0)})
    store = {}
    for pid in pids:
        ent = store.setdefault(pid["key"], {"key": pid["key"], "dtype": pid["dtype"],
                                           "numel": pid["numel"], "count": 0})
        ent["count"] += 1
    return {"ops": ops, "error": error, "truncated": truncated, "dirty": dirty,
            "globals": rows, "events": events[:MAX_EVENTS], "calls": calls[:MAX_EVENTS],
            "pids": list(store.values())[:MAX_STORAGES], "ext": ext_ops[:50]}


def _pickle_findings(audit, where=""):
    findings = []
    by_level = {"danger": [], "warn": [], "external": []}
    for g in audit["globals"]:
        by_level.setdefault(g["level"], []).append(g)
        if len(findings) >= MAX_FINDINGS:
            break
    for g in by_level["danger"][:20]:
        findings.append({"level": "high", "title": f"危险全局：{g['name']}",
                         "detail": f"{where}反序列化时可能被调用（{g['count']} 次，位置 0x{g['pos']:x}）。"})
    for g in by_level["warn"][:20]:
        findings.append({"level": "warn", "title": f"可疑全局：{g['name']}",
                         "detail": f"{where}可用于构造代码执行链（{g['count']} 次）。"})
    ext = [g for g in by_level["external"] if g["name"]]
    if ext:
        names = ", ".join(g["name"] for g in ext[:8])
        findings.append({"level": "info",
                         "title": f"{len(ext)} 个外部/自定义全局引用",
                         "detail": f"{where}示例：{names}。需结合来源判断是否可信。"})
    if audit["ext"]:
        findings.append({"level": "warn", "title": "使用了 copyreg 扩展注册（EXT）",
                         "detail": f"{where}扩展码可在反序列化时动态解析 callable。"})
    if audit["error"]:
        findings.append({"level": "warn", "title": "pickle 流解析未完成",
                         "detail": f"{where}解析器报错：{audit['error']}。扫描器可能被刻意绕过，需人工复核。"})
    if audit["dirty"]:
        findings.append({"level": "info", "title": "pickle 栈语义不完整",
                         "detail": f"{where}存在非常规操作码组合，静态追踪只覆盖常量层。"})
    return findings


def _analyze_pickle(p: Path):
    if p.stat().st_size > MAX_PICKLE_FILE_BYTES:
        raise ValueError("pickle 文件超过 64 MiB，已拒绝直接审计")
    with open(p, "rb") as fp:
        audit = _audit_pickle(fp)
    findings = _pickle_findings(audit)
    dangerous = sum(1 for g in audit["globals"] if g["level"] == "danger")
    warn = sum(1 for g in audit["globals"] if g["level"] == "warn")
    summary = [["格式", "Python Pickle"], ["操作码数", audit["ops"]],
               ["全局引用", len(audit["globals"])],
               ["危险 / 可疑", f"{dangerous} / {warn}"],
               ["持久化存储 ID", len(audit["pids"])],
               ["解析状态", "完成" if not audit["error"] and not audit["truncated"] else "不完整"]]
    if not dangerous and not warn:
        findings.insert(0, {
            "level": "ok",
            "title": "未发现已知危险全局（仍可能存在未知 gadget）",
            "detail": "静态字节码审计未命中已知高危黑名单，但仍可能存在未知 gadget 或动态构造；严禁在宿主解释器中反序列化不可信 Pickle，生产环境请优先使用 SafeTensors。",
        })
    return {"summary": summary, "metadata": [], "tensors": [], "tensor_types": [],
            "findings": findings, "globals": audit["globals"], "events": audit["events"],
            "storages": audit["pids"], "notes": [], "counts": {"ops": audit["ops"]}}


def _analyze_torch_zip(p: Path):
    size = p.stat().st_size
    findings = []
    notes = []
    _preflight_zip(p)
    with zipfile.ZipFile(p) as zf:
        infos = zf.infolist()
        members = [{"name": i.filename, "size": i.file_size, "packed": i.compress_size}
                   for i in infos[:MAX_TENSOR_ROWS]]
        names = [i.filename for i in infos]
        pickles = [n for n in names if n.lower().endswith(".pkl")]
        version = ""
        prefix = next((n[:-8] for n in pickles if n.rsplit("/", 1)[-1] == "data.pkl"), "")
        if prefix + "version" in names:
            try:
                with zf.open(prefix + "version") as version_fp:
                    version = version_fp.read(64).decode("utf-8", "replace").strip()
            except Exception:
                pass
        audits = []
        for name in pickles[:6]:
            try:
                info = zf.getinfo(name)
                if info.file_size > MAX_PICKLE_FILE_BYTES:
                    findings.append({"level": "warn", "title": f"无法审计 {name}",
                                     "detail": "pickle 成员超过 64 MiB，已拒绝读取以避免内存峰值"})
                    continue
                with zf.open(name) as fp:
                    audits.append((name, _audit_pickle(fp)))
            except Exception as e:
                findings.append({"level": "warn", "title": f"无法审计 {name}",
                                 "detail": _clip(str(e), 200)})
        datablobs = [i for i in infos if i.filename.startswith(prefix + "data/") and not i.is_dir()]
        tensor_script = any(n.startswith(prefix + "code/") for n in names)
    all_pids = []
    seen = set()
    global_rows = {}
    events = []
    for label, a in audits:
        for g in a["globals"]:
            row = global_rows.setdefault(g["name"], {"name": g["name"],
                                                     "level": g["level"], "count": 0, "pos": g["pos"]})
            row["count"] += g["count"]
        for ev in a["events"]:
            if len(events) < MAX_EVENTS:
                events.append({"pos": ev["pos"], "op": ev["op"], "detail": f"[{label}] {ev['detail']}"})
        for pid in a["pids"]:
            if pid["key"] not in seen:
                seen.add(pid["key"])
                all_pids.append(pid)
        findings.extend(_pickle_findings(a, where=f"{label}："))
    globals_rows = sorted(global_rows.values(), key=lambda r: ({"danger": 0, "warn": 1, "external": 2, "ok": 3}.get(r["level"], 4), -r["count"]))
    storages = []
    if datablobs:
        size_by_name = {i.filename: i.file_size for i in infos}
        for pid in all_pids[:MAX_STORAGES]:
            member = f"{prefix}data/{pid['key']}"
            storages.append({"key": pid["key"], "dtype": pid["dtype"], "numel": pid["numel"],
                             "member": member, "bytes": size_by_name.get(member, 0)})
        for blob in datablobs[:MAX_STORAGES]:
            key = blob.filename[len(prefix)+5:]
            if key not in seen and len(storages) < MAX_STORAGES:
                storages.append(dict(key=key, dtype="?", numel=0, member=blob.filename, bytes=blob.file_size))
    summary = [["格式", "PyTorch 检查点" + ("（TorchScript）" if tensor_script else "")],
               ["ZIP 成员", len(infos)], ["pickle 成员", ", ".join(pickles) or "无"],
               ["版本文件", version or "?"],
               ["权重存储块", len(datablobs)],
               ["持久化存储", len(all_pids)],
               ["总大小", _fmt_bytes(size)]]
    if not pickles:
        notes.append("未发现 pickle 成员，可能不是标准 torch.save 产物")
    return {"summary": summary, "metadata": [{"key": "成员", "type": "zip", "value": m["name"]}
                                             for m in members[:500]],
            "tensors": [], "tensor_types": [], "findings": findings[:MAX_FINDINGS],
            "globals": globals_rows, "events": events, "storages": storages,
            "members": members, "notes": notes, "counts": {"members": len(infos)}}


# ------------------------------ TFLite ------------------------------

def _fb_u32(mm, o, size):
    if o < 0 or o + 4 > size:
        raise ValueError("flatbuffer 越界")
    return struct.unpack_from("<I", mm, o)[0]


def _fb_u16(mm, o, size):
    if o < 0 or o + 2 > size:
        raise ValueError("flatbuffer 越界")
    return struct.unpack_from("<H", mm, o)[0]


def _fb_table(mm, pos, size):
    if pos + 4 > size:
        raise ValueError("flatbuffer table 越界")
    soff = struct.unpack_from("<i", mm, pos)[0]
    vt = pos - soff
    if vt < 0 or vt + 4 > size:
        raise ValueError("flatbuffer vtable 越界")
    vlen = _fb_u16(mm, vt, size)
    if vlen < 4 or vlen % 2 or vt + vlen > size:
        raise ValueError("flatbuffer vtable 长度无效")
    return vt, vlen


def _fb_field(mm, table, idx, size):
    vt, vlen = _fb_table(mm, table, size)
    off_pos = vt + 4 + idx * 2
    if off_pos + 2 > vt + vlen:
        return None
    off = _fb_u16(mm, off_pos, size)
    return None if off == 0 else table + off


def _fb_string(mm, pos, size, preview=None):
    tgt = pos + _fb_u32(mm, pos, size)
    ln = _fb_u32(mm, tgt, size)
    if ln > 1_000_000 or tgt + 4 + ln > size:
        return ""
    # Four bytes per character cover UTF-8 even for non-BMP names.
    length = ln if preview is None else min(ln, 4 * preview)
    return bytes(mm[tgt + 4:tgt + 4 + length]).decode("utf-8", "replace")[:preview]


def _fb_vec_len(mm, pos, size):
    tgt = pos + _fb_u32(mm, pos, size)
    return _fb_u32(mm, tgt, size)


def _tflite_graph(mm, root, size, counts):
    budget = ModelParseBudget("TFLite", max_steps=MAX_TFLITE_TABLE_STEPS)

    def field(obj, idx):
        budget.tick(1)
        return _fb_field(mm, obj, idx, size)

    def scalar(obj, idx, byte=False):
        pos = field(obj, idx)
        if pos is None:
            return 0
        return mm[pos] if byte else _fb_u32(mm, pos, size)

    def string(obj, idx):
        pos = field(obj, idx)
        return _fb_string(mm, pos, size, 256) if pos is not None else ""

    notes = []

    def vector(obj, idx, limit, tables=False, *, capped=False):
        pos = field(obj, idx)
        if pos is None:
            return []
        start = pos + _fb_u32(mm, pos, size)
        n = _fb_u32(mm, start, size)
        if start + 4 + n * 4 > size or (not capped and n > limit):
            raise ValueError("TFLite 向量越界或超过分析上限")
        if n > limit:
            if not notes:
                notes.append(f"张量或算子超过 {MAX_TENSOR_ROWS} 行，展示已截断")
            n = limit
        budget.tick(max(1, n))
        if tables:
            return [at + _fb_u32(mm, at, size) for at in range(start+4, start+4+n*4, 4)]
        return list(struct.unpack_from(f"<{n}i", mm, start+4))

    types = "FLOAT32 FLOAT16 INT32 UINT8 INT64 STRING BOOL INT16 COMPLEX64 INT8 FLOAT64 COMPLEX128 UINT64 RESOURCE VARIANT UINT32 UINT16 INT4 BFLOAT16".split()
    names = {0:"ADD", 3:"CONV_2D", 4:"DEPTHWISE_CONV_2D", 9:"FULLY_CONNECTED",
             16:"LSTM", 18:"MUL", 22:"RESHAPE", 25:"SOFTMAX", 44:"UNIDIRECTIONAL_SEQUENCE_LSTM"}
    codes, tensors, layers, findings, histogram = [], [], [], [], {}
    for obj in vector(root, 1, 4096, True):
        modern = field(obj, 3)
        if modern is not None:
            code = struct.unpack_from("<i", mm, modern)[0]
        else:
            legacy = field(obj, 0)
            code = struct.unpack_from("<b", mm, legacy)[0] if legacy is not None else 0
        name = names.get(code, f"BUILTIN_{code}")
        if code == 32:
            name = string(obj, 1) or "CUSTOM"
            if len(findings) < MAX_FINDINGS:
                findings.append(dict(level="warn", title="自定义算子", detail=name))
        codes.append(name)
    # Read only buffers referenced by displayed tensors. A large buffer table
    # does not require creating a Python integer for every unused offset.
    buffer_pos = field(root, 4)
    buffer_count = _fb_vec_len(mm, buffer_pos, size) if buffer_pos is not None else 0
    buffer_base = buffer_pos + _fb_u32(mm, buffer_pos, size) + 4 if buffer_count else 0
    if buffer_base + buffer_count * 4 > size:
        raise ValueError("TFLite 缓冲区表越界")
    tensor_total = layer_total = 0
    for g, graph in enumerate(vector(root, 2, 1024, True)):
        row_pos = field(graph, 0)
        row_count = _fb_vec_len(mm, row_pos, size) if row_pos is not None else 0
        op_pos = field(graph, 3)
        tensor_total += row_count
        layer_total += _fb_vec_len(mm, op_pos, size) if op_pos is not None else 0
        rows = vector(graph, 0, MAX_TENSOR_ROWS-len(tensors), True, capped=True)
        for i, obj in enumerate(rows):
            shape = vector(obj, 0, 64)
            typ, buf = scalar(obj, 1, True), scalar(obj, 2)
            if buf >= buffer_count:
                raise ValueError("TFLite 缓冲区索引越界")
            ref = buffer_base + 4 * buf
            buffer = ref + _fb_u32(mm, ref, size)
            pos = field(buffer, 0)
            offset = pos + _fb_u32(mm, pos, size) + 4 if pos is not None else 0
            length = _fb_u32(mm, offset-4, size) if offset else 0
            if not length:
                external, extent = field(buffer, 1), field(buffer, 2)
                if external is not None or extent is not None:
                    offset = struct.unpack_from("<Q", mm, external)[0] if external is not None else 0
                    length = struct.unpack_from("<Q", mm, extent)[0] if extent is not None else 0
                    if length and offset <= 1:
                        raise ValueError("TFLite 外部缓冲区偏移无效")
            if offset + length > size:
                raise ValueError("TFLite 缓冲区越界")
            dtype = types[typ] if typ < len(types) else f"TYPE_{typ}"
            histogram[dtype] = histogram.get(dtype, 0) + 1
            tensors.append(dict(name=string(obj, 3) or f"g{g}:{i}", subgraph=g, index=i,
                                dtype=dtype, shape=shape, buffer=buf, bytes=length, offset=offset))
        for i, obj in enumerate(vector(graph, 3, MAX_TENSOR_ROWS-len(layers), True, capped=True)):
            code = scalar(obj, 0)
            inputs, outputs = vector(obj, 1, 128), vector(obj, 2, 128)
            if code >= len(codes) or any(k < -1 or k >= row_count for k in inputs + outputs):
                raise ValueError("TFLite 算子或张量索引越界")
            layers.append(dict(name=codes[code], type=codes[code], subgraph=g, index=i,
                               inputs=inputs, outputs=outputs))
    counts.update(tensors=tensor_total, layers=layer_total)
    truncated = len(tensors) < tensor_total or len(layers) < layer_total
    return dict(tensors=tensors, layers=layers, tensor_types=list(histogram.items()), truncated=truncated,
                findings=findings, notes=notes, counts=counts,
                metadata=[dict(key=f"g{r['subgraph']} op {r['index']}", type="operator",
                               value=r["name"]) for r in layers[:1000]])


def _analyze_tflite(p: Path, size: int):
    with open(p, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            if bytes(mm[4:8]) != b"TFL3":
                raise ValueError("不是 TFLite flatbuffer")
            root = _fb_u32(mm, 0, size)
            vt, vlen = _fb_table(mm, root, size)
            version = 0
            desc = ""
            counts = {}
            for idx, name in ((1, "operator_codes"), (2, "subgraphs"), (4, "buffers")):
                pos = _fb_field(mm, root, idx, size)
                if pos is not None:
                    counts[name] = _fb_vec_len(mm, pos, size)
            ver_pos = _fb_field(mm, root, 0, size)
            if ver_pos is not None:
                version = _fb_u32(mm, ver_pos, size)
            desc_pos = _fb_field(mm, root, 3, size)
            if desc_pos is not None:
                desc = _fb_string(mm, desc_pos, size)
            summary = [["格式", "TensorFlow Lite"], ["模型版本", version],
                       ["算子码", counts.get("operator_codes", "?")],
                       ["子图数", counts.get("subgraphs", "?")],
                       ["缓冲区数", counts.get("buffers", "?")],
                       ["描述", desc or "?"], ["文件大小", _fmt_bytes(size)]]
            graph = _tflite_graph(mm, root, size, counts)
            summary.extend([["张量", counts["tensors"]], ["算子", counts["layers"]]])
            return dict(summary=summary, **graph)
        finally:
            mm.close()


# ------------------------------ RKNN / HDF5 / NPY / NPZ / ncnn / protobuf ------------------------------

_RKNN_PLATFORMS = (
    "RK3588S", "RK3588", "RK3576", "RK3568", "RK3566", "RK3562",
    "RV1126", "RV1109", "RV1106", "RV1103", "RK3399PRO", "RK1808", "RK2118",
)


def _extract_rknn_json(p: Path, size: int, head: bytes) -> tuple[dict | None, int]:
    """在有界窗口内定位并解析 RKNN v1/v2 内嵌 JSON 清单（兼容头部偏移指针与首尾块扫描）。"""
    dec = json.JSONDecoder()
    cand_windows: list[tuple[int, bytes]] = []

    # 1) RKNN v2 常见头部布局: [0:8]="RKNN\0...", [8:16]=ver, [16:24]=weight_sz, [24:32]=json_sz
    if len(head) >= 32 and head[:4] == b"RKNN":
        w_sz, j_sz = struct.unpack_from("<QQ", head, 16)
        for hdr_len in (32, 40, 48, 64):
            j_off = hdr_len + w_sz
            if 0 < j_sz <= 2 * 1024 * 1024 and 16 <= j_off < size and j_off + j_sz <= size:
                try:
                    with p.open("rb") as f:
                        f.seek(j_off)
                        cand_windows.append((j_off, f.read(int(j_sz))))
                except OSError:
                    pass

    # 2) 首部 256 KB 与尾部 512 KB 兜底扫描
    head_win = min(size, 262144)
    try:
        with p.open("rb") as f:
            cand_windows.append((0, f.read(head_win)))
            if size > head_win:
                tail_len = min(524288, size - head_win)
                tail_off = size - tail_len
                f.seek(tail_off)
                cand_windows.append((tail_off, f.read(tail_len)))
    except OSError:
        pass

    _MANIFEST_KEYS = ("target_platform", "ori_network_platform", "toolkit_version",
                      "norm_tensor", "tensors", "inputs", "outputs", "nodes", "custom_op")
    for base_off, buf in cand_windows:
        if b"{" not in buf:
            continue
        text = buf.decode("utf-8", errors="ignore")
        idx = 0
        tried = 0
        while tried < 48:
            pos = text.find("{", idx)
            if pos < 0:
                break
            idx = pos + 1
            # 快速跳过明显不含关键字段的碎片
            near = text[pos:pos + 2048]
            if '"' not in near:
                continue
            tried += 1
            try:
                obj, _ = dec.raw_decode(text[pos:])
            except Exception:
                continue
            if isinstance(obj, dict) and any(k in obj for k in _MANIFEST_KEYS):
                return obj, base_off + pos
    return None, -1


def _analyze_rknn(p: Path, size: int):
    head = _read_head(p, 8192)
    ver_word = struct.unpack_from("<Q", head, 8)[0] if len(head) >= 16 else 0
    w_sz = struct.unpack_from("<Q", head, 16)[0] if len(head) >= 24 else 0
    j_sz = struct.unpack_from("<Q", head, 24)[0] if len(head) >= 32 else 0
    ver_major = ver_word & 0xFFFF
    encrypted_flag = bool(ver_word & 0xFFFF0000)

    manifest, j_off = _extract_rknn_json(p, size, head)
    metadata = []
    tensors = []
    findings = []
    notes = []

    # 扫描头部与尾部可打印特征（目标 NPU 平台、动态库自定义算子、可疑命令/URL）
    sample_blob = head
    if size > len(head):
        try:
            with p.open("rb") as f:
                f.seek(max(0, size - min(size, 262144)))
                sample_blob = head + b"\n" + f.read(262144)
        except OSError:
            pass
    up_blob = sample_blob.upper()

    target_plat = ""
    ori_fw = ""
    tk_ver = ""
    custom_ops = []

    if isinstance(manifest, dict):
        target_plat = str(manifest.get("target_platform") or manifest.get("target") or "").strip().upper()
        ori_fw = str(manifest.get("ori_network_platform") or manifest.get("framework") or "").strip()
        tk_ver = str(manifest.get("toolkit_version") or manifest.get("version") or "").strip()
        for k, v in manifest.items():
            if isinstance(v, (str, int, float, bool)):
                metadata.append({"key": str(k), "type": type(v).__name__, "value": str(v)[:300]})
            elif k in ("npu_core_num", "quantize_parameters", "mean_values", "std_values"):
                metadata.append({"key": str(k), "type": "json", "value": _clip(json.dumps(v, ensure_ascii=False), 260)})

        # 解析输入 / 输出 / 内部张量（兼容 tensors / norm_tensor / inputs+outputs 多种 RKNN 清单结构）
        raw_tlist = []
        for tkey, role in (("inputs", "input"), ("outputs", "output"), ("tensors", ""), ("norm_tensor", "")):
            arr = manifest.get(tkey)
            if isinstance(arr, list):
                for item in arr:
                    if isinstance(item, dict):
                        raw_tlist.append((role, item))
        seen_tnames = set()
        dtype_counter: Counter = Counter()
        dtype_bytes: Counter = Counter()
        _DTYPE_ITEMSZ = {"FLOAT32": 4, "FP32": 4, "FLOAT": 4, "FLOAT16": 2, "FP16": 2,
                         "BFLOAT16": 2, "INT8": 1, "UINT8": 1, "INT16": 2, "UINT16": 2,
                         "INT32": 4, "INT64": 8, "BOOL": 1}
        for idx, (role, td) in enumerate(raw_tlist[:MAX_TENSOR_ROWS]):
            tname = str(td.get("name") or td.get("tensor_name") or f"tensor_{idx}").strip()
            if tname in seen_tnames:
                continue
            seen_tnames.add(tname)
            dt = str(td.get("dtype") or td.get("type") or td.get("data_type") or "INT8").strip().upper()
            raw_dims = td.get("dims") or td.get("shape") or td.get("size") or []
            shape = _bounded_shape(raw_dims, limit=8)
            params = _prod(shape) if shape else 0
            b_sz = int(td.get("bytes") or td.get("n_bytes") or (params * _DTYPE_ITEMSZ.get(dt, 1)))
            t_off = int(td.get("offset") or (48 if w_sz else 0))
            role_tag = td.get("role") or role
            if role_tag:
                metadata.append({"key": f"io.{role_tag}.{tname}", "type": dt,
                                 "value": f"shape={shape}" + (f" qnt={td.get('qnt_type')}" if td.get("qnt_type") else "")})
            tensors.append({
                "name": tname,
                "dtype": dt,
                "shape": shape,
                "params": params,
                "bytes": b_sz,
                "offset": t_off,
            })
            dtype_counter[dt] += 1
            dtype_bytes[dt] += b_sz
        tensor_types = [[dt, f"{cnt} 个 / {_fmt_bytes(dtype_bytes[dt])}"] for dt, cnt in dtype_counter.most_common()]

        cop = manifest.get("custom_op") or manifest.get("custom_ops")
        if isinstance(cop, list):
            for c in cop[:16]:
                custom_ops.append(str(c.get("op_type") or c.get("lib") or c) if isinstance(c, dict) else str(c))
        elif cop:
            custom_ops.append(str(cop))
    else:
        tensor_types = []

    if not target_plat:
        for plat in _RKNN_PLATFORMS:
            if plat.encode("ascii") in up_blob:
                target_plat = plat
                metadata.append({"key": "target_platform", "type": "probe", "value": plat})
                break

    # 检测外部 .so 自定义算子加载风险（NPU 初始化 dlopen 执行任意原生代码）
    so_hits = re.findall(rb"[A-Za-z0-9_./-]{3,80}\.so(?:\.[0-9]+)?", sample_blob)
    so_names = sorted({h.decode("ascii", "ignore") for h in so_hits
                       if not h.lower().startswith((b"libc.so", b"libm.so", b"librknn"))})
    if custom_ops or so_names or b"rknn_register_custom_ops" in sample_blob:
        detail_parts = []
        if custom_ops:
            detail_parts.append("清单声明 custom_op: " + ", ".join(custom_ops[:6]))
        if so_names:
            detail_parts.append("内嵌外部动态库路径: " + ", ".join(so_names[:6]))
        findings.append({
            "level": "high",
            "title": "RKNN 声明自定义算子或外部动态库引用",
            "detail": "；".join(detail_parts) or "检测到自定义算子注册钩子，加载或推理时可能触发 dlopen 执行原生代码。",
        })

    # 检测头部声明区间与文件真实长度的一致性
    if w_sz and j_sz and len(head) >= 32:
        expected_min = 32 + w_sz + j_sz
        if expected_min > size and not encrypted_flag:
            findings.append({
                "level": "warn",
                "title": "RKNN 权重/元数据区长度超出文件大小",
                "detail": f"头部声明权重 {_fmt_bytes(w_sz)} + 元数据 {_fmt_bytes(j_sz)} > 文件 {_fmt_bytes(size)}，文件可能截断或头部被篡改。",
            })
        elif size > expected_min + 65536 and j_off >= 0:
            findings.append({
                "level": "warn",
                "title": "RKNN 尾部存在未声明附加数据",
                "detail": f"有效模型区结束后仍余 {_fmt_bytes(size - expected_min)} 字节附加负载，建议在十六进制视图排查是否夹带隐藏数据。",
            })

    if encrypted_flag and not manifest:
        findings.append({
            "level": "warn",
            "title": "RKNN 元数据已加密或混淆",
            "detail": f"版本标志字 0x{ver_word:x} 置位且未检出明文 JSON 清单，无法静态审计内部算子图。",
        })
    elif not findings:
        findings.append({
            "level": "ok",
            "title": "RKNN 结构与静态安全检查通过",
            "detail": f"目标 NPU 平台: {target_plat or '未标注'}"
                      + (f"，来源框架: {ori_fw}" if ori_fw else "")
                      + f"，解析到 {len(tensors)} 个张量且未见外部自定义算子动态库。",
        })

    summary = [
        ["格式", f"Rockchip RKNN (v{ver_major or '?'})"],
        ["目标 NPU 平台", target_plat or "未标注"],
        ["源模型框架", ori_fw or "未知"],
        ["Toolkit 版本", tk_ver or "未知"],
        ["张量数量", len(tensors)],
        ["权重区大小", _fmt_bytes(w_sz) if w_sz and w_sz <= size else "?"],
        ["清单偏移", f"0x{j_off:x}" if j_off >= 0 else "未检出明文 JSON"],
        ["文件大小", _fmt_bytes(size)],
    ]
    return {
        "summary": summary,
        "metadata": metadata[:MAX_META_ROWS],
        "tensors": tensors,
        "tensor_types": tensor_types,
        "findings": findings,
        "notes": notes,
        "target_platform": target_plat,
        "counts": {"tensors": len(tensors), "metadata": len(metadata)},
    }


def _analyze_hdf5(p: Path, size: int):
    head = _read_head(p, 512)
    ver = head[8] if len(head) > 8 else 0
    rel = list(head[9:12]) if len(head) >= 12 else []
    summary = [["格式", "HDF5 / Keras"], ["超级块版本", ver],
               ["文件大小", _fmt_bytes(size)],
               ["头 16 字节", " ".join(f"{b:02x}" for b in head[:16])]]
    notes = ["HDF5 深层结构（数据集/属性）v1 未展开；可用字符串视图查看层名"]
    if rel:
        notes.append(f"超级块版本字节: {rel}")
    return {"summary": summary, "metadata": [], "tensors": [], "tensor_types": [],
            "findings": [], "notes": notes, "counts": {}}


def _analyze_npy(p: Path, size: int):
    with open(p, "rb") as f:
        head = f.read(512)
        if head[:6] != b"\x93NUMPY":
            raise ValueError("不是 .npy")
        ver = (head[6], head[7])
        if ver[0] == 1:
            hlen = struct.unpack_from("<H", head, 8)[0]
            hstart = 10
        else:
            hlen = struct.unpack_from("<I", head, 8)[0]
            hstart = 12
        if hlen > 100000 or hstart + hlen > size:
            raise ValueError("npy 头长度异常")
        f.seek(hstart)
        htext = f.read(hlen).decode("latin-1", "replace")
    try:
        d = ast.literal_eval(htext.strip())
    except Exception as e:
        raise ValueError(f"npy 头解析失败: {e}")
    descr = str(d.get("descr", "?"))
    shape = _bounded_shape(d.get("shape", []), limit=16)
    m = re.match(r"[<>|=]?([a-zA-Z])(\d+)", descr)
    itemsize = int(m.group(2)) if m else 1
    if descr in ("|O", "|S") or "V" in descr:
        itemsize = 8
    n = _prod(shape)
    b = n * itemsize
    summary = [["格式", "NumPy .npy"], ["dtype", descr], ["shape", str(shape)],
               ["元素数", f"{n:,}"], ["数据字节", _fmt_bytes(b)],
               ["存储顺序", "Fortran" if d.get("fortran_order") else "C"],
               ["头部长度", hlen]]
    row = {"name": p.stem, "dtype": descr, "shape": shape, "params": n, "bytes": b,
           "offset": hstart + hlen}
    return {"summary": summary, "metadata": [], "tensors": [row], "tensor_types": [[descr, f"1 个 / {_fmt_bytes(b)}"]],
            "findings": [], "notes": [], "counts": {"tensors": 1}}


def _npy_header_from_bytes(blob):
    if len(blob) < 12 or blob[:6] != b"\x93NUMPY":
        return None
    ver = (blob[6], blob[7])
    if ver[0] == 1:
        hlen = struct.unpack_from("<H", blob, 8)[0]
        hstart = 10
    else:
        if len(blob) < 16:
            return None
        hlen = struct.unpack_from("<I", blob, 8)[0]
        hstart = 12
    if hlen > 200000 or hstart + hlen > len(blob):
        return None
    try:
        return ast.literal_eval(blob[hstart:hstart + hlen].decode("latin-1", "replace").strip())
    except Exception:
        return None


def _analyze_npz(p: Path, size: int):
    rows = []
    findings = []
    _preflight_zip(p, check_ratios=True)
    with zipfile.ZipFile(p) as zf:
        infos = [i for i in zf.infolist() if i.filename.lower().endswith(".npy")]
        for i in infos[:MAX_TENSOR_ROWS]:
            h = None
            try:
                with zf.open(i.filename) as fp:
                    h = _npy_header_from_bytes(fp.read(1024))
            except Exception:
                pass
            shape = []
            descr = "?"
            if isinstance(h, dict):
                descr = str(h.get("descr", "?"))
                try:
                    shape = _bounded_shape(h.get("shape", []), limit=16)
                except Exception:
                    shape = []
            rows.append({"name": i.filename, "dtype": descr, "shape": shape,
                         "params": _prod(shape), "bytes": i.file_size, "offset": 0})
    summary = [["格式", "NumPy .npz"], ["数组数", len(rows)], ["文件大小", _fmt_bytes(size)]]
    return {"summary": summary, "metadata": [], "tensors": rows,
            "tensor_types": [], "findings": findings, "notes": [], "counts": {"tensors": len(rows)}}


def _analyze_ncnn_param(p: Path, size: int):
    with open(p, "rb") as f:
        raw = f.read(min(size, 32 * 1024 * 1024))
    text = raw.decode("utf-8", "replace")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "7767517":
        raise ValueError("不是 ncnn param 文件")
    layer_count = blob_count = 0
    if len(lines) > 1:
        parts = lines[1].split()
        if len(parts) >= 2:
            layer_count, blob_count = int(parts[0]), int(parts[1])
    rows = []
    type_hist = Counter()
    for line in lines[2:2 + layer_count]:
        t = line.split()
        if len(t) < 4:
            continue
        ltype, lname = t[0], t[1]
        try:
            nb, nt = int(t[2]), int(t[3])
        except ValueError:
            continue
        bottoms = t[4:4 + nb]
        tops = t[4 + nb:4 + nb + nt]
        params = t[4 + nb + nt:]
        type_hist[ltype] += 1
        rows.append({"name": lname, "dtype": ltype, "shape": [len(bottoms), len(tops)],
                     "params": None, "bytes": 0, "offset": 0,
                     "bottoms": bottoms, "tops": tops, "params_text": _clip(" ".join(params), 200)})
    types = [[k, f"{v} 层"] for k, v in type_hist.most_common(30)]
    summary = [["格式", "ncnn param"], ["层数", layer_count], ["Blob 数", blob_count],
               ["实际解析层", len(rows)], ["文件大小", _fmt_bytes(size)]]
    notes = []
    sibling = p.with_suffix(".bin")
    if sibling.is_file():
        notes.append(f"权重文件: {sibling.name}（{_fmt_bytes(sibling.stat().st_size)}）")
    return {"summary": summary, "metadata": [], "tensors": rows, "layers": rows,
            "tensor_types": types, "findings": [], "notes": notes,
            "counts": {"layers": layer_count}}


def _analyze_ncnn_bin(p: Path, size: int):
    param = p.with_suffix(".param")
    summary = [["格式", "ncnn 权重"], ["文件大小", _fmt_bytes(size)]]
    notes = []
    if param.is_file():
        try:
            with open(param, "rb") as f:
                first = f.read(64).decode("latin-1", "replace").splitlines()
            summary.append(["参数文件", param.name])
            if len(first) > 1:
                summary.append(["参数头", first[1].strip()])
        except Exception:
            pass
    else:
        notes.append("未找到同名 .param 参数文件")
    return {"summary": summary, "metadata": [], "tensors": [], "tensor_types": [],
            "findings": [], "notes": notes, "counts": {}}


def _analyze_protobuf(p: Path, size: int):
    head = _read_head(p, 65536)
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    ratio = printable / max(1, len(head))
    summary = [["格式", "Protobuf 容器"], ["文件大小", _fmt_bytes(size)],
               ["头部可打印比例", f"{ratio:.0%}"],
               ["头 16 字节", " ".join(f"{b:02x}" for b in head[:16])]]
    notes = ["未识别具体 protobuf 架构（可能是 CoreML / Paddle 等）；可查看字符串与十六进制"]

    # Caffe binary models are protobuf messages too, but the generic container
    # result used to discard the most useful information.  Parse only the
    # bounded NetParameter/LayerParameter envelope here.  Blob payloads remain
    # opaque, so this never materializes the 50+ MiB weight arrays.
    if p.suffix.lower() == ".caffemodel":
        layers = []
        layer_types = Counter()
        blob_count = 0
        blob_bytes = 0
        truncated = False
        # caffe.proto V1LayerParameter.LayerType.  The numeric values are
        # sparse and differ from the field numbers in LayerParameter.
        legacy_types = {
            0: "NONE", 1: "ACCURACY", 2: "BNLL", 3: "CONCAT",
            4: "CONVOLUTION", 5: "DATA", 6: "DROPOUT",
            7: "EUCLIDEAN_LOSS", 8: "FLATTEN", 9: "HDF5_DATA",
            10: "HDF5_OUTPUT", 11: "IM2COL", 12: "IMAGE_DATA",
            13: "INFOGAIN_LOSS", 14: "INNER_PRODUCT", 15: "LRN",
            16: "MULTINOMIAL_LOGISTIC_LOSS", 17: "POOLING", 18: "RELU",
            19: "SIGMOID", 20: "SOFTMAX", 21: "SOFTMAX_LOSS",
            22: "SPLIT", 23: "TANH", 24: "WINDOW_DATA",
            25: "ELTWISE", 26: "POWER", 27: "SIGMOID_CROSS_ENTROPY_LOSS",
            28: "HINGE_LOSS", 29: "MEMORY_DATA", 30: "ARGMAX",
            31: "THRESHOLD", 32: "DUMMY_DATA", 33: "SLICE",
            34: "MVN", 35: "ABSVAL", 36: "SILENCE",
            37: "CONTRASTIVE_LOSS", 38: "EXP", 39: "DECONVOLUTION",
        }
        try:
            with open(p, "rb") as fp:
                mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
                try:
                    root_fields = 0
                    for fn, wt, span, _ in _pb_fields(mm, 0, size):
                        root_fields += 1
                        if root_fields > 10000:
                            truncated = True
                            break
                        # Caffe's legacy NetParameter stores layers in field 2,
                        # while current exports use field 100.
                        if wt != 2 or fn not in (2, 100):
                            continue
                        name = ""
                        layer_type = ""
                        legacy_type = None
                        bottoms, tops = [], []
                        local_blobs = 0
                        local_blob_bytes = 0
                        layer_fields = []
                        for field_index, field_row in enumerate(_pb_fields(mm, span[0], span[1])):
                            if field_index >= 20000:
                                truncated = True
                                break
                            layer_fields.append(field_row)
                        # Legacy V1LayerParameter has type=5 (varint),
                        # bottom=2, top=3, name=4, blobs=6. Modern
                        # LayerParameter has name=1, type=2, bottom=3,
                        # top=4, blobs=7. Decide from the legacy enum field
                        # before interpreting repeated strings.
                        for lf, lwt, value, _ in layer_fields:
                            if lwt == 0 and lf == 5:
                                legacy_type = int(value)
                                break
                        try:
                            for lf, lwt, value, _ in layer_fields:
                                if lwt == 2 and lf in (1, 2, 3, 4):
                                    text = _pb_text(mm, value, 256)
                                    if legacy_type is not None:
                                        if lf == 2:
                                            bottoms.append(text)
                                        elif lf == 3:
                                            tops.append(text)
                                        elif lf == 4:
                                            name = name or text
                                    else:
                                        if lf == 1:
                                            name = text
                                        elif lf == 2:
                                            layer_type = text
                                        elif lf == 3:
                                            bottoms.append(text)
                                        elif lf == 4:
                                            tops.append(text)
                                elif lwt == 2 and lf in ((6,) if legacy_type is not None else (7,)):
                                    local_blobs += 1
                                    local_blob_bytes += value[1] - value[0]
                        except _PBError:
                            truncated = True
                        # Legacy V1 layers carry their display name in field 4
                        # and the authoritative enum type in field 5.
                        if legacy_type is not None:
                            layer_type = legacy_types.get(legacy_type, f"TYPE_{legacy_type}")
                        layer_type = _clip(layer_type or "?", 80)
                        layer_types[layer_type] += 1
                        blob_count += local_blobs
                        blob_bytes += local_blob_bytes
                        if len(layers) < MAX_EXT_OPS:
                            layers.append({"name": _clip(name or f"layer_{len(layers) + 1}", 160),
                                           "type": layer_type,
                                           "bottom": bottoms[:8], "top": tops[:8],
                                           "blobs": local_blobs,
                                           "blob_bytes": local_blob_bytes})
                        else:
                            truncated = True
                finally:
                    mm.close()
        except (OSError, _PBError, ValueError):
            truncated = True
        if layers:
            top_types = [[name, count] for name, count in layer_types.most_common(40)]
            summary = [["格式", "Caffe 模型（protobuf）"], ["文件大小", _fmt_bytes(size)],
                       ["层数", sum(layer_types.values())], ["权重 Blob", blob_count],
                       ["权重 Blob 字节", _fmt_bytes(blob_bytes)],
                       ["层类型", ", ".join(f"{name}×{count}" for name, count in top_types[:8])]]
            notes = []
            if truncated:
                notes.append(f"层列表超过 {MAX_EXT_OPS} 行或存在截断，仅展示前 {MAX_EXT_OPS} 层")
            return {"summary": summary, "metadata": [], "tensors": [],
                    "tensor_types": top_types, "layers": layers, "findings": [],
                    "notes": notes, "truncated": truncated,
                    "counts": {"layers": sum(layer_types.values()), "blobs": blob_count}}
        notes.insert(0, "Caffe protobuf 未解析出层记录，文件可能使用非标准导出格式")
    return {"summary": summary, "metadata": [], "tensors": [], "tensor_types": [],
            "findings": [], "notes": notes, "counts": {}}


_PADDLE_DTYPE_NAMES = {
    0: "BOOL", 1: "INT8", 2: "INT32", 3: "INT64", 4: "FP16",
    5: "FP32", 6: "FP64", 7: "LOD_TENSOR", 8: "SELECTED_ROWS",
    9: "FEED_MINIBATCH", 10: "FETCH_LIST", 11: "STEP_SCOPES",
    12: "LOD_RANK_TABLE", 13: "LOD_TENSOR_ARRAY", 14: "PLACE_LIST",
    15: "READER", 16: "RAW", 17: "TENSOR", 18: "STRING",
    19: "STRINGS", 20: "UINT8", 21: "UINT16", 22: "UINT32",
    23: "UINT64", 24: "COMPLEX64", 25: "COMPLEX128",
}


def _paddle_int64(value):
    """Decode protobuf's unsigned varint representation of an int64 field."""
    value = int(value)
    # Paddle's TensorDesc.dim is repeated int64.  Negative dynamic dimensions
    # such as -1 are encoded as the two's-complement 64-bit value and would
    # otherwise leak into the UI as 18446744073709551615.
    if value >= (1 << 63):
        value -= 1 << 64
    return value


def _paddle_decode_text(mm, span, cap=1000):
    """Decode a bounded protobuf string without retaining a mmap view."""
    return _pb_text(mm, span, cap)


def _paddle_tensor_desc(mm, span):
    dtype = None
    dims = []
    try:
        for fn, wt, val, _ in _pb_fields(mm, span[0], span[1]):
            if fn == 1 and wt == 0:
                dtype = int(val)
            elif fn == 2 and wt == 0 and len(dims) < 16:
                # TensorDesc.dim is a repeated int64 field.  Paddle's
                # protobuf is emitted unpacked by the exporter in older
                # releases and packed in newer ones, so handle both forms.
                dims.append(_paddle_int64(val))
            elif fn == 2 and wt == 2:
                pos = val[0]
                while pos < val[1] and len(dims) < 16:
                    item, pos = _pb_varint(mm, pos, val[1])
                    dims.append(_paddle_int64(item))
    except _PBError:
        pass
    return dtype, dims


def _paddle_var_desc(mm, span):
    name = ""
    dtype = None
    dims = []
    persistable = False
    try:
        for fn, wt, val, _ in _pb_fields(mm, span[0], span[1]):
            if fn == 1 and wt == 2:
                name = _paddle_decode_text(mm, val, 500)
            elif fn == 2 and wt == 2:
                # VarDesc.type -> VarType.  For LOD_TENSOR, field 3 contains
                # a LodTensorDesc whose field 1 is the TensorDesc.
                for f2, w2, v2, _ in _pb_fields(mm, val[0], val[1]):
                    if f2 == 1 and w2 == 0:
                        dtype = int(v2)
                    elif f2 == 3 and w2 == 2:
                        for f3, w3, v3, _ in _pb_fields(mm, v2[0], v2[1]):
                            if f3 == 1 and w3 == 2:
                                tdtype, tdims = _paddle_tensor_desc(mm, v3)
                                if tdtype is not None:
                                    dtype = tdtype
                                if tdims:
                                    dims = tdims
            elif fn == 3 and wt == 0:
                persistable = bool(val)
    except _PBError:
        pass
    dtype_name = _PADDLE_DTYPE_NAMES.get(dtype, f"TYPE_{dtype}" if dtype is not None else "?")
    return {"name": name, "dtype": dtype_name, "shape": dims[:16],
            "persistable": persistable}


def _paddle_op_desc(mm, span, index):
    op_type = ""
    inputs = []
    outputs = []
    try:
        for fn, wt, val, _ in _pb_fields(mm, span[0], span[1]):
            # OpDesc.input/output are field 1/2.  Each Var message has the
            # parameter name in field 1 and one or more argument names in
            # field 2.  ``type`` is field 3 in Paddle's ProgramDesc schema.
            if fn in (1, 2) and wt == 2:
                parameter = ""
                args = []
                for f2, w2, v2, _ in _pb_fields(mm, val[0], val[1]):
                    if f2 == 1 and w2 == 2:
                        parameter = _paddle_decode_text(mm, v2, 500)
                    elif f2 == 2 and w2 == 2:
                        args.append(_paddle_decode_text(mm, v2, 500))
                target = inputs if fn == 1 else outputs
                target.extend(args or ([parameter] if parameter else []))
            elif fn == 3 and wt == 2:
                op_type = _paddle_decode_text(mm, val, 300)
    except _PBError:
        pass
    return {"name": f"{op_type or 'op'}_{index}",
            "op_type": op_type or "?", "bottoms": inputs[:64], "tops": outputs[:64],
            "params": None, "bytes": 0, "offset": 0}


def _paddle_pair_notes(p: Path, size: int):
    notes = []
    sibling = p.with_name(p.stem + ".pdiparams")
    if sibling.is_file():
        notes.append(f"配套权重: {sibling.name}（{_fmt_bytes(sibling.stat().st_size)}）")
        info = sibling.with_name(sibling.name + ".info")
        if info.is_file():
            # The .info sidecar is a pickle metadata file.  Read only its
            # opcode stream and count bounded Unicode names.  Never call
            # pickle.loads or import a module from untrusted model data.
            names = []
            try:
                with open(info, "rb") as fp:
                    for op, arg, _ in pickletools.genops(_PickleGuardedReader(fp)):
                        if op.name in ("BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8", "UNICODE"):
                            text = str(arg)
                            if text and text not in names and len(names) < 2000:
                                names.append(text)
                if names:
                    notes.append(f"权重元数据: {info.name}，识别 {len(names)} 个名称")
            except Exception as exc:
                notes.append(f"权重元数据只读扫描失败: {type(exc).__name__}")
    else:
        notes.append("未找到同目录配套 .pdiparams 权重文件")
    return notes


def _analyze_paddle(p: Path, size: int):
    """Parse Paddle ProgramDesc without executing a model or importing Paddle.

    Paddle's inference ``.pdmodel`` is a protobuf ProgramDesc.  We expose
    bounded variable and operator summaries and leave the separate
    ``.pdiparams`` file as a read-only pairing note.  The latter is a binary
    tensor container whose layout varies by Paddle release, so guessing its
    tensor table would be less reliable than reporting the verified sibling.
    """
    vars_out = []
    layers = []
    block_count = 0
    try:
        with open(p, "rb") as fp:
            mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                for fn, wt, val, _ in _pb_fields(mm, 0, size):
                    if fn != 1 or wt != 2:
                        continue
                    block_count += 1
                    block_vars = 0
                    block_ops = 0
                    for f2, w2, v2, _ in _pb_fields(mm, val[0], val[1]):
                        if f2 == 3 and w2 == 2:
                            block_vars += 1
                            if len(vars_out) < MAX_PADDLE_VARS:
                                item = _paddle_var_desc(mm, v2)
                                if item["name"]:
                                    vars_out.append(item)
                        elif f2 == 4 and w2 == 2:
                            block_ops += 1
                            if len(layers) < MAX_PADDLE_OPS:
                                layers.append(_paddle_op_desc(mm, v2, len(layers)))
                    if block_count >= 128:
                        break
            finally:
                mm.close()
    except (_PBError, OSError, ValueError) as exc:
        raise ValueError(f"Paddle ProgramDesc 解析失败: {exc}") from exc

    if not block_count:
        raise ValueError("Paddle ProgramDesc 没有 block")
    type_hist = Counter(row["op_type"] for row in layers)
    persistable = sum(1 for row in vars_out if row["persistable"])
    summary = [["格式", "PaddlePaddle ProgramDesc"], ["文件大小", _fmt_bytes(size)],
               ["Block 数", block_count], ["变量 / 持久化变量", f"{len(vars_out)} / {persistable}"],
               ["算子层数", len(layers)], ["配对权重", "检查同目录 .pdiparams"]]
    notes = _paddle_pair_notes(p, size)
    if len(vars_out) >= MAX_PADDLE_VARS:
        notes.append(f"变量超过上限，仅列出前 {MAX_PADDLE_VARS} 个")
    if len(layers) >= MAX_PADDLE_OPS:
        notes.append(f"算子超过上限，仅列出前 {MAX_PADDLE_OPS} 个")
    return {"summary": summary, "metadata": [], "tensors": vars_out, "layers": layers,
            "tensor_types": [[k, f"{v} 层"] for k, v in type_hist.most_common(40)],
            "findings": [], "notes": notes,
            "counts": {"tensors": len(vars_out), "layers": len(layers), "blocks": block_count}}


def _analyze_paddle_params(p: Path, size: int):
    """Describe a Paddle inference weight sidecar without deserializing it.

    ``pdiparams`` has changed its record layout across Paddle releases.  The
    sibling ProgramDesc and optional ``.info`` sidecar are stable enough to
    establish pairing, while guessing a tensor table from raw float bytes
    would produce false shapes.  Keep this handler bounded and explicit.
    """
    notes = []
    model = p.with_name(p.stem + ".pdmodel")
    if model.is_file():
        notes.append(f"配套模型: {model.name}（{_fmt_bytes(model.stat().st_size)}）")
    else:
        notes.append("未找到同目录配套 .pdmodel 模型结构")
    info = p.with_name(p.name + ".info")
    name_count = 0
    if info.is_file():
        try:
            names = set()
            with open(info, "rb") as fp:
                for op, arg, _ in pickletools.genops(_PickleGuardedReader(fp)):
                    if op.name in ("BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8", "UNICODE"):
                        text = str(arg)
                        if text and len(names) < 2000:
                            names.add(text)
            name_count = len(names)
            notes.append(f"权重元数据: {info.name}，识别 {name_count} 个名称")
        except Exception as exc:
            notes.append(f"权重元数据只读扫描失败: {type(exc).__name__}")
    notes.append("pdiparams 二进制记录布局随 Paddle 版本变化，未猜测张量形状；请从配套 pdmodel 查看结构")
    summary = [["格式", "PaddlePaddle 推理权重"], ["文件大小", _fmt_bytes(size)],
               ["配对模型", model.name if model.is_file() else "未找到"],
               ["元数据名称", name_count]]
    return {"summary": summary, "metadata": [], "tensors": [], "layers": [],
            "tensor_types": [], "findings": [], "notes": notes,
            "counts": {"metadata_names": name_count}}


def _analyze_rkllm(p: Path, size: int):
    """Provide a bounded container-level view without guessing RKLLM layout.

    RKLLM files produced by different Rockchip toolchains do not expose one
    stable public header.  Keeping this handler deliberately shallow avoids
    treating an arbitrary ``.rkllm`` file as trusted tensor metadata.
    """
    head = _read_head(p, min(size, 4096))
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    ratio = printable / max(1, len(head))
    summary = [["格式", _FORMAT_LABELS["rkllm"]],
               ["文件大小", _fmt_bytes(size)],
               ["识别置信度", "仅扩展名（未验证容器头）"],
               ["头部可打印比例", f"{ratio:.0%}"],
               ["头 16 字节", " ".join(f"{b:02x}" for b in head[:16])]]
    finding = {"level": "info", "title": "RKLLM 仅完成扩展名识别",
               "detail": "当前版本不会猜测 Rockchip RKLLM 的版本、量化或张量布局。请结合厂商工具或十六进制视图确认容器结构。"}
    return {"summary": summary, "metadata": [], "tensors": [], "tensor_types": [],
            "findings": [finding],
            "notes": ["RKLLM 协议版本可能随 Rockchip 工具链变化，未进行结构化解析"],
            "counts": {}}


def _analyze_unknown(p: Path, size: int):
    head = _read_head(p, min(size, 8 * 1024 * 1024))
    ent = _entropy(head)
    hits = []
    for sig, name in ((b"GGUF", "GGUF"), (b"RKNN", "RKNN"), (b"TFL3", "TFLite"),
                      (b"PK\x03\x04", "ZIP"), (b"\x89HDF\r\n\x1a\n", "HDF5"),
                      (b"\x93NUMPY", "NPY"), (b"ggml", "GGML")):
        off = head.find(sig)
        if off >= 0:
            hits.append(f"{name} @ 0x{off:x}")
    summary = [["格式", "未识别二进制"], ["文件大小", _fmt_bytes(size)],
               ["熵（头部 8MB）", ent], ["内嵌签名", "、".join(hits) or "无"]]
    findings = []
    if ent > 7.5:
        findings.append({"level": "info", "title": "高熵数据",
                         "detail": "接近压缩/加密数据的熵值，可能是量化权重或加密容器。"})
    return {"summary": summary, "metadata": [], "tensors": [], "tensor_types": [],
            "findings": findings, "notes": ["未知格式：可用字符串 / 十六进制进行人工分析"],
            "counts": {}}


def _analyze_ggml_legacy(p: Path, size: int):
    head = _read_head(p, 256)
    magic = head[:4].decode("latin-1", "replace")
    summary = [["格式", f"GGML 旧格式（{magic}）"], ["文件大小", _fmt_bytes(size)],
               ["头 16 字节", " ".join(f"{b:02x}" for b in head[:16])]]
    return {"summary": summary, "metadata": [], "tensors": [], "tensor_types": [],
            "findings": [], "notes": ["早期 llama.cpp 格式，建议转换为 GGUF 后分析"],
            "counts": {}}


# ============================ 编辑 / 自检 ============================
# 所有写操作只输出到新文件；结构化编辑仅支持 GGUF / safetensors，
# 其他格式可用字节补丁（同样只写新文件）。全部为流式复制，不整文件载入内存。

_GGUF_EDIT_TYPES = {0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12}
_COPY_CHUNK = 4 << 20
MAX_BYTE_PATCHES = 4096
MAX_BYTE_PATCH_BYTES = 16 * 1024 * 1024


def _write_gguf_str(buf, s):
    b = str(s).encode("utf-8")
    buf.write(struct.pack("<Q", len(b)))
    buf.write(b)


def _gguf_coerce(vtype, raw):
    try:
        if vtype == 8:
            return str(raw)
        if vtype == 7:
            if isinstance(raw, bool):
                return raw
            return str(raw).strip().lower() in ("1", "true", "yes", "on", "是")
        if vtype in (6, 12):
            return float(raw)
        s = str(raw).strip()
        try:
            return int(s, 0)
        except ValueError:
            return int(float(s))
    except Exception:
        raise ValueError(f"值不合法: {raw!r}")


def _write_gguf_scalar(buf, vtype, value):
    if vtype == 8:
        _write_gguf_str(buf, value)
        return
    fmt = GGUF_META_FMT.get(vtype)
    if not fmt:
        raise ValueError(f"未知元数据类型 {vtype}")
    try:
        buf.write(struct.pack(fmt, value))
    except struct.error:
        raise ValueError(f"数值超出 {GGUF_META_TYPES.get(vtype)} 范围: {value}")


def _gguf_scan(f, size):
    cur = _Cur(f, size)
    if cur.read(4) != b"GGUF":
        raise ValueError("不是 GGUF 文件")
    version = cur.u32()
    tensor_count = cur.u64()
    kv_count = cur.u64()
    if kv_count > MAX_GGUF_HEADERS or tensor_count > MAX_GGUF_HEADERS:
        raise ValueError("头部的 KV / 张量数量异常")
    kvs = []
    for _ in range(kv_count):
        key = cur.s(1 << 20)
        start = cur.pos
        vtype = cur.u32()
        value = _gguf_read_value(cur, vtype)
        kvs.append({"key": key, "vtype": vtype, "start": start, "end": cur.pos,
                    "value": value if not isinstance(value, _GGUFArray) else None})
    infos = []
    for _ in range(tensor_count):
        name = cur.s(4096)
        nd = cur.u32()
        if nd > 8:
            raise ValueError(f"张量 {name} 维数异常")
        dims = [cur.u64() for _ in range(nd)]
        infos.append({"name": name, "dims": dims, "ttype": cur.u32(), "off": cur.u64()})
    header_end = cur.pos
    alignment = 32
    for kv in kvs:
        if kv["key"] == "general.alignment" and isinstance(kv["value"], int) \
                and 0 < kv["value"] <= (1 << 24):
            alignment = kv["value"]
    return version, kvs, infos, header_end, _align(header_end, alignment), alignment


def rewrite_gguf(src, dst, meta_updates=None, meta_delete=None,
                 tensor_rename=None, tensor_delete=None):
    meta_updates = dict(meta_updates or {})
    meta_delete = set(meta_delete or [])
    tensor_rename = {str(k): str(v) for k, v in (tensor_rename or {}).items()}
    tensor_delete = set(tensor_delete or [])
    src, dst = Path(src), Path(dst)
    size = src.stat().st_size
    stats = {"format": "gguf", "tensors": 0, "removed": 0, "renamed": 0,
             "meta_edited": 0, "meta_deleted": 0}
    with open(src, "rb") as f:
        version, kvs, infos, _header_end, data_start, alignment = _gguf_scan(f, size)
        by_name = {t["name"]: t for t in infos}
        for old in list(tensor_rename) + list(tensor_delete):
            if old not in by_name:
                raise ValueError(f"张量不存在: {old}")
        known_kv = {kv["key"] for kv in kvs}
        for key in meta_updates:
            if key not in known_kv:
                raise ValueError(f"元数据键不存在: {key}")

        order = sorted(infos, key=lambda t: t["off"])
        spans = {}
        for i, t in enumerate(order):
            abs_off = data_start + t["off"]
            nxt = data_start + order[i + 1]["off"] if i + 1 < len(order) else size
            if abs_off < data_start or abs_off > size or nxt < abs_off:
                raise ValueError(f"张量 {t['name']} 的数据区间异常，拒绝编辑")
            spans[t["name"]] = (abs_off, nxt - abs_off)

        kept = []
        seen = set()
        for t in infos:
            if t["name"] in tensor_delete:
                continue
            new_name = tensor_rename.get(t["name"], t["name"])
            if not new_name or len(new_name.encode("utf-8")) > 4095 or new_name in seen:
                raise ValueError(f"张量名冲突或非法: {new_name!r}")
            seen.add(new_name)
            kept.append({**t, "new_name": new_name})

        rows = []
        for kv in kvs:
            key = kv["key"]
            if key in meta_delete:
                continue
            if key in meta_updates:
                if kv["vtype"] not in _GGUF_EDIT_TYPES:
                    raise ValueError(f"{key} 为数组/复合类型，暂不支持编辑")
                rows.append({"key": key, "vtype": kv["vtype"],
                             "value": _gguf_coerce(kv["vtype"], meta_updates[key])})
            else:
                rows.append({"key": key, "raw": (kv["start"], kv["end"])})

        def build_header(offsets):
            buf = io.BytesIO()
            buf.write(b"GGUF")
            buf.write(struct.pack("<I", version))
            buf.write(struct.pack("<Q", len(kept)))
            buf.write(struct.pack("<Q", len(rows)))
            for r in rows:
                _write_gguf_str(buf, r["key"])
                if "raw" in r:
                    f.seek(r["raw"][0])
                    buf.write(f.read(r["raw"][1] - r["raw"][0]))
                else:
                    buf.write(struct.pack("<I", r["vtype"]))
                    _write_gguf_scalar(buf, r["vtype"], r["value"])
            for t in kept:
                _write_gguf_str(buf, t["new_name"])
                buf.write(struct.pack("<I", len(t["dims"])))
                for d in t["dims"]:
                    buf.write(struct.pack("<Q", d))
                buf.write(struct.pack("<I", t["ttype"]))
                buf.write(struct.pack("<Q", offsets.get(t["name"], 0)))
            return buf.getvalue()

        tmp_hdr = build_header({})
        new_data_start = _align(len(tmp_hdr), alignment)
        offsets = {}
        cursor = new_data_start
        for t in order:
            if t["name"] in tensor_delete:
                continue
            cursor = _align(cursor, alignment)
            offsets[t["name"]] = cursor - new_data_start
            cursor += spans[t["name"]][1]
        hdr = build_header(offsets)
        if len(hdr) != len(tmp_hdr):
            raise ValueError("内部错误：头部长度不一致")

        dst.parent.mkdir(parents=True, exist_ok=True)
        with open(dst, "wb") as out:
            out.write(hdr)
            pad = new_data_start - len(hdr)
            if pad:
                out.write(b"\x00" * pad)
            pos = new_data_start
            for t in order:
                if t["name"] in tensor_delete:
                    continue
                target = new_data_start + offsets[t["name"]]
                if target > pos:
                    out.write(b"\x00" * (target - pos))
                    pos = target
                off, ln = spans[t["name"]]
                f.seek(off)
                remain = ln
                while remain > 0:
                    chunk = f.read(min(_COPY_CHUNK, remain))
                    if not chunk:
                        raise ValueError("源文件提前结束")
                    out.write(chunk)
                    remain -= len(chunk)
                    pos += len(chunk)
    stats["tensors"] = len(kept)
    stats["removed"] = len(tensor_delete)
    stats["renamed"] = sum(1 for t in kept if t["new_name"] != t["name"])
    stats["meta_edited"] = len(meta_updates)
    stats["meta_deleted"] = len(meta_delete)
    stats["size"] = dst.stat().st_size
    return stats


def rewrite_safetensors(src, dst, meta_updates=None, meta_delete=None,
                        tensor_rename=None, tensor_delete=None):
    meta_updates = {str(k): str(v) for k, v in (meta_updates or {}).items()}
    meta_delete = set(meta_delete or [])
    tensor_rename = {str(k): str(v) for k, v in (tensor_rename or {}).items()}
    tensor_delete = set(tensor_delete or [])
    src, dst = Path(src), Path(dst)
    size = src.stat().st_size
    with open(src, "rb") as f:
        prefix = f.read(16)
        if len(prefix) < 9 or prefix[8:9] != b"{":
            raise ValueError("不是 safetensors 文件")
        hlen = struct.unpack("<Q", prefix[:8])[0]
        if hlen <= 2 or hlen > MAX_SAFETENSORS_HEADER_BYTES or hlen > size - 8:
            raise ValueError("头部长度异常")
        f.seek(8)
        head = json.loads(f.read(hlen).decode("utf-8", "replace"))
        if not isinstance(head, dict):
            raise ValueError("头部不是 JSON 对象")
        had_md = "__metadata__" in head
        md = head.pop("__metadata__", None) or {}
        if not isinstance(md, dict):
            md = {}
        entries = []
        for name, info in head.items():
            if not isinstance(info, dict):
                raise ValueError(f"张量 {name} 头信息异常")
            try:
                s, e = (int(info["data_offsets"][0]), int(info["data_offsets"][1]))
            except Exception:
                raise ValueError(f"张量 {name} 的 data_offsets 异常")
            if s < 0 or e < s or 8 + hlen + e > size:
                raise ValueError(f"张量 {name} 的数据区间越界")
            entries.append({"name": str(name), "dtype": str(info.get("dtype") or "?"),
                            "shape": info.get("shape") or [], "s": s, "e": e})
        by_name = {x["name"]: x for x in entries}
        for old in list(tensor_rename) + list(tensor_delete):
            if old not in by_name:
                raise ValueError(f"张量不存在: {old}")

        new_md = {str(k): str(v) for k, v in md.items()}
        for k in meta_delete:
            new_md.pop(str(k), None)
        new_md.update(meta_updates)

        layout = []
        new_head = {}
        if had_md or new_md:
            new_head["__metadata__"] = new_md
        cursor = 0
        seen = set()
        renamed = 0
        for t in sorted(entries, key=lambda x: x["s"]):
            if t["name"] in tensor_delete:
                continue
            new_name = tensor_rename.get(t["name"], t["name"])
            if not new_name or new_name == "__metadata__" or new_name in seen:
                raise ValueError(f"张量名冲突或非法: {new_name!r}")
            seen.add(new_name)
            if new_name != t["name"]:
                renamed += 1
            n = t["e"] - t["s"]
            new_head[new_name] = {"dtype": t["dtype"], "shape": t["shape"],
                                  "data_offsets": [cursor, cursor + n]}
            layout.append((t, cursor, n))
            cursor += n

        raw = json.dumps(new_head, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        raw += b" " * ((-(8 + len(raw))) % 8)
        dst.parent.mkdir(parents=True, exist_ok=True)
        with open(dst, "wb") as out:
            out.write(struct.pack("<Q", len(raw)))
            out.write(raw)
            base = 8 + hlen
            for t, _noff, n in layout:
                f.seek(base + t["s"])
                remain = n
                while remain > 0:
                    chunk = f.read(min(_COPY_CHUNK, remain))
                    if not chunk:
                        raise ValueError("源文件提前结束")
                    out.write(chunk)
                    remain -= len(chunk)
    return {"format": "safetensors", "tensors": len(layout),
            "removed": len(tensor_delete), "renamed": renamed,
            "meta_edited": len(meta_updates), "meta_deleted": len(meta_delete),
            "size": dst.stat().st_size}


def _parse_patch_offset(raw):
    if isinstance(raw, bool):
        raise ValueError("补丁偏移不合法")
    if isinstance(raw, int):
        return raw
    s = str(raw or "").strip()
    if not s:
        raise ValueError("补丁偏移为空")
    try:
        return int(s, 0)
    except ValueError:
        return int(s, 16)


def byte_patch(src, dst, patches):
    src, dst = Path(src), Path(dst)
    size = src.stat().st_size
    items = []
    patch_list = patches or []
    if len(patch_list) > MAX_BYTE_PATCHES:
        raise ValueError(f"补丁条目超过 {MAX_BYTE_PATCHES} 项上限")
    total_bytes = 0
    for p in patch_list:
        if not isinstance(p, dict):
            raise ValueError("补丁项格式异常")
        off = _parse_patch_offset(p.get("offset"))
        h = str(p.get("hex") or "").replace(" ", "").replace("\n", "").replace("\t", "")
        if h.lower().startswith("0x"):
            h = h[2:]
        if len(h) > MAX_BYTE_PATCH_BYTES * 2 + 64:
            raise ValueError("单条补丁超过 16 MiB 上限")
        if total_bytes + len(h) // 2 > MAX_BYTE_PATCH_BYTES:
            raise ValueError("补丁总字节数超过 16 MiB 上限")
        try:
            data = bytes.fromhex(h)
        except ValueError:
            raise ValueError(f"补丁十六进制不合法: {h[:40]}")
        if not data:
            continue
        total_bytes += len(data)
        if total_bytes > MAX_BYTE_PATCH_BYTES:
            raise ValueError(f"补丁总字节数超过 {MAX_BYTE_PATCH_BYTES // (1024 * 1024)} MiB 上限")
        if off < 0 or off + len(data) > size:
            raise ValueError(f"补丁越界: 0x{off:x} + {len(data)} > 文件 {size} 字节")
        items.append((off, data))
    if not items:
        raise ValueError("没有有效的补丁")
    items.sort(key=lambda x: x[0])
    for i in range(1, len(items)):
        if items[i][0] < items[i - 1][0] + len(items[i - 1][1]):
            raise ValueError("补丁区间重叠，请合并为一条")

    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(src, "rb") as f, open(dst, "wb") as out:
        pos = 0

        def copy_until(end):
            nonlocal pos
            f.seek(pos)
            remain = end - pos
            while remain > 0:
                chunk = f.read(min(_COPY_CHUNK, remain))
                if not chunk:
                    raise ValueError("源文件提前结束")
                out.write(chunk)
                remain -= len(chunk)
            pos = end

        for off, data in items:
            if off > pos:
                copy_until(off)
            out.write(data)
            pos = off + len(data)
        if pos < size:
            copy_until(size)
    return {"format": "bytes", "patches": len(items),
            "bytes": sum(len(d) for _, d in items), "size": dst.stat().st_size}


# ------------------------------ 自检 ------------------------------

def _sample_digest(path, offset, length, chunk=4096):
    h = hashlib.sha256()
    h.update(struct.pack("<Q", length))
    with open(path, "rb") as f:
        if length <= chunk * 3:
            f.seek(offset)
            h.update(f.read(length))
        else:
            for pos in (offset, offset + (length - chunk) // 2, offset + length - chunk):
                f.seek(pos)
                h.update(f.read(chunk))
    return h.hexdigest()


def _meta_scalars(path, fmt):
    out = {}
    try:
        if fmt == "gguf":
            size = os.path.getsize(path)
            with open(path, "rb") as f:
                _v, kvs, _i, _h, _d, _a = _gguf_scan(f, size)
            for kv in kvs:
                v = kv["value"]
                if v is None:
                    continue
                if isinstance(v, str) and len(v) > 200:
                    v = v[:200] + "…"
                out[kv["key"]] = v
        elif fmt == "safetensors":
            with open(path, "rb") as f:
                prefix = f.read(16)
                hlen = struct.unpack("<Q", prefix[:8])[0]
                f.seek(8)
                head = json.loads(f.read(hlen).decode("utf-8", "replace"))
            md = head.get("__metadata__") or {}
            if isinstance(md, dict):
                out = {str(k): str(v) for k, v in md.items()}
    except Exception:
        pass
    return out


def selftest(path, ref_path=None, *, cancel=None):
    _check_cancel(cancel)
    path = Path(path)
    checks = []
    stats = {"tensors": 0, "checked": 0, "matched": 0,
             "added": [], "removed": [], "changed": [], "meta_changes": [],
             "size": path.stat().st_size}
    try:
        cur = analyze(path, cancel=cancel)
    except InterruptedError:
        raise
    except Exception as e:
        return {"ok": False, "checks": [{"name": "结构解析", "ok": False,
                                          "detail": f"失败：{e}"}], "stats": stats}
    high = [f for f in cur["findings"] if f["level"] == "high"]
    broken = [f for f in cur["findings"] if f["title"] == "解析未完成"]
    ok_parse = not high and not broken
    detail = f"{cur['format_name']}，{stats['size']} 字节"
    if cur["format"] == "unknown":
        detail += "（未识别格式，无结构化校验）"
    if high:
        detail += f"；高危问题 {len(high)} 项：" + high[0]["title"]
    if broken:
        detail += "；解析中断：" + str(broken[0].get("detail", ""))[:140]
    checks.append({"name": "结构解析", "ok": ok_parse, "detail": detail})
    stats["tensors"] = len(cur["tensors"])

    if ref_path:
        _check_cancel(cancel)
        ref = Path(ref_path)
        base = analyze(ref, cancel=cancel)
        stats["ref_size"] = ref.stat().st_size
        same_fmt = base["format"] == cur["format"]
        checks.append({"name": "格式一致", "ok": same_fmt,
                       "detail": f"参考 {base['format']} / 新文件 {cur['format']}"})
        if same_fmt:
            bmap = {t["name"]: t for t in base["tensors"]}
            cmap = {t["name"]: t for t in cur["tensors"]}
            removed = sorted(set(bmap) - set(cmap))
            added = sorted(set(cmap) - set(bmap))
            common = [n for n in cmap if n in bmap]
            common.sort(key=lambda n: -cmap[n]["bytes"])
            changed = []
            checked = matched = 0
            for n in common[:300]:
                _check_cancel(cancel)
                a, b = bmap[n], cmap[n]
                if (a["dtype"], list(a["shape"]), a["bytes"]) != \
                        (b["dtype"], list(b["shape"]), b["bytes"]):
                    changed.append(n)
                    continue
                checked += 1
                try:
                    ha = _sample_digest(ref, a["offset"], a["bytes"])
                    hb = _sample_digest(path, b["offset"], b["bytes"])
                except Exception:
                    changed.append(n)
                    continue
                if ha == hb:
                    matched += 1
                else:
                    changed.append(n)
            stats.update({"checked": checked, "matched": matched,
                          "removed": removed[:50], "added": added[:50], "changed": changed[:50]})
            ok = not changed
            msg = f"{matched}/{checked} 个同名张量抽样哈希一致"
            if changed:
                msg += "；内容变化：" + ", ".join(changed[:5])
            checks.append({"name": "张量内容一致性", "ok": ok, "detail": msg})
            if common.__len__() > 300:
                checks.append({"name": "抽样范围", "ok": True,
                               "detail": f"张量较多，仅抽查 300 个（优先大张量）；其余结构已校验"})

            bmeta = _meta_scalars(ref, base["format"])
            cmeta = _meta_scalars(path, cur["format"])
            if bmeta or cmeta:
                diffs = []
                for k in sorted(set(bmeta) | set(cmeta)):
                    if bmeta.get(k) != cmeta.get(k):
                        diffs.append({"key": k, "from": bmeta.get(k), "to": cmeta.get(k)})
                stats["meta_changes"] = diffs[:100]
                checks.append({"name": "元数据差异", "ok": True,
                               "detail": f"{len(diffs)} 项变化" if diffs else "无变化"})
            else:
                checks.append({"name": "元数据差异", "ok": True,
                               "detail": "该格式不支持元数据对比"})
    ok = all(c["ok"] for c in checks)
    return {"ok": ok, "checks": checks, "stats": stats}


# ------------------------------ 入口 ------------------------------

def analyze(path, *, cancel=None):
    _check_cancel(cancel)
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"文件不存在: {path}")
    size = p.stat().st_size
    fmt, label, _model = _detect(p, size)
    extension_only = fmt == "rkllm"
    data = {"path": str(p), "name": p.name, "size": size,
            "format": fmt, "format_name": label,
            "format_confidence": "extension" if extension_only else ("unknown" if fmt == "unknown" else "header"),
            "extension_only": extension_only,
            "summary": [], "metadata": [], "tensors": [], "tensor_types": [],
            "findings": [], "globals": [], "events": [], "storages": [],
            "members": [], "layers": [], "notes": [], "counts": {}, "truncated": False}
    handlers = {
        "gguf": lambda: _analyze_gguf(p),
        "ggml": lambda: _analyze_ggml_legacy(p),
        "safetensors": lambda: _analyze_safetensors(p),
        "onnx": lambda: _analyze_onnx(p, size),
        "pickle": lambda: _analyze_pickle(p),
        "torch_zip": lambda: _analyze_torch_zip(p),
        "tflite": lambda: _analyze_tflite(p, size),
        "rknn": lambda: _analyze_rknn(p, size),
        "rkllm": lambda: _analyze_rkllm(p, size),
        "hdf5": lambda: _analyze_hdf5(p, size),
        "npy": lambda: _analyze_npy(p, size),
        "npz": lambda: _analyze_npz(p, size),
        "ncnn_param": lambda: _analyze_ncnn_param(p, size),
        "ncnn_bin": lambda: _analyze_ncnn_bin(p, size),
        "paddle_proto": lambda: _analyze_paddle(p, size),
        "paddle_params": lambda: _analyze_paddle_params(p, size),
        "protobuf": lambda: _analyze_protobuf(p, size),
        "unknown": lambda: _analyze_unknown(p, size),
    }
    h = handlers.get(fmt)
    if h:
        try:
            _check_cancel(cancel)
            part = h()
            _check_cancel(cancel)
            data.update({k: v for k, v in part.items() if v is not None})
        except InterruptedError:
            raise
        except Exception as e:
            data["notes"] = data.get("notes") or []
            data["notes"].append(f"解析中断: {e}")
            data["findings"] = data.get("findings") or []
            data["findings"].append({"level": "warn", "title": "解析未完成",
                                     "detail": f"{type(e).__name__}: {e}"})
    elif fmt == "zip":
        data["notes"].append("普通 ZIP 容器（非模型检查点）；可在固件工作区继续分析")
    if not data["summary"]:
        data["summary"] = [["格式", label], ["文件大小", _fmt_bytes(size)]]
    return data
