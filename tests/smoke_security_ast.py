"""CI security AST gate (zero unsafe deserialization primitives) + Model DoS bomb & isolation checks."""

from __future__ import annotations

import ast
import io
import struct
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import modelfmt, parse_worker

FORBIDDEN_QUALIFIED_CALLS = frozenset({
    "pickle.load",
    "pickle.loads",
    "pickle.Unpickler",
    "_pickle.load",
    "_pickle.loads",
    "_pickle.Unpickler",
    "cPickle.load",
    "cPickle.loads",
    "torch.load",
    "joblib.load",
    "dill.load",
    "dill.loads",
    "shelve.open",
})


def _call_name(node: ast.AST) -> str:
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _assert_zero_unsafe_deserialization():
    violations = []
    for py_file in sorted((ROOT / "takeapart").rglob("*.py")):
        if "_vendor" in py_file.parts:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                cname = _call_name(node.func)
                if cname in FORBIDDEN_QUALIFIED_CALLS:
                    violations.append(f"{py_file.relative_to(ROOT)}:{node.lineno}: forbidden call {cname}()")
                for kw in node.keywords:
                    if kw.arg == "allow_pickle" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        violations.append(f"{py_file.relative_to(ROOT)}:{node.lineno}: forbidden allow_pickle=True")
    assert not violations, "Unsafe deserialization primitive detected:\n" + "\n".join(violations)


def _assert_model_dos_budgets():
    with tempfile.TemporaryDirectory(prefix="takeapart_dos_") as td:
        base = Path(td)

        # 1. GGUF cross-KV amplification bomb: 6 KV entries each with 100,000 uint8 items -> >500,000 budget!
        gguf = bytearray()
        gguf += struct.pack("<4sIQQ", b"GGUF", 3, 0, 6)
        for i in range(6):
            key = f"k{i}".encode("ascii")
            gguf += struct.pack("<Q", len(key)) + key
            gguf += struct.pack("<IIQ", 9, 0, 100_000)  # ARRAY of UINT8 x 100,000
            gguf += b"\x00" * 100_000
        p_gguf = base / "bomb.gguf"
        p_gguf.write_bytes(bytes(gguf))
        t0 = time.monotonic()
        try:
            modelfmt._analyze_gguf(p_gguf)
            raise AssertionError("GGUF cross-KV bomb should raise ValueError")
        except ValueError as exc:
            assert "预算" in str(exc), exc
        res_gguf = modelfmt.analyze(str(p_gguf))
        assert any("预算" in str(n) for n in (res_gguf.get("notes") or [])), res_gguf
        assert time.monotonic() - t0 < 2.0

        # 2. ONNX protobuf huge field-count bomb (>500,000 tiny 2-byte varint fields)
        onnx_bomb = b"\x08\x01" * (modelfmt.MAX_ONNX_PB_FIELDS + 5000)
        p_onnx = base / "bomb.onnx"
        p_onnx.write_bytes(onnx_bomb)
        t0 = time.monotonic()
        try:
            modelfmt._analyze_onnx(p_onnx, len(onnx_bomb))
            raise AssertionError("ONNX field-count bomb should be rejected")
        except ValueError as exc:
            assert "预算" in str(exc), exc
        assert time.monotonic() - t0 < 3.0

        # 3. NPZ high-ratio zip-bomb (4 MiB zeros compressed to ~4 KiB -> ratio ~1000x > 120x)
        p_npz = base / "bomb.npz"
        with zipfile.ZipFile(p_npz, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("arr.npy", b"\x93NUMPY\x01\x00" + b"\x00" * (4 * 1024 * 1024))
        t0 = time.monotonic()
        try:
            modelfmt._analyze_npz(p_npz, p_npz.stat().st_size)
            raise AssertionError("NPZ zip-bomb should raise ValueError")
        except ValueError as exc:
            assert "压缩比" in str(exc) or "上限" in str(exc), exc
        res_npz = modelfmt.analyze(str(p_npz))
        assert any("压缩比" in str(n) or "上限" in str(n) for n in (res_npz.get("notes") or [])), res_npz
        assert time.monotonic() - t0 < 2.0

        # 4. TFLite budget object rejects runaway step counts cleanly
        b = modelfmt.ModelParseBudget("TFLite", max_steps=100)
        try:
            b.tick(101)
            raise AssertionError("ModelParseBudget should reject step overflow")
        except ValueError as exc:
            assert "预算" in str(exc), exc

        # 5. Isolated parse_worker smoke on benign GGUF
        p_ok = base / "ok.gguf"
        p_ok.write_bytes(struct.pack("<4sIQQ", b"GGUF", 3, 0, 0))
        res = parse_worker.run_isolated("model_probe", {"path": str(p_ok)}, timeout=15.0)
        assert res.get("format") == "gguf", res


def main():
    _assert_zero_unsafe_deserialization()
    _assert_model_dos_budgets()
    print("SECURITY AST & MODEL DOS BUDGET SMOKE: PASS")


if __name__ == "__main__":
    main()
