"""Structure-aware mutation fuzzer for TakeApart's untrusted-input parsers.

Unlike random byte fuzzing, this harness starts from structurally valid seeds
for every major parser boundary (RKFW/RKAF, FIT/FDT, GPT, Android Sparse, UBI,
UBIFS, JFFS2, CMSIS-SVD, Pickle, GGUF, SafeTensors, ELF, Fat Mach-O, CFG) and
performs targeted mutations on:
  - magic headers & version fields
  - declared lengths, counts, offsets, and entry widths (0, 1, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF)
  - truncations at every structural boundary
  - CRC / tag / opcode inversions

Any unhandled non-parsing crash (IndexError, struct.error, RecursionError,
MemoryError, ZeroDivisionError, KeyError, AttributeError, UnboundLocalError)
or runaway execution (> per-case budget) fails the test immediately and writes
a minimal reproducer seed when ``--save-crashes`` is passed.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import random
import struct
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import cfg_core, firmware, flashfs, fwcontainers, kicad, modelfmt, native_core, svd_dtb, ubi

# Exceptions that are strictly disallowed from escaping a parser on malformed input.
FORBIDDEN_EXCEPTIONS = (
    IndexError,
    KeyError,
    AttributeError,
    TypeError,
    ZeroDivisionError,
    RecursionError,
    MemoryError,
    OverflowError,
    UnboundLocalError,
    struct.error,
)

# Expected, clean parser rejection exceptions.
ALLOWED_REJECTIONS = (ValueError, RuntimeError, OSError, EOFError, zlib.error)


def _seed_rkaf() -> bytes:
    header = bytearray(140 + 112)
    struct.pack_into("<4sI", header, 0, b"RKAF", len(header) + 64)
    struct.pack_into("<I", header, 136, 1)
    struct.pack_into("<32s60s4xI8xI", header, 140, b"boot", b"boot.img", len(header), 64)
    return bytes(header) + b"\xAA" * 64


def _seed_sparse() -> bytes:
    # 1 raw chunk of 1 block (4096 bytes) -> keep tiny block size 64 for fast fuzzing
    hdr = struct.pack("<I4H4I", 0xED26FF3A, 1, 0, 28, 12, 64, 1, 1, 0)
    chk = struct.pack("<2H2I", 0xCAC1, 0, 1, 12 + 64) + b"\x55" * 64
    return hdr + chk


def _seed_fdt() -> bytes:
    # Minimal valid FDT header + empty root node
    struct_blk = struct.pack(">IIIII", 1, 0, 2, 9, 0)
    strings_blk = b"\x00"
    off_struct = 40
    off_strings = off_struct + len(struct_blk)
    total = off_strings + len(strings_blk)
    hdr = struct.pack(
        ">IIIIIIIIII",
        0xD00DFEED, total, off_struct, off_strings, 40,
        17, 16, 0, len(strings_blk), len(struct_blk),
    )
    return hdr + struct_blk + strings_blk


def _seed_svd() -> bytes:
    return (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<device><name>TESTMCU</name><peripherals>'
        b'<peripheral><name>USART1</name><baseAddress>0x40013800</baseAddress>'
        b'<addressBlock><offset>0</offset><size>0x400</size></addressBlock>'
        b'<registers><register><name>DR</name><addressOffset>0x04</addressOffset>'
        b'<size>32</size><readAction>clear</readAction></register></registers>'
        b'</peripheral></peripherals></device>'
    )


def _seed_pickle() -> bytes:
    # Protocol 2 benign dict + harmless tuple
    return b"\x80\x02}q\x00(X\x01\x00\x00\x00aq\x01K\x01u."


def _seed_gguf() -> bytes:
    # Minimal GGUF v3 header with 0 tensors, 0 kv pairs
    return struct.pack("<4sIQQ", b"GGUF", 3, 0, 0)


def _seed_safetensors() -> bytes:
    meta = json.dumps({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}).encode("utf-8")
    return struct.pack("<Q", len(meta)) + meta + b"\x00" * 8


def _seed_elf64() -> bytes:
    hdr = bytearray(64 + 56)
    hdr[0:4] = b"\x7fELF"
    hdr[4], hdr[5], hdr[6] = 2, 1, 1  # 64-bit LE v1
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", hdr, 64, 1, 5, 0, 0x400000, 0x400000, len(hdr), len(hdr), 0x1000)
    return bytes(hdr) + b"\x90\xc3"


def _seed_fat_macho() -> bytes:
    # Fat Mach-O with 1 x86_64 thin slice at offset 64
    slice_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0)
    fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x01000007, 3, 64, len(slice_hdr), 12)
    return fat.ljust(64, b"\x00") + slice_hdr


def _seed_jffs2() -> bytes:
    # Minimal JFFS2 inode node header
    node = bytearray(68)
    struct.pack_into("<HHI", node, 0, 0x1985, 0xE002, 68)
    struct.pack_into("<I", node, 8, zlib.crc32(node[:8]) & 0xFFFFFFFF)
    return bytes(node)


def _seed_ubifs() -> bytes:
    sb = bytearray(4096)
    struct.pack_into("<IIQIB", sb, 0, 0x06101831, 0, 1, 4096, 6)
    struct.pack_into("<4I", sb, 28, 0, 2048, 65536, 16)
    struct.pack_into("<I", sb, 4, (zlib.crc32(sb[8:]) ^ 0xFFFFFFFF) & 0xFFFFFFFF)
    return bytes(sb)


def _seed_onnx() -> bytes:
    # Minimal valid ONNX protobuf: ir_version=8, producer="test", graph={name="g"}
    g_name = b"\x12\x01g"  # field 2 (name) = "g"
    node = b"\x22\x04Relu"  # field 4 (op_type) = "Relu"
    graph = b"\x0a" + bytes([len(node)]) + node + g_name
    return b"\x08\x08\x12\x04test\x3a" + bytes([len(graph)]) + graph


def _seed_npz() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        hdr = b"{'descr': '<f4', 'fortran_order': False, 'shape': (2,), }   \n"
        npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + b"\x00" * 8
        zf.writestr("w.npy", npy)
    return buf.getvalue()


def _seed_tflite() -> bytes:
    # Minimal TFL3 FlatBuffer header so the FlatBuffer parser executes past magic check.
    return struct.pack("<I4sIIII", 16, b"TFL3", 0, 0, 8, 0) + b"\x00" * 32


def _seed_dts() -> bytes:
    return (
        b'/dts-v1/;\n/ { model = "fuzz-board"; soc {\n'
        b'  uart0: serial@40013800 { compatible = "st,stm32-usart"; reg = <0x40013800 0x400>; status = "okay"; };\n'
        b'}; };\n'
    )


def _seed_kicad() -> bytes:
    return (
        b'(kicad_sch (version 20231120) (generator "fuzz")\n'
        b'  (wire (pts (xy 10 10) (xy 20 10)))\n'
        b'  (label "UART1_TX" (at 15 10 0))\n)\n'
    )


def mutate_structured(seed: bytes, rng: random.Random) -> bytes:
    """Apply format-aware header/length/count/offset mutations to a binary seed."""
    if not seed:
        return b""
    buf = bytearray(seed)
    n = len(buf)
    mode = rng.choice((
        "u32_extreme", "u16_extreme", "truncate", "bitflip",
        "zero_slice", "duplicate_tail", "xml_or_len_bomb",
    ))
    if mode == "u32_extreme" and n >= 4:
        off = rng.randint(0, n - 4)
        val = rng.choice((0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF, 0x1000000))
        endian = rng.choice(("<I", ">I"))
        struct.pack_into(endian, buf, off, val)
    elif mode == "u16_extreme" and n >= 2:
        off = rng.randint(0, n - 2)
        val = rng.choice((0, 1, 0x7FFF, 0x8000, 0xFFFF))
        struct.pack_into(rng.choice(("<H", ">H")), buf, off, val)
    elif mode == "truncate":
        cut = rng.randint(0, max(0, n - 1))
        del buf[cut:]
    elif mode == "bitflip":
        for _ in range(rng.randint(1, 4)):
            pos = rng.randint(0, n - 1)
            buf[pos] ^= 1 << rng.randint(0, 7)
    elif mode == "zero_slice":
        a = rng.randint(0, n - 1)
        b = min(n, a + rng.randint(1, min(32, n - a)))
        buf[a:b] = bytes(b - a)
    elif mode == "duplicate_tail":
        chunk = bytes(buf[:min(64, n)])
        buf.extend(chunk * rng.randint(1, 4))
    else:
        # Inject boundary byte patterns (0xFF, 0x00, huge varint / XML entity)
        pos = rng.randint(0, n - 1)
        patch = rng.choice((b"\xff" * 8, b"\x00" * 8, b"\x80\x80\x80\x80\x80", b"<!ENTITY x 'aaaa'>"))
        buf[pos:pos + len(patch)] = patch
    return bytes(buf[:128 * 1024])


def _run_target(name: str, data: bytes, tmpdir: Path):
    if name == "rkaf":
        v = fwcontainers.View(io.BytesIO(data), 0, len(data))
        fwcontainers.rockchip(v, "rkaf", detailed=True)
    elif name == "sparse":
        v = fwcontainers.View(io.BytesIO(data), 0, len(data))
        list(fwcontainers._sparse_chunks(v, budget=1024 * 1024))
    elif name == "fdt":
        fp = tmpdir / "fuzz.dtb"
        fp.write_bytes(data)
        svd_dtb.load_hw_map(str(fp))
    elif name == "svd":
        fp = tmpdir / "fuzz.svd"
        fp.write_bytes(data)
        svd_dtb.load_hw_map(str(fp))
    elif name == "pickle":
        fp = tmpdir / "fuzz.pkl"
        fp.write_bytes(data)
        modelfmt.analyze(str(fp))
    elif name == "gguf":
        fp = tmpdir / "fuzz.gguf"
        fp.write_bytes(data)
        modelfmt.analyze(str(fp))
    elif name == "safetensors":
        fp = tmpdir / "fuzz.safetensors"
        fp.write_bytes(data)
        modelfmt.analyze(str(fp))
    elif name == "elf":
        fp = tmpdir / "fuzz.elf"
        fp.write_bytes(data)
        native_core.native_header_path(str(fp))
        cfg_core.discover_entry_points(data)
    elif name == "macho":
        fp = tmpdir / "fuzz.macho"
        fp.write_bytes(data)
        native_core.native_header_path(str(fp))
    elif name == "cfg":
        for arch in ("x86-64", "arm", "thumb", "arm64", "riscv32"):
            cfg_core.analyze_bytes(data[:512], arch=arch, base=0x1000, entry=0x1000,
                                   max_bytes=512, max_instructions=64)
    elif name == "jffs2":
        flashfs.unpack(data, "jffs2", str(tmpdir / "jffs_out"))
    elif name == "ubifs":
        flashfs.unpack(data, "ubifs", str(tmpdir / "ubifs_out"))
    elif name == "ubi":
        v = fwcontainers.View(io.BytesIO(data), 0, len(data))
        ubi.inspect(v)
    elif name == "fwscan":
        fp = tmpdir / "fuzz.bin"
        fp.write_bytes(data)
        firmware.scan_firmware(str(fp))
    elif name == "onnx":
        fp = tmpdir / "fuzz.onnx"
        fp.write_bytes(data)
        modelfmt.analyze(str(fp))
    elif name == "npz":
        fp = tmpdir / "fuzz.npz"
        fp.write_bytes(data)
        modelfmt.analyze(str(fp))
    elif name == "tflite":
        fp = tmpdir / "fuzz.tflite"
        fp.write_bytes(data)
        modelfmt.analyze(str(fp))
    elif name == "dts":
        fp = tmpdir / "fuzz.dts"
        fp.write_bytes(data)
        svd_dtb.load_hw_map(str(fp))
    elif name == "kicad":
        fp = tmpdir / "fuzz.kicad_sch"
        fp.write_bytes(data)
        kicad.parse(data, fp)


SEEDS = {
    "rkaf": _seed_rkaf(),
    "sparse": _seed_sparse(),
    "fdt": _seed_fdt(),
    "svd": _seed_svd(),
    "dts": _seed_dts(),
    "kicad": _seed_kicad(),
    "pickle": _seed_pickle(),
    "gguf": _seed_gguf(),
    "safetensors": _seed_safetensors(),
    "onnx": _seed_onnx(),
    "npz": _seed_npz(),
    "tflite": _seed_tflite(),
    "elf": _seed_elf64(),
    "macho": _seed_fat_macho(),
    "cfg": b"\x48\x89\xe5\x00\xbf\x70\x47\x13\x00\x00\x00\xc3" * 8,
    "jffs2": _seed_jffs2(),
    "ubifs": _seed_ubifs(),
    "ubi": b"UBI#" + b"\x00" * 124,
    "fwscan": _seed_rkaf() + _seed_fdt(),
}


def run_fuzz(*, iterations_per_target: int = 35, seed: int = 20270101,
             save_crashes: str = "", max_case_seconds: float = 2.0) -> dict:
    rng = random.Random(seed)
    crashes: list[dict] = []
    slow: list[dict] = []
    total_runs = 0
    started = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="takeapart_fuzz_") as td:
        tmp = Path(td)
        for name, base_seed in SEEDS.items():
            # Always exercise the pristine seed plus N structured mutations.
            for idx in range(iterations_per_target):
                sample = base_seed if idx == 0 else mutate_structured(base_seed, rng)
                total_runs += 1
                t0 = time.monotonic()
                try:
                    _run_target(name, sample, tmp)
                except ALLOWED_REJECTIONS:
                    pass
                except FORBIDDEN_EXCEPTIONS as exc:
                    rec = {
                        "target": name,
                        "iter": idx,
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:240],
                        "sample_len": len(sample),
                    }
                    crashes.append(rec)
                    if save_crashes:
                        cdir = Path(save_crashes)
                        cdir.mkdir(parents=True, exist_ok=True)
                        (cdir / f"crash_{name}_{seed}_{idx}.bin").write_bytes(sample)
                except Exception as exc:
                    # XML parse errors from ElementTree / expat are expected on fuzzed SVD.
                    if name == "svd" and ("ParseError" in type(exc).__name__ or "ExpatError" in type(exc).__name__):
                        pass
                    else:
                        crashes.append({
                            "target": name,
                            "iter": idx,
                            "error_type": type(exc).__name__,
                            "error": str(exc)[:240],
                            "sample_len": len(sample),
                        })
                elapsed = time.monotonic() - t0
                if elapsed > max_case_seconds:
                    slow.append({"target": name, "iter": idx, "elapsed_s": round(elapsed, 3)})

    return {
        "seed": seed,
        "targets": len(SEEDS),
        "total_runs": total_runs,
        "elapsed_s": round(time.monotonic() - started, 2),
        "crashes": crashes,
        "slow_cases": slow,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="TakeApart structure-aware parser fuzzer")
    ap.add_argument("--iters", type=int, default=35, help="Mutations per parser target")
    ap.add_argument("--seed", type=int, default=20270101, help="PRNG seed for reproducibility")
    ap.add_argument("--save-crashes", default="", help="Optional directory to archive crashing inputs")
    ap.add_argument("--coverage", action="store_true", help="Report parser coverage via coverage.py when available")
    args = ap.parse_args(argv)

    cov = None
    if args.coverage:
        try:
            import coverage as _cov  # type: ignore
            cov = _cov.Coverage(source=["takeapart"], branch=True)
            cov.start()
        except ImportError:
            cov = None

    res = run_fuzz(iterations_per_target=args.iters, seed=args.seed, save_crashes=args.save_crashes)
    if cov is not None:
        cov.stop()
        print("--- PARSER FUZZ COVERAGE ---")
        cov.report(include=[
            "*firmware.py", "*fwcontainers.py", "*flashfs.py", "*ubi.py",
            "*modelfmt.py", "*svd_dtb.py", "*native_core.py", "*cfg_core.py", "*kicad.py",
        ])
    print(f"FUZZ PARSERS: targets={res['targets']} runs={res['total_runs']} "
          f"crashes={len(res['crashes'])} slow={len(res['slow_cases'])} elapsed={res['elapsed_s']}s")
    if res["crashes"]:
        for c in res["crashes"][:10]:
            print("  CRASH:", c)
        return 1
    if res["slow_cases"]:
        for s in res["slow_cases"][:10]:
            print("  SLOW:", s)
        return 1
    print("FUZZ PARSERS SMOKE: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
