"""全链路四层因果关联与安全审计引擎：物理硬件 → 设备树/BSP → 固件/二进制 → 端侧 AI 模型。

与单点文本匹配不同，本引擎在四层真实解析产物之间建立可溯源、可跳转的跨层因果链（Causal Chains），
并支持一键输出国际标准 OASIS SARIF v2.1.0 报告与完整 Markdown 审计报告：
  Layer 1 [物理硬件]   : Altium 原理图/PCB 网表、器件位号、外露排针与 16 类硬件安全规则（hardware / hwaudit）
  Layer 2 [设备树/BSP] : .dtb / .dts / .svd 或固件/解包目录内嵌 FDT 的物理 MMIO、引脚复用、从设备与软硬冲突（svd_dtb）
  Layer 3 [固件/二进制]: 根文件系统自启守护进程、ELF 保护属性、设备节点/模型加载交叉引用，以及 Ghidra 反编译 MMIO 引用（fwhealth / static）
  Layer 4 [端侧模型]   : .rknn / .onnx / .gguf / .safetensors / .pt / .pkl / .tflite 深层结构、目标 NPU 平台核对与反序列化/自定义算子审计（modelfmt）
"""

from __future__ import annotations

import json
import hashlib
import itertools
import os
import re
import time
from pathlib import Path

from . import fwhealth
from . import hardware
from . import hwaudit
from . import modelfmt
from . import svd_dtb
from . import evidence_graph
from . import cfg_core
from . import fwcontainers
from . import mmio_db
from . import mmio_index
from . import native_core
from .safe_text import safe_text as _safe_text, safe_int as _safe_int_value

MAX_AUTO_MODELS = 12
MAX_ROOTFS_SCAN_FILES = 1500
MAX_ROOTFS_SCAN_SECONDS = 30
MAX_BINARY_PROBE_BYTES = 2 * 1024 * 1024
MAX_SCRIPT_PROBE_BYTES = 256 * 1024
MAX_PIPELINE_MODEL_BYTES = 2 * 1024 ** 3
MAX_CHAINS = 40
MAX_FINDINGS = 80
MAX_CFG_ANCHORS = 12
MAX_CFG_BYTES = 4096
MAX_CFG_INSTRUCTIONS = 512
MAX_CFG_BLOCKS = 128
MAX_CFG_EDGES = 256
MAX_CFG_DATAFLOW_LINKS = 256
MAX_FIRMWARE_PARTITIONS = 32
MAX_STATIC_FUNCTIONS = 256
MAX_IDENTITY_FULL_BYTES = 64 * 1024 * 1024
MAX_IDENTITY_SAMPLE_BYTES = 1024 * 1024
MAX_IDENTITY_DIR_ENTRIES = 12000
MAX_IDENTITY_DIR_BYTES = 64 * 1024 * 1024

_MODEL_EXTS = frozenset({
    ".rknn", ".rkllm", ".onnx", ".tflite", ".gguf", ".ggml", ".safetensors",
    ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".ncnn", ".pdmodel", ".h5", ".keras",
})
_SKIP_ELF_PREFIXES = (
    "libc.so", "libc-", "libm.so", "libgcc", "libstdc++", "libpthread",
    "libdl.so", "librt.so", "ld-linux", "ld-musl", "ld-uClibc", "libcrypto",
    "libssl", "libz.so", "libresolv",
)
_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}

_SOC_TOKENS = (
    "RK3588S", "RK3588", "RK3576", "RK3568", "RK3566", "RK3562", "RK3399",
    "RV1126", "RV1109", "RV1106", "RV1103", "STM32F4", "STM32F1", "STM32H7",
    "GD32F1", "GD32F3", "ESP32S3", "ESP32C3", "ESP32C6", "ESP32", "RP2350", "RP2040",
    "CH32V", "NRF52", "IMX6", "IMX8", "ALLWINNER",
)


def _fmt_bytes(n: int) -> str:
    n = _safe_int_value(n, 0, minimum=0, maximum=(1 << 63) - 1) or 0
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f} GB"
    if n >= 1024 ** 2:
        return f"{n / (1024 ** 2):.2f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def _detect_soc_tag(texts: list[str]) -> str:
    blob = " ".join(_safe_text(t, 256) for t in texts).upper().replace("-", "")
    for tok in _SOC_TOKENS:
        if tok in blob:
            return "RK3588" if tok == "RK3588S" else tok
    return ""


def _file_uri(path_str: str) -> str:
    s = _safe_text(path_str, 1024).strip()
    if not s:
        return "takeapart://workspace"
    return Path(s).name


def _source_identity(path):
    """Build a bounded content identity without retaining source bytes.

    Small files receive a complete SHA-256. Larger files and directories use
    a deterministic first/last-window or manifest sample and explicitly mark
    the result as sampled. The digest is used only for evidence IDs, while the
    original path remains in the report for navigation.
    """
    try:
        raw_path = _safe_text(path, 4096, strip=True)
        if not raw_path:
            return {}
        p = Path(raw_path).expanduser()
        if p.is_file():
            size = int(p.stat().st_size)
            h = hashlib.sha256()
            if size <= MAX_IDENTITY_FULL_BYTES:
                with p.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        h.update(chunk)
                complete = True
            else:
                with p.open("rb") as fh:
                    h.update(fh.read(MAX_IDENTITY_SAMPLE_BYTES))
                    fh.seek(max(0, size - MAX_IDENTITY_SAMPLE_BYTES))
                    h.update(fh.read(MAX_IDENTITY_SAMPLE_BYTES))
                h.update(f"|size={size}|sampled-v1".encode("ascii"))
                complete = False
            return {"algorithm": "sha256", "digest": h.hexdigest(),
                    "complete": complete, "size": size}
        if not p.is_dir():
            return {}
        # Avoid ``sorted(p.rglob('*'))`` and ``os.walk`` here. Both can
        # materialise an unbounded directory entry list before applying the
        # entry bound. The explicit scanner keeps only a bounded immediate
        # child list and a bounded directory stack. Symlinks are not followed.
        rows = []
        total_bytes = 0
        sampled_bytes = 0
        truncated = False
        pending = [p]
        while pending and not truncated:
            current = pending.pop()
            entries = []
            try:
                with os.scandir(current) as iterator:
                    for entry in iterator:
                        # Keep one extra marker so a directory with more than
                        # the remaining budget is explicitly marked sampled.
                        if len(entries) >= MAX_IDENTITY_DIR_ENTRIES - len(rows) + 1:
                            truncated = True
                            break
                        entries.append(entry)
            except OSError:
                # Keep a usable partial identity, but never claim complete
                # coverage when a directory disappeared or was unreadable.
                truncated = True
                continue
            entries.sort(key=lambda entry: entry.name.casefold())
            for entry in reversed(entries):
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    truncated = True
                    continue
                if is_dir:
                    if len(pending) >= MAX_IDENTITY_DIR_ENTRIES:
                        truncated = True
                        break
                    pending.append(Path(entry.path))
                    continue
                if len(rows) >= MAX_IDENTITY_DIR_ENTRIES or total_bytes >= MAX_IDENTITY_DIR_BYTES:
                    truncated = True
                    break
                try:
                    if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                    item = Path(entry.path)
                    rel = item.relative_to(p).as_posix()
                    size = int(entry.stat(follow_symlinks=False).st_size)
                except (OSError, ValueError):
                    truncated = True
                    continue
                rows.append((rel, size, item))
                total_bytes += size
        h = hashlib.sha256()
        for rel, size, item in rows:
            h.update(rel.encode("utf-8", "replace"))
            h.update(b"\0")
            h.update(str(size).encode("ascii"))
            h.update(b"\0")
            # A directory manifest must change when file contents change, but
            # reading an entire tree can be unbounded.  Hash a small prefix and
            # suffix from each file up to a fixed total budget.  The complete
            # flag communicates whether the identity covered the full tree.
            remaining = max(0, MAX_IDENTITY_DIR_BYTES - sampled_bytes)
            sample = min(MAX_IDENTITY_SAMPLE_BYTES, remaining)
            try:
                if sample:
                    with item.open("rb") as fh:
                        head = fh.read(sample)
                        h.update(head)
                        sampled_bytes += len(head)
                        if size > sample and sampled_bytes < MAX_IDENTITY_DIR_BYTES:
                            tail = min(sample, MAX_IDENTITY_DIR_BYTES - sampled_bytes)
                            fh.seek(max(0, size - tail))
                            tail_data = fh.read(tail)
                            h.update(tail_data)
                            sampled_bytes += len(tail_data)
            except OSError:
                h.update(b"|unreadable")
            h.update(b"\n")
        h.update(f"|entries={len(rows)}|bytes={total_bytes}|sampled={sampled_bytes}|truncated={int(truncated)}".encode("ascii"))
        return {"algorithm": "sha256", "digest": h.hexdigest(),
                "complete": not truncated and sampled_bytes >= total_bytes,
                "kind": "directory_manifest", "entries": len(rows), "size": total_bytes,
                "sampled_bytes": sampled_bytes}
    except (OSError, ValueError, TypeError):
        return {}


def _cfg_address(value):
    value = _safe_int_value(value, None, minimum=0, maximum=(1 << 64) - 1)
    if value is not None:
        return value
    text = _safe_text(value, 128).strip()
    if not text:
        return None
    try:
        return _safe_int_value(text, None, minimum=0, maximum=(1 << 64) - 1)
    except (TypeError, ValueError, OverflowError):
        return None


def _bounded_text_list(value, cap):
    """Return bounded scalar text rows without iterating hostile strings."""
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return []
    try:
        rows = []
        iterator = iter(value)
        for _ in range(_safe_int_value(cap, 0, minimum=0, maximum=10000)):
            try:
                item = next(iterator)
            except StopIteration:
                break
            except Exception:
                break
            text = _safe_text(item, 160).strip()
            if text:
                rows.append(text)
        return rows
    except Exception:
        return []


def _bounded_rows(value, cap):
    """Iterate at most ``cap`` untrusted rows without materialising them."""
    if isinstance(value, (str, bytes, bytearray, dict)) or value is None:
        return iter(())
    try:
        limit = max(0, int(cap))
        iterator = iter(value)
    except Exception:
        return iter(())

    def safe_rows():
        for _ in range(limit):
            try:
                yield next(iterator)
            except StopIteration:
                return
            except Exception:
                return

    return safe_rows()


def _bounded_mapping_items(value, cap):
    """Iterate a provider mapping without materialising all entries first."""
    if not isinstance(value, dict):
        return iter(())
    try:
        iterator = iter(value.items())
        limit = _safe_int_value(cap, 0, minimum=0, maximum=10000) or 0
    except Exception:
        return iter(())

    def safe_items():
        for _ in range(limit):
            try:
                yield next(iterator)
            except (StopIteration, Exception):
                return
    return safe_items()


def _firmware_partition_record(part):
    """Normalize one container locator for report, graph and UI consumers.

    Container parsers are deliberately allowed to return either the legacy
    ``(name, offset, size)`` shape or a detailed mapping.  This boundary keeps
    nested metadata small and JSON-safe so a malformed image cannot smuggle a
    large object into every pipeline report.
    """
    part = part if type(part) is dict else {}

    def bounded_int(value, default=0):
        return _safe_int_value(value, default, minimum=0, maximum=(1 << 63) - 1)

    def range_record(value):
        if type(value) is not dict:
            return {}
        offset = bounded_int(value.get("offset"))
        size = bounded_int(value.get("size"))
        result = {"offset": offset, "size": size}
        kind = _safe_text(value.get("kind"), 32)
        if kind:
            result["kind"] = kind
        return result

    parent = range_record(part.get("parent"))
    source = range_record(part.get("source_range"))
    next_scan = range_record(part.get("next_scan"))
    checks = []
    for check in _bounded_rows(part.get("validation"), 8):
        if not isinstance(check, dict):
            continue
        algorithm = _safe_text(check.get("algorithm"), 32)
        status = _safe_text(check.get("status"), 32)
        if algorithm or status:
            checks.append({"algorithm": algorithm, "status": status})
    offset = bounded_int(part.get("offset"))
    size = bounded_int(part.get("size"))
    result = {
        "name": _safe_text(part.get("name"), 160),
        "offset": offset,
        "size": size,
        "format": _safe_text(part.get("format"), 32),
        "parent": parent,
        "source_range": source,
        "validation_status": _safe_text(part.get("validation_status"), 32) or "not_provided",
        "validation": checks,
        "next_scan": next_scan,
    }
    # Flatten bounded ranges for the evidence graph's scalar-only node schema.
    result.update({
        "source_offset": source.get("offset", offset),
        "source_size": source.get("size", size),
        "next_scan_offset": next_scan.get("offset", offset),
        "next_scan_size": next_scan.get("size", size),
    })
    return result


def _cfg_arch(meta):
    """Map a Ghidra processor label to the independent CFG decoder family."""
    meta = meta if isinstance(meta, dict) else {}
    proc = _safe_text(meta.get("proc"), 128).strip()
    low = proc.lower()
    try:
        bits = _safe_int_value(meta.get("bits"), 0, minimum=0, maximum=128)
    except Exception:
        bits = 0
    if low in {"metapc", "x86", "x86-64", "x64", "amd64"}:
        return "x86-64" if bits >= 64 or low in {"x86-64", "x64", "amd64"} else "x86"
    if "aarch64" in low or "arm64" in low or ("arm" in low and (bits >= 64 or ":64:" in low)):
        return "arm64"
    if low.startswith("arm") or "cortex" in low:
        return "arm"
    if "riscv" in low or low.startswith("rv"):
        return "riscv64" if bits >= 64 or "64" in low else "riscv32"
    return proc or ("x86-64" if bits >= 64 else "x86")


def _address_space_snapshot(meta, *, source="", override=None):
    """Return an explicit, reviewable address-space assumption.

    A Ghidra image base is useful evidence for navigation, but it does not by
    itself prove the runtime address after XIP/RAM relocation or a bus-range
    translation.  Keep the distinction in the report so downstream consumers
    cannot silently present a static base as a measured runtime fact.
    """
    meta = meta if isinstance(meta, dict) else {}
    ov = override if isinstance(override, dict) else {}
    base = _safe_int_value(ov.get("load_base") if ov.get("load_base") not in (None, "") else meta.get("base"),
                           None, minimum=0, maximum=(1 << 64) - 1)
    if base is None and isinstance(ov.get("load_base"), str):
        try:
            base = int(ov["load_base"].strip(), 0)
        except ValueError:
            base = None
    rt_base = _safe_int_value(ov.get("runtime_base"), None, minimum=0, maximum=(1 << 64) - 1)
    if rt_base is None and isinstance(ov.get("runtime_base"), str) and ov["runtime_base"].strip():
        try:
            rt_base = int(ov["runtime_base"].strip(), 0)
        except ValueError:
            rt_base = None
    entry = _safe_int_value(meta.get("entry"), None, minimum=0, maximum=(1 << 64) - 1)
    raw_source = _safe_text(ov.get("mapping_source") or meta.get("base_source"), 80).strip()
    valid_statuses = {"unverified", "analyst_verified", "refuted", "confirmed_by_runtime"}
    raw_status = _safe_text(ov.get("verification_status"), 48).strip()
    if raw_status in valid_statuses:
        status = raw_status
    else:
        status = "unverified"
    if base is None:
        mapping_source = raw_source or "unspecified"
        assumptions = ["未提供静态加载基址，不能确认文件地址与运行地址一致"]
    elif status == "confirmed_by_runtime":
        mapping_source = raw_source or "runtime_debugger"
        assumptions = ["加载基址已由运行时调试器或真机采样核验"]
    elif status == "analyst_verified":
        mapping_source = raw_source or "analyst_confirmed"
        assumptions = ["加载基址已由分析师显式核验"]
    elif status == "refuted":
        mapping_source = raw_source or "static_load_configuration"
        assumptions = ["当前加载基址假设已被反驳，相关 MMIO 归属仅供参考"]
    else:
        mapping_source = raw_source or "static_load_configuration"
        assumptions = ["静态加载基址来自当前分析配置，尚未由真机或调试器核验"]
    extra_assumptions = _bounded_text_list(ov.get("assumptions"), 6)
    for item in extra_assumptions:
        if item not in assumptions:
            assumptions.append(item)
    return {
        "file_offset": _safe_int_value(ov.get("file_offset"), 0, minimum=0, maximum=(1 << 63) - 1) or 0,
        "link_address": (f"0x{base:x}" if base is not None else ""),
        "load_base": (f"0x{base:x}" if base is not None else ""),
        "runtime_base": (f"0x{rt_base:x}" if rt_base is not None else ""),
        "entry": (f"0x{entry:x}" if entry is not None else ""),
        "bus": _safe_text(ov.get("bus"), 48).strip() or "unknown",
        "endianness": _safe_text(ov.get("endianness") or meta.get("endianness"), 16).strip() or "unknown",
        "mapping_source": mapping_source,
        "verification_status": status,
        "assumptions": assumptions,
        "source": _safe_text(source or meta.get("path"), 1024),
    }


def _cfg_coverage(static_mmio, cfg_anchors, *, static_available=False):
    """Summarize bounded CFG coverage without implying whole-image analysis."""
    addresses = set()
    for item in _bounded_rows((static_mmio or {}).get("items"), 120):
        if not isinstance(item, dict):
            continue
        for fn in _bounded_rows(item.get("functions"), 8):
            if not isinstance(fn, dict):
                continue
            ea = _cfg_address(fn.get("ea"))
            if ea is not None:
                addresses.add(ea)
    anchors = [row for row in _bounded_rows(cfg_anchors, MAX_CFG_ANCHORS)
               if isinstance(row, dict)]
    ready = sum(1 for row in anchors if row.get("decoder_available"))
    truncated = sum(1 for row in anchors if row.get("truncated"))
    if not static_available:
        reason = "没有可用的静态分析目标"
    elif not addresses:
        reason = "没有观测到可定位的 MMIO 函数"
    elif len(anchors) < len(addresses):
        reason = "受 CFG 锚点上限或字节读取失败影响，未覆盖全部 MMIO 函数"
    else:
        reason = "已对 MMIO 函数执行有界 CFG 解码"
    return {
        "scope": "mmio_functions_only",
        "function_total": len(addresses),
        "anchors_returned": len(anchors),
        "decoder_available": ready,
        "decoder_unavailable": max(0, len(anchors) - ready),
        "truncated_anchors": truncated,
        "uncovered_functions": max(0, len(addresses) - len(anchors)),
        "reason": reason,
    }


def _anchor_record_from_cfg(graph, *, register="", mmio_hex="", function_name="subroutine", function_ea=0):
    dataflow = graph.get("dataflow") if isinstance(graph.get("dataflow"), dict) else {}
    return {
        "register": register,
        "mmio_hex": mmio_hex,
        "function_name": _safe_text(function_name, 160) or "subroutine",
        "function_ea": function_ea,
        "decoder_available": bool(graph.get("decoder_available")),
        "reason": _safe_text(graph.get("reason"), 240),
        "truncated": bool(graph.get("truncated")),
        "stats": dict(graph.get("stats") or {}),
        "blocks": [
            {
                "evidence_id": _safe_text(block.get("evidence_id"), 80),
                "start": block.get("start"),
                "end": block.get("end"),
                "instruction_count": block.get("instruction_count", 0),
                "confidence": block.get("confidence", 0),
                "instructions": [_safe_text(item, 80)
                                 for item in _bounded_rows(block.get("instructions"), 128)],
            }
            for block in _bounded_rows(graph.get("blocks"), MAX_CFG_BLOCKS)
            if isinstance(block, dict)
        ],
        "edges": [
            {
                "evidence_id": _safe_text(edge.get("evidence_id"), 80),
                "source": _safe_text(edge.get("source"), 80),
                "target": _safe_text(edge.get("target"), 80),
                "kind": _safe_text(edge.get("kind"), 40),
                "confidence": edge.get("confidence", 0),
            }
            for edge in _bounded_rows(graph.get("edges"), MAX_CFG_EDGES)
            if isinstance(edge, dict)
        ],
        "unknown": [
            {key: row.get(key) for key in ("address", "target", "kind", "confidence") if key in row}
            for row in _bounded_rows(graph.get("unknown"), 32)
            if isinstance(row, dict)
        ],
        "dataflow": {
            "links": [
                {key: row.get(key) for key in (
                    "evidence_id", "source", "target", "definition_address",
                    "use_address", "register", "kind", "confidence",
                ) if key in row}
                for row in _bounded_rows(dataflow.get("links"), MAX_CFG_DATAFLOW_LINKS)
                if isinstance(row, dict)
            ],
            "unknown": [
                {key: row.get(key) for key in ("evidence_id", "use", "address", "register", "kind", "confidence") if key in row}
                for row in _bounded_rows(dataflow.get("unknown"), 32)
                if isinstance(row, dict)
            ],
            "registers": _bounded_text_list(dataflow.get("registers"), 128),
            "iterations": _safe_int_value(dataflow.get("iterations"), 0,
                                           minimum=0, maximum=1_000_000) or 0,
            "truncated": bool(dataflow.get("truncated")),
            "method": _safe_text(dataflow.get("method"), 80),
        },
    }


def _collect_cfg_anchors(static_engine, static_meta, static_mmio, *, out_cfg_functions=None):
    """Attach small, deterministic CFG summaries to MMIO function anchors.

    The pipeline only asks for bytes at functions already observed by the
    static MMIO analysis.  It never scans the whole image, and it retains
    block/edge IDs rather than embedding the full instruction stream in the
    four-layer report.
    """
    if static_engine is None or not isinstance(static_meta, dict):
        return []
    if not hasattr(static_engine, "call") or getattr(static_engine, "busy", lambda: True)():
        return []
    source = _safe_text(static_meta.get("path"), 1024)
    arch = _cfg_arch(static_meta)
    rows = []
    seen = set()
    for item in _bounded_rows((static_mmio or {}).get("items"), 120):
        if not isinstance(item, dict):
            continue
        register = _safe_text(item.get("register"), 120) or "MMIO"
        mmio_hex = _safe_text(item.get("mmio_hex"), 64)
        for fn in _bounded_rows(item.get("functions"), 8):
            if not isinstance(fn, dict):
                continue
            ea = _cfg_address(fn.get("ea"))
            if ea is None or ea in seen or len(rows) >= MAX_CFG_ANCHORS:
                continue
            seen.add(ea)
            try:
                payload = static_engine.call("hex", {"ea": ea, "size": MAX_CFG_BYTES})
            except Exception:
                continue
            if not isinstance(payload, dict) or not isinstance(payload.get("hex"), str):
                continue
            raw_hex = payload.get("hex", "").strip()
            if not raw_hex or len(raw_hex) % 2 or len(raw_hex) > MAX_CFG_BYTES * 2:
                continue
            try:
                raw = bytes.fromhex(raw_hex)
            except ValueError:
                continue
            graph = cfg_core.analyze_bytes(
                raw, arch=arch, base=ea, entry=ea, source=source,
                max_bytes=MAX_CFG_BYTES, max_instructions=MAX_CFG_INSTRUCTIONS,
                max_blocks=MAX_CFG_BLOCKS, max_edges=MAX_CFG_EDGES,
            )
            fn_name = _safe_text(fn.get("name"), 160) or "subroutine"
            if isinstance(out_cfg_functions, list):
                out_cfg_functions.append({
                    "function_name": fn_name,
                    "function_ea": ea,
                    "graph": graph,
                    "raw_bytes": raw,
                    "raw_base": ea,
                    "endian": _safe_text(static_meta.get("endianness"), 16) or "little",
                })
            rows.append(_anchor_record_from_cfg(
                graph, register=register, mmio_hex=mmio_hex,
                function_name=fn_name, function_ea=ea,
            ))
    return rows


def _collect_native_firmware_cfg(fw_p: Path | None, *, hwmap_data=None, family_hint="",
                                 address_space_override=None):
    """Pure-Python headless fallback: recover CFG & MMIO accesses without Ghidra.

    Handles both bounded ELF binaries (via ``native_core``) and Cortex-M raw
    firmware images (via vector-table discovery + Thumb decoding). Never loads
    more than 8 MiB into memory.
    """
    if fw_p is None or not fw_p.is_file():
        return None, [], [], []
    try:
        size = fw_p.stat().st_size
    except OSError:
        return None, [], [], []
    if size < 16 or size > 8 * 1024 * 1024:
        return None, [], [], []
    try:
        with fw_p.open("rb") as fh:
            head = fh.read(min(size, 64))
    except OSError:
        return None, [], [], []

    cfg_anchors: list[dict] = []
    cfg_functions: list[dict] = []
    fn_index: list[dict] = []

    # Case 1: ELF binary (native_core symbol + code-section recovery)
    if head[:4] == b"\x7fELF":
        try:
            nat = native_core.native_analyze(str(fw_p))
        except Exception:
            return None, [], [], []
        if not isinstance(nat, dict):
            return None, [], [], []
        hdr = nat.get("header") if isinstance(nat.get("header"), dict) else {}
        arch = _safe_text(hdr.get("arch"), 48)
        endian = _safe_text(hdr.get("endianness"), 16) or "little"
        entry = _cfg_address(hdr.get("entry"))
        segments = nat.get("segments") if isinstance(nat.get("segments"), list) else []
        exec_segs = [s for s in segments if isinstance(s, dict) and s.get("vaddr") is not None and s.get("filesz")]
        base_vaddr = min((s["vaddr"] for s in exec_segs), default=entry)
        meta = {
            "path": str(fw_p),
            "proc": arch,
            "bits": hdr.get("bits") or 32,
            "endianness": endian,
            "base": base_vaddr,
            "base_source": "elf_header" if base_vaddr is not None else "unspecified",
            "entry": entry,
        }
        try:
            raw_file = fw_p.read_bytes()
        except OSError:
            return meta, [], [], []

        def _slice_for_va(va: int, want: int = MAX_CFG_BYTES) -> tuple[bytes, int]:
            for seg in exec_segs:
                sva = int(seg.get("vaddr") or 0)
                sfsz = int(seg.get("filesz") or 0)
                soff = int(seg.get("offset") or 0)
                if sva <= va < sva + sfsz:
                    rel = va - sva
                    take = min(want, sfsz - rel)
                    return raw_file[soff + rel: soff + rel + take], va
            return b"", va

        funcs_raw = [f for f in (nat.get("functions") or ()) if isinstance(f, dict)]
        for fn in funcs_raw[:MAX_STATIC_FUNCTIONS]:
            fea = _cfg_address(fn.get("ea"))
            if fea is None:
                continue
            fn_index.append({
                "name": _safe_text(fn.get("name"), 160) or f"sub_{fea:x}",
                "ea": fea,
                "end": _cfg_address(fn.get("end")),
                "size": _safe_int_value(fn.get("size"), 0, minimum=0, maximum=1 << 24) or 0,
                "lib": False,
                "thunk": False,
            })
        if not fn_index and entry is not None:
            fn_index.append({"name": "_start", "ea": entry, "end": None, "size": 0, "lib": False, "thunk": False})

        for fn in fn_index[:MAX_CFG_ANCHORS]:
            fea = fn["ea"]
            code_ea = (fea & ~1) if arch in ("arm", "thumb") else fea
            raw_win, win_base = _slice_for_va(code_ea, MAX_CFG_BYTES)
            if not raw_win:
                continue
            decode_arch = "thumb" if (arch == "arm" and (fea & 1)) else arch
            graph = cfg_core.analyze_bytes(
                raw_win, arch=decode_arch, base=win_base, entry=code_ea,
                source=str(fw_p), max_bytes=MAX_CFG_BYTES,
                max_instructions=MAX_CFG_INSTRUCTIONS,
                max_blocks=MAX_CFG_BLOCKS, max_edges=MAX_CFG_EDGES,
            )
            cfg_functions.append({
                "function_name": fn["name"],
                "function_ea": code_ea,
                "graph": graph,
                "raw_bytes": raw_win,
                "raw_base": win_base,
                "endian": endian,
            })
            cfg_anchors.append(_anchor_record_from_cfg(
                graph, function_name=fn["name"], function_ea=code_ea,
            ))
        return meta, cfg_anchors, cfg_functions, fn_index

    # Case 2: Raw Cortex-M firmware image (vector table -> Thumb-2 CFG + literal pool)
    try:
        raw_bin = fw_p.read_bytes()
    except OSError:
        return None, [], [], []
    override_base = None
    if isinstance(address_space_override, dict) and address_space_override.get("load_base") not in (None, ""):
        try:
            override_base = int(str(address_space_override["load_base"]).strip(), 0)
        except ValueError:
            override_base = None
    raw_scan = mmio_db.scan_raw_mmio(raw_bin, family_or_proc=family_hint, base=override_base)
    if not isinstance(raw_scan, dict) or not raw_scan.get("vector_table"):
        return None, [], [], []
    vt = raw_scan["vector_table"]
    try:
        load_base = int(raw_scan.get("base") or "0", 0)
        reset_ea = int(vt.get("reset_handler") or "0", 0) & ~1
    except ValueError:
        return None, [], [], []
    meta = {
        "path": str(fw_p),
        "proc": "ARM:ARMv7-M",
        "bits": 32,
        "endianness": "little",
        "base": load_base,
        "base_source": raw_scan.get("base_source") or "vector_inferred",
        "entry": reset_ea,
        # Preserve the bounded raw scan for the evidence/index stages.  This
        # includes low-confidence candidates when the chip is absent from
        # ChipKB, so a no-DTS/no-SVD image is reported as an explicit degraded
        # analysis instead of silently disappearing from the join.
        "raw_mmio_scan": raw_scan,
    }
    if not (load_base <= reset_ea < load_base + len(raw_bin)):
        return meta, [], [], []

    # Discover Reset_Handler plus direct call targets inside the bounded image window.
    targets: list[tuple[str, int]] = [("Reset_Handler", reset_ea)]
    seen_ea = {reset_ea}
    idx = 0
    while idx < len(targets) and len(cfg_anchors) < MAX_CFG_ANCHORS:
        fn_name, fea = targets[idx]
        idx += 1
        off = fea - load_base
        if off < 0 or off >= len(raw_bin):
            continue
        win = raw_bin[off: off + MAX_CFG_BYTES]
        graph = cfg_core.analyze_bytes(
            win, arch="thumb", base=fea, entry=fea, source=str(fw_p),
            max_bytes=MAX_CFG_BYTES, max_instructions=MAX_CFG_INSTRUCTIONS,
            max_blocks=MAX_CFG_BLOCKS, max_edges=MAX_CFG_EDGES,
        )
        fn_index.append({"name": fn_name, "ea": fea, "end": None, "size": len(win), "lib": False, "thunk": False})
        cfg_functions.append({
            "function_name": fn_name,
            "function_ea": fea,
            "graph": graph,
            "raw_bytes": raw_bin,
            "raw_base": load_base,
            "endian": "little",
        })
        cfg_anchors.append(_anchor_record_from_cfg(graph, function_name=fn_name, function_ea=fea))
        for call in (graph.get("calls") or ())[:16]:
            tgt = _cfg_address(call.get("target"))
            if tgt is None:
                continue
            tgt &= ~1
            if tgt not in seen_ea and load_base <= tgt < load_base + len(raw_bin) and len(targets) < MAX_CFG_ANCHORS:
                seen_ea.add(tgt)
                targets.append((f"sub_{tgt:08x}", tgt))
    return meta, cfg_anchors, cfg_functions, fn_index


def _collect_firmware_partitions(path):
    """Read a bounded container header and return stable partition locators.

    This parses only RKFW/RKAF/FIT metadata. It never extracts bytes or copies
    a whole image, so a multi-gigabyte update package remains a read-only,
    low-memory input to the four-layer evidence graph.
    """
    p = Path(_safe_text(path, 4096, strip=True).strip('"'))
    if not p.is_file():
        return {"format": "", "partitions": [], "truncated": False, "error": ""}
    try:
        total = p.stat().st_size
        if total < 4:
            return {"format": "", "partitions": [], "truncated": False, "error": "头部不完整"}
        with p.open("rb") as stream:
            magic = stream.read(4)
            stream.seek(0)
            view = fwcontainers.View(stream, 0, total)
            table = fwcontainers.table_kind(view.read(0, min(total, 520)))
            if table:
                kind = table
                rows = fwcontainers.table_parts(view, kind)
            elif magic == b"RKFW":
                kind = "rkfw"
                rows = fwcontainers.rockchip(view, kind, detailed=True)
            elif magic == b"RKAF":
                kind = "rkaf"
                rows = fwcontainers.rockchip(view, kind, detailed=True)
            elif magic == b"\xd0\x0d\xfe\xed":
                kind = "fit"
                rows = fwcontainers.fit_parts_detailed(view)
            elif magic == b"UBI#":
                from . import ubi
                kind = "ubi"
                volumes = ubi.inspect(view)
                rows = [{
                        "name": f"{_safe_int_value(item.get('volume'), 0, minimum=0, maximum=(1 << 31) - 1) or 0}-{_safe_text(item.get('label') or 'volume', 127)}"
                                + (".ubifs" if item.get("ubifs") else ".img"),
                        "offset": item.get("offset", 0),
                        "relative_offset": item.get("offset", 0),
                        "size": item.get("size", 0),
                        "parent": {"kind": "ubi", "offset": 0, "size": total},
                        "source_range": {"offset": item.get("offset", 0), "size": item.get("size", 0)},
                        "validation_status": "structural",
                        "validation": [{"algorithm": "ubi-header", "status": "ok"}],
                        "next_scan": {"offset": item.get("offset", 0), "size": item.get("size", 0)},
                    }
                    for item in volumes
                    if isinstance(item, dict)
                ]
            else:
                return {"format": "", "partitions": [], "truncated": False, "error": "未识别容器"}
        # Consume parser output lazily so a malformed provider cannot force an
        # unbounded list allocation before the partition cap is applied.
        rows = list(_bounded_rows(rows, MAX_FIRMWARE_PARTITIONS + 1))
        rows_truncated = len(rows) > MAX_FIRMWARE_PARTITIONS
        partitions = []
        for item in rows[:MAX_FIRMWARE_PARTITIONS]:
            if type(item) is dict:
                raw = dict(item)
            else:
                try:
                    name, offset, size = item
                except (TypeError, ValueError, OverflowError):
                    continue
                raw = {"name": name, "offset": offset, "size": size}
            normalized = _firmware_partition_record(raw)
            name = normalized.get("name") or ""
            off = normalized.get("offset", 0)
            length = normalized.get("size", 0)
            if not name or off > total or length > total - off:
                continue
            row = {
                "name": name,
                "offset": off,
                "size": length,
                "format": kind,
            }
            if isinstance(raw, dict):
                for key in ("parent", "source_range", "validation_status", "validation", "next_scan"):
                    if key in normalized:
                        row[key] = normalized[key]
            partitions.append(row)
        return {
            "format": kind,
            "partitions": partitions,
            "truncated": rows_truncated,
            "error": "",
        }
    except Exception as exc:
        return {"format": "", "partitions": [], "truncated": False,
                "error": _safe_text(exc, 240)}


def _bounded_files(root: Path, limit: int, skip_dirs=(), deadline=None, stats=None):
    """Yield bounded files with lazy scandir traversal and no giant name list."""
    yielded = 0
    stack = []
    try:
        try:
            stack.append(os.scandir(root))
        except OSError:
            return
        if stats is not None:
            stats["visited_dirs"] = stats.get("visited_dirs", 0) + 1
        while stack and yielded < limit:
            if deadline is not None and time.monotonic() > deadline:
                if stats is not None:
                    stats["truncated"] = True
                    stats["stop_reason"] = "deadline"
                return
            it = stack[-1]
            try:
                entry = next(it)
            except StopIteration:
                it.close()
                stack.pop()
                continue
            except OSError:
                it.close()
                stack.pop()
                continue
            if entry.name.startswith(".") or entry.is_symlink():
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    rel_dir = Path(entry.path).relative_to(Path(root)).as_posix()
                    if entry.name in skip_dirs or rel_dir in skip_dirs or any(
                            rel_dir.startswith(str(x).rstrip("/") + "/") for x in skip_dirs):
                        continue
                    stack.append(os.scandir(entry.path))
                    if stats is not None:
                        stats["visited_dirs"] = stats.get("visited_dirs", 0) + 1
                elif entry.is_file(follow_symlinks=False):
                    yield Path(entry.path)
                    yielded += 1
            except OSError:
                continue
    finally:
        for it in reversed(stack):
            try:
                it.close()
            except OSError:
                pass


def _scan_rootfs_deep_links(root_dir: Path, model_basenames: list[str]) -> dict:
    """扫描解包目录中的启动脚本、ELF 守护进程与 Python/Shell 推理脚本，精确建立：
    - 启动链 -> 守护进程
    - 守护进程 -> 具体 Linux 设备节点（/dev/ttyS6, /dev/ttyFIQ0, /dev/i2c-6, /dev/watchdog, /dev/rknpu 等）
    - 守护进程/脚本 -> 具体端侧模型文件名与推理运行时（rknn_init / OrtSession / torch.load / pickle.load / tflite）
    """
    init_map: dict[str, list[str]] = {}  # binary_name -> [init_script_rel]
    deadline = time.monotonic() + MAX_ROOTFS_SCAN_SECONDS
    truncated = False
    stop_reason = ""
    visited_files = 0
    for rel_dir in ("etc/inittab", "etc/rc.local", "etc/init.d", "etc/systemd/system", "lib/systemd/system", "oem", "userdata"):
        if time.monotonic() > deadline:
            truncated, stop_reason = True, "deadline"
            break
        p = root_dir / rel_dir
        cands = [p] if p.is_file() else (_bounded_files(p, 80) if p.is_dir() else [])
        for fp in cands:
            visited_files += 1
            if time.monotonic() > deadline:
                truncated, stop_reason = True, "deadline"
                break
            try:
                if fp.is_symlink() or not fp.is_file() or fp.stat().st_size > 128 * 1024:
                    continue
                if fp.suffix.lower() in _MODEL_EXTS:
                    continue
                raw = fp.read_bytes()
                if b"\x00" in raw[:512]:
                    continue
                txt = raw.decode("utf-8", errors="ignore")
            except OSError:
                continue
            rpath = fp.relative_to(root_dir).as_posix()
            for line in txt.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                for m in re.finditer(r"(?:/[A-Za-z0-9_.-]+)*/([A-Za-z0-9_.-]+)", s):
                    bname = m.group(1)
                    if bname in ("sh", "ash", "bash", "env", "echo", "mkdir", "mount", "chmod", "sleep", "cat"):
                        continue
                    lst = init_map.setdefault(bname, [])
                    if rpath not in lst and len(lst) < 4:
                        lst.append(rpath)

    model_name_bytes = [(mn, mn.encode("utf-8", "ignore")) for mn in model_basenames if mn]
    _RUNTIME_SIGS = (
        ("RKNN NPU", (b"rknn_init", b"rknn_run", b"librknnrt", b"librknn_api", b"RKNNContext")),
        ("ONNX Runtime", (b"OrtCreateSession", b"OrtSession", b"onnxruntime")),
        ("PyTorch/Pickle", (b"torch.load", b"pickle.load", b"pickle.loads", b"jit.load")),
        ("TFLite", (b"TfLiteInterpreter", b"tflite::Interpreter", b"tflite_runtime")),
        ("llama.cpp/GGUF", (b"llama_load_model", b"gguf_init_from_file")),
    )
    _RE_DEV_NODE = re.compile(
        rb"/dev/(?:tty(?:FIQ|S|AMA|USB|ACM)\d+|i2c-\d+|spidev\d+\.\d+|watchdog\d*|mtd\d+|gpiochip\d+|rknpu|dri/card\d+|video\d+)"
    )
    _NET_SIGS = (b"socket", b"bind", b"listen", b"recvfrom", b"MQTT", b"http://", b"0.0.0.0")

    consumers_by_model: dict[str, list[dict]] = {mn: [] for mn in model_basenames}
    binaries: list[dict] = []
    dtb_files: list[Path] = []
    discovered_models: list[Path] = []

    walked = 0
    walk_stats = {}
    for fp in _bounded_files(root_dir, MAX_ROOTFS_SCAN_FILES,
                             skip_dirs=("proc", "sys", "dev", "usr/share"),
                             deadline=deadline, stats=walk_stats):
        if time.monotonic() > deadline:
            truncated, stop_reason = True, "deadline"
            break
        try:
            sz = fp.stat().st_size
            rel = fp.relative_to(root_dir).as_posix()
        except OSError:
            continue
        walked += 1
        visited_files += 1
        fn = fp.name
        ext = fp.suffix.lower()
        if ext == ".dtb" and len(dtb_files) < 4:
            dtb_files.append(fp)
            continue
        if ext in _MODEL_EXTS:
            if len(discovered_models) < MAX_AUTO_MODELS:
                discovered_models.append(fp)
            continue
        if sz < 32 or any(fn.startswith(p) for p in _SKIP_ELF_PREFIXES) or fn == "busybox":
            continue

        is_script = ext in (".py", ".sh", ".lua", ".conf", ".json", ".yaml", ".yml", ".ini", ".service")
        max_rd = MAX_SCRIPT_PROBE_BYTES if is_script else MAX_BINARY_PROBE_BYTES
        if sz > 24 * 1024 * 1024:
            continue
        try:
            with fp.open("rb") as f:
                head = f.read(64)
                is_elf = head[:4] == b"\x7fELF"
                if not is_elf and not is_script:
                    continue
                f.seek(0)
                blob = f.read(min(sz, max_rd))
        except OSError:
            continue

        elf_meta = fwhealth._elf_info(blob) if is_elf else None
        devs = sorted({m.group(0).decode("ascii", "ignore") for m in _RE_DEV_NODE.finditer(blob)})[:10]
        runtimes = []
        for rt_name, sigs in _RUNTIME_SIGS:
            if any(s in blob for s in sigs):
                runtimes.append(rt_name)
        ref_models = [mn for (mn, mb) in model_name_bytes if mb and mb in blob]
        has_net = any(ns in blob for ns in _NET_SIGS)
        init_scripts = init_map.get(fn) or []

        if not (devs or runtimes or ref_models or init_scripts):
            continue

        unhardened = []
        if elf_meta:
            if not elf_meta.get("pie"):
                unhardened.append("No PIE")
            if not elf_meta.get("canary"):
                unhardened.append("No Canary")
            if elf_meta.get("nx") is False:
                unhardened.append("No NX")

        b_entry = {
            "name": fn,
            "rel": rel,
            "path": str(fp),
            "kind": "ELF" if is_elf else "Script",
            "arch": (elf_meta or {}).get("arch") or ("Script" if is_script else ""),
            "size_label": _fmt_bytes(sz),
            "unhardened": unhardened,
            "init_scripts": init_scripts,
            "dev_nodes": devs,
            "runtimes": runtimes,
            "models": ref_models,
            "network_facing": has_net,
        }
        binaries.append(b_entry)
        for mn in ref_models:
            consumers_by_model.setdefault(mn, []).append(b_entry)

    if walk_stats.get("truncated"):
        truncated, stop_reason = True, walk_stats.get("stop_reason") or "deadline"
    elif walked >= MAX_ROOTFS_SCAN_FILES:
        truncated, stop_reason = True, "file_budget"

    return {
        "binaries": binaries[:40],
        "consumers_by_model": consumers_by_model,
        "dtb_files": dtb_files,
        "discovered_models": discovered_models,
        "scan": {"visited_files": visited_files, "truncated": truncated,
                 "stop_reason": stop_reason},
    }


def _collect_model_paths(explicit_models: list[str], root_dir: Path | None, active_model_path: str) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()

    def _push(cand):
        if not cand:
            return
        try:
            p = Path(_safe_text(cand, 4096, strip=True).strip('"')).expanduser()
            if not p.is_file():
                return
            if p.stat().st_size > MAX_PIPELINE_MODEL_BYTES:
                return
            key = os.path.normcase(str(p.resolve()))
            if key not in seen and len(out) < MAX_AUTO_MODELS:
                seen.add(key)
                out.append(p)
        except OSError:
            return

    for m in (explicit_models or []):
        _push(m)
    if active_model_path:
        _push(active_model_path)
    if root_dir and root_dir.is_dir():
        scan_deadline = time.monotonic() + MAX_ROOTFS_SCAN_SECONDS
        for fp in _bounded_files(
                root_dir, MAX_ROOTFS_SCAN_FILES,
                skip_dirs=("proc", "sys", "dev"), deadline=scan_deadline):
            if len(out) >= MAX_AUTO_MODELS or time.monotonic() > scan_deadline:
                break
            if fp.suffix.lower() in _MODEL_EXTS:
                _push(fp)
    return out


def run_full_pipeline(
    *,
    hw_engine=None,
    hwmap_state: dict | None = None,
    static_engine=None,
    active_model_path: str = "",
    board_path: str = "",
    hwmap_path: str = "",
    firmware_path: str = "",
    rootfs_path: str = "",
    model_paths: list[str] | None = None,
    address_space_override: dict | None = None,
    user_reg_table_path: str = "",
) -> dict:
    """执行四层全链路因果分析：物理硬件 → 设备树/BSP → 固件/二进制 → 端侧模型。"""
    t0 = time.monotonic()
    temp_hw = None
    try:
        # ---------------- Layer 1: 物理硬件 (Altium 原理图 / PCB) ----------------
        hw_model = None
        hw_dbg = None
        hw_audit = None
        hw_src_path = ""
        b_arg = _safe_text(board_path, 4096, strip=True).strip('"')
        if hw_engine is not None and getattr(hw_engine, "path", "") and (
                not b_arg or os.path.normcase(os.path.abspath(b_arg)) == os.path.normcase(os.path.abspath(hw_engine.path))):
            hw_model = hw_engine.model
            hw_src_path = hw_engine.path
            try:
                hw_dbg = hw_engine.debug()
            except Exception:
                hw_dbg = None
            if (hw_model or {}).get("sch_netlist"):
                try:
                    hw_audit = hw_engine.audit()
                except Exception:
                    hw_audit = None
        elif b_arg and os.path.isfile(b_arg):
            temp_hw = hardware.HardwareEngine(Path("."))
            temp_hw.open(b_arg)
            hw_model = temp_hw.model
            hw_src_path = temp_hw.path
            try:
                hw_dbg = temp_hw.debug()
            except Exception:
                hw_dbg = None
            if (hw_model or {}).get("sch_netlist"):
                try:
                    hw_audit = hwaudit.audit_schematic(hw_model)
                except Exception:
                    hw_audit = None

        # 准备固件与解包根目录路径
        fw_text = _safe_text(firmware_path, 4096, strip=True).strip('"')
        fw_p = Path(fw_text).expanduser() if fw_text else None
        if fw_p and not fw_p.is_file():
            fw_p = None
        root_text = _safe_text(rootfs_path, 4096, strip=True).strip('"')
        root_p = Path(root_text).expanduser() if root_text else None
        if root_p and not root_p.is_dir():
            root_p = None
        firmware_partitions = _collect_firmware_partitions(fw_p) if fw_p else {
            "format": "", "partitions": [], "truncated": False, "error": ""
        }

        # 先收集端侧模型路径（含显式传入、当前打开模型与 rootfs 内置模型），以便在 rootfs 扫描时同步匹配加载器引用
        all_model_files = _collect_model_paths(model_paths or [], root_p, active_model_path)
        model_basenames = [mp.name for mp in all_model_files]

        rootfs_links = _scan_rootfs_deep_links(root_p, model_basenames) if root_p else {
            "binaries": [], "consumers_by_model": {}, "dtb_files": [], "discovered_models": [],
        }
        rootfs_health = None
        if root_p:
            try:
                rootfs_health = fwhealth.analyze_rootfs(str(root_p), reveal=False)
            except Exception:
                rootfs_health = None

        # ---------------- Layer 2: 设备树 / SVD (BSP 外设映射) ----------------
        hwmap_data = None
        hwmap_auto_src = ""
        hm_arg = _safe_text(hwmap_path, 4096, strip=True).strip('"')
        if hm_arg and os.path.isfile(hm_arg):
            hwmap_data = svd_dtb.load_hw_map(hm_arg)
        elif hwmap_state and hwmap_state.get("open"):
            hwmap_data = hwmap_state
        else:
            # 自动发现：优先解包目录中的 .dtb，其次固件容器内嵌 FDT (0xd00dfeed)
            for cand_dtb in (rootfs_links.get("dtb_files") or []):
                try:
                    hwmap_data = svd_dtb.load_hw_map(str(cand_dtb))
                    hwmap_auto_src = f"从解包目录自动发现 {cand_dtb.name}"
                    break
                except Exception:
                    continue
            if hwmap_data is None and fw_p is not None:
                try:
                    hwmap_data = svd_dtb.load_hw_map(str(fw_p))
                    hwmap_auto_src = f"从固件镜像 {fw_p.name} 自动提取内嵌 FDT"
                except Exception:
                    hwmap_data = None

        board_corr = svd_dtb.correlate_with_board(hwmap_data, hw_model, hw_dbg) if (hwmap_data and hw_model) else {
            "available": False, "items": [], "summary": {}, "console": None,
        }
        # Derive schematic peripheral -> net bindings even when DTS/SVD is absent
        # so bare-metal IoT boards keep board-net provenance on GPIO/UART joins.
        bpins = svd_dtb.board_pins_for_hwmap(hwmap_data, hw_model) if hw_model else {}

        # ---------------- Layer 3: 静态二进制 Ghidra MMIO 联动（若已打开静态目标） ----------------
        static_meta = getattr(static_engine, "meta", None) if static_engine is not None else None
        static_mmio = None
        static_functions = []
        static_functions_truncated = False
        if (static_meta and static_engine is not None and not static_engine.busy()
                and getattr(static_engine, "alive", lambda: True)()):
            # 若已有设备树但尚未注入当前静态目标，自动热注入以获得精确 MMIO 交叉引用
            if hwmap_data:
                try:
                    payload = {
                        "title": hwmap_data.get("title") or hwmap_data.get("name") or "DTB/SVD",
                        "kind": hwmap_data.get("kind") or "dtb",
                        "path": hwmap_data.get("path") or "",
                        "memory": hwmap_data.get("memory") or [],
                        "peripherals": [p for p in _bounded_rows(hwmap_data.get("peripherals"), 512)
                                        if isinstance(p, dict) and p.get("status") == "okay"],
                        "board_pins": bpins,
                    }
                    static_engine.call("apply_hwmap", payload)
                except Exception:
                    pass
            try:
                static_mmio = static_engine.call("mmio", {"board_pins": bpins})
            except Exception:
                static_mmio = None
        # Collect CFG bytes before the optional full function index. A worker
        # that cannot answer the larger index request must not erase already
        # available MMIO-to-CFG evidence.
        cfg_functions_for_index: list[dict] = []
        cfg_anchors = _collect_cfg_anchors(
            static_engine, static_meta, static_mmio,
            out_cfg_functions=cfg_functions_for_index,
        )
        if (static_meta and static_engine is not None and not static_engine.busy()
                and getattr(static_engine, "alive", lambda: True)()):
            try:
                function_reply = static_engine.call("functions", {"max": MAX_STATIC_FUNCTIONS})
                if isinstance(function_reply, dict):
                    static_functions_truncated = bool(function_reply.get("truncated"))
                    for fn in _bounded_rows(function_reply.get("functions"), MAX_STATIC_FUNCTIONS):
                        if not isinstance(fn, dict):
                            continue
                        ea = _cfg_address(fn.get("ea"))
                        if ea is None:
                            continue
                        static_functions.append({
                            "name": _safe_text(fn.get("name"), 160) or "subroutine",
                            "ea": ea,
                            "end": _cfg_address(fn.get("end")),
                            "size": max(0, min(_cfg_address(fn.get("size")) or 0, 1 << 31)),
                            "lib": bool(fn.get("lib")),
                            "thunk": bool(fn.get("thunk")),
                        })
            except Exception:
                static_functions = []
        elif not static_meta and fw_p is not None:
            # Headless / no-Ghidra path: recover bounded CFG and MMIO base+offset
            # fingerprints directly from ELF or Cortex-M raw firmware images.
            nat_hint = _detect_soc_tag([
                (hwmap_data or {}).get("title") or "",
                (hwmap_data or {}).get("model") or "",
                fw_p.name,
            ])
            nat_meta, nat_anchors, nat_cfg_fns, nat_fn_idx = _collect_native_firmware_cfg(
                fw_p,
                hwmap_data=hwmap_data,
                family_hint=nat_hint,
                address_space_override=address_space_override,
            )
            if nat_meta:
                static_meta = nat_meta
                cfg_anchors = nat_anchors
                cfg_functions_for_index = nat_cfg_fns
                static_functions = nat_fn_idx

        # ---------------- Layer 4: 端侧 AI 模型静态解析与安全审计 ----------------
        analyzed_models: list[dict] = []
        for mp in all_model_files:
            try:
                md = modelfmt.analyze(str(mp))
            except Exception as e:
                md = {"path": str(mp), "name": mp.name, "size": 0, "format": "unknown",
                      "format_name": "解析失败", "format_confidence": "unknown", "extension_only": False,
                      "findings": [{"level": "warn", "title": "模型解析异常", "detail": _safe_text(e, 400)}],
                      "tensors": [], "metadata": []}
            if not isinstance(md, dict):
                md = {"path": str(mp), "name": mp.name, "size": 0, "format": "unknown",
                      "format_name": "解析失败", "format_confidence": "unknown", "extension_only": False,
                      "findings": [{"level": "warn", "title": "模型解析返回无效结果", "detail": "provider result is not a mapping"}],
                      "tensors": [], "metadata": []}
            rel_m = mp.name
            if root_p:
                try:
                    rel_m = mp.resolve().relative_to(root_p.resolve()).as_posix()
                except ValueError:
                    rel_m = mp.name
            m_findings = []
            for row in _bounded_rows(md.get("findings"), 128):
                if isinstance(row, dict):
                    m_findings.append({"level": _safe_text(row.get("level"), 32).lower(),
                                       "title": _safe_text(row.get("title"), 240),
                                       "detail": _safe_text(row.get("detail"), 600)})
            has_high = any(f.get("level") in ("high", "danger") for f in m_findings)
            has_warn = any(f.get("level") in ("warn", "medium") for f in m_findings)
            risk_lv = "high" if has_high else ("medium" if has_warn else "ok")
            t_plat = _safe_text(md.get("target_platform"), 128)
            if not t_plat:
                for mrow in _bounded_rows(md.get("metadata"), 128):
                    if not isinstance(mrow, dict):
                        continue
                    key_text = _safe_text(mrow.get("key"), 128).lower()
                    if "target" in key_text or "platform" in key_text:
                        t_plat = _safe_text(mrow.get("value"), 128).strip().upper()
                        break
            tensors = [row for row in _bounded_rows(md.get("tensors"), 4096)
                       if isinstance(row, dict)]
            io_preview = [f"{_safe_text(t.get('name'), 96)}:{_safe_text(t.get('dtype'), 48)}{_safe_text(t.get('shape'), 128)}"
                          for t in tensors[:3] if isinstance(t, dict)]
            consumers = rootfs_links["consumers_by_model"].get(mp.name) or []
            # 若没有直接按文件名匹配的二进制，但只有一个 NPU 推理二进制与同格式模型，按运行时关联
            if not consumers and rootfs_links["binaries"]:
                fmt_low = _safe_text(md.get("format"), 48).lower()
                want_rt = ("RKNN NPU" if fmt_low == "rknn" else
                           "ONNX Runtime" if fmt_low == "onnx" else
                           "TFLite" if fmt_low == "tflite" else
                           "PyTorch/Pickle" if fmt_low in ("pickle", "torch_zip") else
                           "llama.cpp/GGUF" if fmt_low in ("gguf", "ggml") else "")
                if want_rt:
                    consumers = [b for b in rootfs_links["binaries"] if want_rt in (b.get("runtimes") or [])][:3]

            analyzed_models.append({
                "name": mp.name,
                "rel": rel_m,
                "path": str(mp),
                "format": _safe_text(md.get("format"), 48).lower() or "unknown",
                "format_name": _safe_text(md.get("format_name"), 128),
                "format_confidence": _safe_text(md.get("format_confidence"), 48) or "unknown",
                "extension_only": bool(md.get("extension_only")),
                "size": _safe_int_value(md.get("size"), 0, minimum=0, maximum=MAX_PIPELINE_MODEL_BYTES) or 0,
                "size_label": _fmt_bytes(md.get("size")),
                "target_platform": t_plat,
                "tensors_count": len(tensors),
                "io_preview": io_preview,
                "risk_level": risk_lv,
                "findings": [f for f in m_findings if f.get("level") not in ("ok", "info")][:6],
                "all_findings": m_findings[:6],
                "consumers": [{"name": c["name"], "rel": c["rel"], "path": c["path"],
                               "init_scripts": c["init_scripts"], "unhardened": c["unhardened"],
                               "network_facing": c["network_facing"], "dev_nodes": c["dev_nodes"]}
                              for c in consumers[:4]],
            })

        # ---------------- 识别整机 SoC 标识（跨板图 + 设备树核对） ----------------
        hw_soc_texts = []
        if hw_dbg:
            for m in _bounded_rows(hw_dbg.get("mcu") if isinstance(hw_dbg, dict) else None, 64):
                if not isinstance(m, dict):
                    continue
                hw_soc_texts.extend([m.get("comment") or "", m.get("matched") or "",
                                     ((m.get("profile") or {}).get("family") or "")])
        if hw_model:
            summary = hw_model.get("summary") if isinstance(hw_model.get("summary"), dict) else {}
            hw_soc_texts.append(summary.get("file") or "")
            for doc_nm in _bounded_rows(hw_model.get("documents"), 20):
                hw_soc_texts.append(doc_nm)
        dt_soc_texts = []
        if hwmap_data:
            dt_soc_texts.extend([hwmap_data.get("title") or "", hwmap_data.get("model") or ""])
            dt_soc_texts.extend(_bounded_text_list(hwmap_data.get("compatible"), 32))

        board_soc = _detect_soc_tag(hw_soc_texts)
        dt_soc = _detect_soc_tag(dt_soc_texts)
        effective_soc = board_soc or dt_soc

        dt_npu_nodes = [
            p for p in _bounded_rows(((hwmap_data or {}).get("peripherals")
                                      if isinstance(hwmap_data, dict) else None), 512)
            if isinstance(p, dict)
            if p.get("status") == "okay" and (
                p.get("category") == "accel_media"
                and any(
                    k in ((" ".join(_bounded_text_list(p.get("compatible"), 16))
                          + " " + _safe_text(p.get("name"), 128)).lower())
                    for k in ("rknn", "npu", "ethos", "dla", "kpu")
                )
            )
        ]

        # ====================================================================
        # 构建跨层因果链路（Causal Chains）与跨层复合安全发现（Findings）
        # ====================================================================
        chains: list[dict] = []
        findings: list[dict] = []

        def _add_finding(rule_id: str, severity: str, title: str, detail: str,
                         remediation: str, locations: list[tuple[str, str]]):
            if len(findings) >= MAX_FINDINGS:
                return
            findings.append({
                "rule_id": rule_id,
                "severity": severity,
                "cross_layer": len({loc[0] for loc in locations if loc[1]}) >= 2,
                "title": title,
                "detail": detail,
                "remediation": remediation,
                "locations": [{"layer": ly, "path": pt, "label": lb} for (ly, pt, lb) in locations if pt or lb],
            })

        # ---- 链路 A：端侧 AI 模型四层全链路（板载芯片/接口 → DT NPU/总线 → 推理二进制 → 模型文件） ----
        for am in analyzed_models:
            hops = []
            locs = []
            # Hop 1: 物理硬件
            if hw_model:
                exposed_ifaces = [it for it in _bounded_rows(((hw_dbg or {}).get("interfaces")
                                                              if isinstance(hw_dbg, dict) else None), 256)
                                  if isinstance(it, dict)
                                  if it.get("type") in ("ethernet", "wifi_bt", "can", "rs485", "cellular")]
                if_desc = (" · 外联接口 " + ", ".join(
                    f"{_safe_text(x.get('designator'), 80)}({_safe_text(x.get('model'), 120)})"
                    for x in exposed_ifaces[:2])) if exposed_ifaces else ""
                c0 = (_safe_text(exposed_ifaces[0].get("designator"), 80) if exposed_ifaces else "")
                hops.append({
                    "layer": "hardware",
                    "badge": "1 物理硬件",
                    "label": f"板载主控 {board_soc or 'SoC'}{if_desc}",
                    "detail": f"板图 {os.path.basename(hw_src_path)}",
                    "action": {"type": "hw_comp", "comp": c0} if c0 else {},
                })
                locs.append(("hardware", hw_src_path, f"主控 {board_soc or 'Board'}{if_desc}"))
            # Hop 2: 设备树 NPU / 加速核与外设
            if hwmap_data:
                if dt_npu_nodes:
                    npu0 = dt_npu_nodes[0]
                    hops.append({
                        "layer": "hwmap",
                        "badge": "2 设备树/BSP",
                        "label": f"NPU 加速核 {_safe_text(npu0.get('name'), 120)} @ {_safe_text(npu0.get('base_hex'), 80)} (okay)",
                        "detail": ", ".join(_bounded_text_list(npu0.get("compatible"), 16)) or _safe_text(hwmap_data.get("title"), 160),
                        "action": {"type": "hwmap", "filter": _safe_text(npu0.get("name"), 120)},
                    })
                    locs.append(("hwmap", hwmap_data.get("path") or "", f"{npu0['name']} @ {npu0['base_hex']}"))
                else:
                    hops.append({
                        "layer": "hwmap",
                        "badge": "2 设备树/BSP",
                        "label": f"{hwmap_data.get('title') or hwmap_data.get('name')} ({dt_soc or 'BSP'})",
                        "detail": "未见独立启用 NPU 节点（走 CPU/GPU 推理）",
                        "action": {"type": "hwmap", "filter": ""},
                    })
                    locs.append(("hwmap", hwmap_data.get("path") or "", hwmap_data.get("title") or "DTB"))
            # Hop 3: 固件推理守护进程 / 脚本
            cons = am.get("consumers") or []
            if cons:
                cbin = cons[0]
                init_tag = f"自启({cbin['init_scripts'][0]})" if cbin.get("init_scripts") else "手动/按需调用"
                sec_tag = (" · 缺保护: " + "/".join(cbin["unhardened"])) if cbin.get("unhardened") else ""
                dev_tag = (" · 访问 " + ", ".join(cbin["dev_nodes"][:3])) if cbin.get("dev_nodes") else ""
                hops.append({
                    "layer": "firmware",
                    "badge": "3 固件/二进制",
                    "label": f"{cbin['rel']} [{init_tag}]",
                    "detail": f"{cbin.get('arch') or cbin.get('kind', '')}{sec_tag}{dev_tag}",
                    "action": {"type": "static_open", "path": cbin["path"]} if cbin["path"].lower().endswith((".elf", "")) or not cbin["rel"].endswith((".py", ".sh")) else {},
                })
                locs.append(("firmware", cbin["path"], f"{cbin['rel']} ({init_tag}{sec_tag})"))
            elif static_meta:
                hops.append({
                    "layer": "firmware",
                    "badge": "3 固件/二进制",
                    "label": os.path.basename(static_meta.get("path") or ""),
                    "detail": f"{static_meta.get('proc')}/{static_meta.get('bits')} 位",
                    "action": {},
                })
                locs.append(("firmware", static_meta.get("path") or "", os.path.basename(static_meta.get("path") or "")))
            # Hop 4: 端侧 AI 模型
            plat_note = f" · target={am['target_platform']}" if am.get("target_platform") else ""
            io_note = f" · 张量 {am['tensors_count']} 个 ({', '.join(am['io_preview'][:2])})" if am.get("tensors_count") else ""
            hops.append({
                "layer": "model",
                "badge": "4 端侧模型",
                "label": f"{am['rel']} ({am['format'].upper()} · {am['size_label']}{plat_note})",
                "detail": (am["findings"][0]["title"] if am.get("findings") else "静态结构与算子审计正常") + io_note,
                "action": {"type": "model_open", "path": am["path"]},
            })
            locs.append(("model", am["path"], f"{am['rel']} ({am['format'].upper()}{plat_note})"))

            # 判定该条模型全链路的风险等级与复合漏洞
            m_plat = _detect_soc_tag([am.get("target_platform") or ""])
            plat_mismatch = bool(m_plat and effective_soc and m_plat != effective_soc)
            sev = "info"
            chain_title = f"端侧 AI 推理全链路：{am['name']}"
            remed = "对端侧模型文件启用签名验签与哈希固定，推理守护进程开启 PIE/Canary/Full RELRO 并以最小权限非 root 用户运行。"

            if am["risk_level"] == "high":
                sev = "high"
                f0 = am["findings"][0] if am.get("findings") else {"title": "高危模型载荷", "detail": ""}
                chain_title = f"高危端侧模型执行链：{am['name']}（{f0['title']}）"
                _add_finding(
                    "TA-CHAIN-MODEL-EXEC", "high",
                    f"端侧模型包含可执行代码/外部动态库钩子且接入设备运行链：{am['rel']}",
                    f"模型审计发现：{f0['title']}（{f0.get('detail') or ''}）。"
                    + (f"该模型被固件中的 `{cons[0]['rel']}` 直接加载"
                       + (f"（由启动脚本 `{cons[0]['init_scripts'][0]}` 开机自启）" if cons[0].get("init_scripts") else "")
                       + "，替换模型即可实现开机任意代码执行与持久化后门。" if cons else "加载该模型将触发高危代码执行。"),
                    "禁止在设备端使用 Pickle/PyTorch 原始检查点或未签名的 RKNN custom_op 动态库；改用 Safetensors / 纯算子 RKNN 并在加载前用公钥校验模型签名。",
                    locs,
                )
            elif plat_mismatch:
                sev = "medium"
                chain_title = f"端侧模型与硬件 NPU 平台失配：{am['name']} ({am['target_platform']} ≠ {effective_soc})"
                _add_finding(
                    "TA-CHAIN-MODEL-SOC-MISMATCH", "medium",
                    f"端侧模型目标平台（{am['target_platform']}）与板载主控/设备树（{effective_soc}）不一致",
                    f"模型 `{am['rel']}` 编译目标为 {am['target_platform']}，但硬件板图/设备树主控为 {effective_soc}，上板加载会导致 NPU 初始化失败或指令异常。",
                    f"使用针对 `{effective_soc}` 重新编译导出的模型权重并核对固件打包脚本。",
                    locs,
                )
            elif cons and cons[0].get("unhardened") and (cons[0].get("network_facing") or cons[0].get("dev_nodes")):
                sev = "medium"
                c0 = cons[0]
                chain_title = f"未加固推理守护进程暴露面：{c0['name']} → {am['name']}"
                _add_finding(
                    "TA-CHAIN-UNHARDENED-INFER", "medium",
                    f"加载端侧模型 `{am['name']}` 的守护进程 `{c0['rel']}` 缺少内存保护且暴露外部输入",
                    f"`{c0['rel']}` 缺少 {', '.join(c0['unhardened'])}，同时访问外部接口/网络（{', '.join(c0['dev_nodes'][:3]) or 'socket'}）并将数据送入 `{am['rel']}` 推理；预处理或自定义算子越界可被直接利用。",
                    remed,
                    locs,
                )

            chains.append({
                "id": f"chain-ai-{len(chains) + 1}",
                "category": "edge_ai",
                "severity": sev,
                "title": chain_title,
                "layers_spanned": len({h["layer"] for h in hops}),
                "hops": hops,
                "remediation": remed,
            })

        # ---- 链路 B：物理调试串口 → 设备树 stdout/fiq-debugger → Ghidra MMIO 函数 & RootFS 控制台 ----
        cinfo = ((hwmap_data or {}).get("chosen") or {}).get("console") or {}
        corr_console = board_corr.get("console") or {}
        mmio_uart_hits = [
            it for it in ((static_mmio or {}).get("items") or [])
            if it.get("category") == "uart" or it.get("is_console")
        ]
        tty_bins = [b for b in (rootfs_links.get("binaries") or [])
                    if any("tty" in d for d in (b.get("dev_nodes") or []))]
        if cinfo or corr_console or mmio_uart_hits:
            hops = []
            locs = []
            exposed_hdrs = corr_console.get("connectors") or []
            u_nets = corr_console.get("board_nets") or []
            if hw_model:
                hops.append({
                    "layer": "hardware",
                    "badge": "1 物理硬件",
                    "label": (f"外露串口连接器 {', '.join(exposed_hdrs)}" if exposed_hdrs
                              else (f"板内串口网络 {', '.join(u_nets[:2])}" if u_nets else "板图串口核对")),
                    "detail": ", ".join(u_nets[:4]) or "原理图未检索到外露同名排针",
                    "action": ({"type": "hw_comp", "comp": exposed_hdrs[0]} if exposed_hdrs
                               else ({"type": "hw_net", "net": u_nets[0]} if u_nets else {})),
                })
                locs.append(("hardware", hw_src_path, f"串口连接器 {', '.join(exposed_hdrs) or ', '.join(u_nets[:2])}"))
            if hwmap_data and cinfo.get("periph"):
                hops.append({
                    "layer": "hwmap",
                    "badge": "2 设备树/BSP",
                    "label": f"控制台 {cinfo.get('periph')} @ {cinfo.get('base_hex') or '?'} ({cinfo.get('baud') or '启用'})",
                    "detail": ((hwmap_data.get("chosen") or {}).get("bootargs") or "")[:120] or cinfo.get("path") or "",
                    "action": {"type": "hwmap", "filter": cinfo.get("periph") or ""},
                })
                locs.append(("hwmap", hwmap_data.get("path") or "", f"控制台 {cinfo.get('periph')} @ {cinfo.get('base_hex')}"))
            if mmio_uart_hits:
                h0 = mmio_uart_hits[0]
                f0_raw = (h0.get("functions") or [{}])[0]
                f0 = f0_raw if isinstance(f0_raw, dict) else {}
                fn_ea = _cfg_address(f0.get("ea")) if isinstance(f0, dict) else None
                fn_lbl = f"{_safe_text(f0.get('name'), 160)} (0x{fn_ea:x})" if fn_ea is not None else ""
                hops.append({
                    "layer": "firmware",
                    "badge": "3 固件/Ghidra反编译",
                    "label": f"MMIO 寄存器 {_safe_text(h0.get('register'), 120)} ({_safe_text(h0.get('mmio_hex'), 64)}) ← {fn_lbl}",
                    "detail": f"共 {len(mmio_uart_hits)} 处串口寄存器被二进制直接读写",
                    "action": {"type": "static_goto", "ea": fn_ea} if fn_ea is not None else {},
                })
                locs.append(("firmware", (static_meta or {}).get("path") or "", f"{h0['register']} in {fn_lbl}"))
            elif tty_bins:
                tb = tty_bins[0]
                hops.append({
                    "layer": "firmware",
                    "badge": "3 固件/二进制",
                    "label": f"{tb['rel']} 打开 {', '.join(d for d in tb['dev_nodes'] if 'tty' in d)[:60]}",
                    "detail": f"{tb.get('arch') or tb.get('kind')}",
                    "action": {"type": "static_open", "path": tb["path"]} if tb["kind"] == "ELF" else {},
                })
                locs.append(("firmware", tb["path"], tb["rel"]))

            if len(hops) >= 2:
                is_exp = bool(exposed_hdrs or corr_console.get("exposed"))
                sev_c = "high" if (is_exp and (rootfs_health and (rootfs_health.get("accounts") or {}).get("empty_password"))) else ("medium" if is_exp else "info")
                if is_exp:
                    _add_finding(
                        "TA-CHAIN-CONSOLE-EXPOSED", sev_c,
                        f"物理外露调试串口（{', '.join(exposed_hdrs) or 'UART'}）直通 BSP 控制台 {cinfo.get('periph') or ''}",
                        f"板图外露连接器 {', '.join(exposed_hdrs)} 引出 {', '.join(u_nets[:3])}，对应设备树激活的控制台 `{cinfo.get('periph')} @ {cinfo.get('base_hex')}`（波特率 {cinfo.get('baud') or '默认'}）"
                        + (f"，且静态二进制函数 `{mmio_uart_hits[0]['functions'][0]['name']}` 直接轮询该寄存器。" if mmio_uart_hits and mmio_uart_hits[0].get("functions") else "。"),
                        "量产固件关闭 U-Boot 交互打断（bootdelay=0 / 口令校验）、禁用 ttyFIQ0/ttyS 调试 root shell，并在量产板上移除调试排针。",
                        locs,
                    )
                chains.append({
                    "id": "chain-console",
                    "category": "debug_console",
                    "severity": sev_c,
                    "title": f"物理调试串口 → BSP 控制台全链路（{cinfo.get('periph') or 'UART'}）",
                    "layers_spanned": len({h["layer"] for h in hops}),
                    "hops": hops,
                    "remediation": "量产版本关闭串口免密控制台及 FIQ 调试器交互指令，或物理移除外露排针。",
                })

        # ---- 链路 C：物理板图 ↔ 设备树软硬状态冲突与关键总线外设链（I2C / SPI / MDIO / Watchdog） ----
        for cit in (board_corr.get("items") or []):
            if cit.get("kind") == "console":
                continue
            verdict = cit.get("verdict")
            if verdict not in ("mismatch", "board_only", "matched"):
                continue
            if len(chains) >= MAX_CHAINS:
                break
            comp0 = (cit.get("components") or [""])[0]
            net0 = (cit.get("nets") or [""])[0]
            hops = [
                {
                    "layer": "hardware",
                    "badge": "1 物理硬件",
                    "label": cit.get("board_side") or "板图外设",
                    "detail": f"器件 {', '.join(cit.get('components') or []) or '板载走线'}",
                    "action": ({"type": "hw_comp", "comp": comp0} if comp0
                               else ({"type": "hw_net", "net": net0} if net0 else {})),
                },
                {
                    "layer": "hwmap",
                    "badge": "2 设备树/BSP",
                    "label": cit.get("dt_side") or "设备树节点",
                    "detail": {"mismatch": "状态冲突：板上已贴装但设备树为 disabled",
                               "board_only": "设备树缺失对应驱动节点",
                               "matched": "软硬配置一致"}[verdict],
                    "action": {"type": "hwmap", "filter": comp0 or net0},
                },
            ]
            # 检查固件中是否有访问该总线的守护进程（例如 [i2c6] -> /dev/i2c-6，UART6 -> /dev/ttyS6）
            m_bus_idx = re.search(r"\b(i2c|spi|uart)(\d+)\b", _safe_text(cit.get("dt_side"), 160).lower())
            if m_bus_idx and rootfs_links["binaries"]:
                bkind_s, bnum_s = m_bus_idx.group(1), m_bus_idx.group(2)
                want_dev = f"/dev/i2c-{bnum_s}" if bkind_s == "i2c" else (
                    f"/dev/spidev{bnum_s}" if bkind_s == "spi" else f"/dev/ttyS{bnum_s}"
                )
                hit_b = next((b for b in rootfs_links["binaries"]
                              if any(d.startswith(want_dev) for d in (b.get("dev_nodes") or []))), None)
                if hit_b:
                    hops.append({
                        "layer": "firmware",
                        "badge": "3 固件/二进制",
                        "label": f"{hit_b['rel']} 访问 {want_dev}",
                        "detail": f"{hit_b.get('arch') or hit_b.get('kind')}",
                        "action": {"type": "static_open", "path": hit_b["path"]} if hit_b["kind"] == "ELF" else {},
                    })

            if verdict in ("mismatch", "board_only"):
                sev_m = "medium"
                _add_finding(
                    "TA-CHAIN-HW-DT-CONFLICT", sev_m,
                    f"板图与设备树软硬配置不一致：{cit.get('dt_side')}",
                    f"{cit.get('board_side')}；设备树侧：{cit.get('dt_side')}。可能导致板载安全/扩展功能失效或错误复用引脚。",
                    "核对板级 .dts 中对应控制器与子节点 status 属性及 pinctrl 引脚复用配置。",
                    [("hardware", hw_src_path, cit.get("board_side") or ""),
                     ("hwmap", (hwmap_data or {}).get("path") or "", cit.get("dt_side") or "")],
                )
                chains.append({
                    "id": f"chain-conflict-{len(chains) + 1}",
                    "category": "hw_bsp_conflict",
                    "severity": sev_m,
                    "title": f"软硬配置冲突：{cit.get('dt_side')}",
                    "layers_spanned": len({h["layer"] for h in hops}),
                    "hops": hops,
                    "remediation": "在板级设备树 (.dts) 中启用或补齐对应芯片节点并核对供电与中断引脚。",
                })
            elif len([c for c in chains if c["category"] == "bus_peripheral"]) < 8:
                chains.append({
                    "id": f"chain-bus-{len(chains) + 1}",
                    "category": "bus_peripheral",
                    "severity": "info",
                    "title": f"外设软硬贯通：{cit.get('dt_side')}",
                    "layers_spanned": len({h["layer"] for h in hops}),
                    "hops": hops,
                    "remediation": "",
                })

        # 补充单层高危/中危发现（硬件审查 + 固件体检），纳入统一 SARIF 报告
        if hw_audit:
            for hf in _bounded_rows(hw_audit.get("findings") if isinstance(hw_audit, dict) else None, 128):
                if not isinstance(hf, dict):
                    continue
                if hf.get("severity") in ("high", "medium") and len(findings) < MAX_FINDINGS:
                    _add_finding(
                        f"TA-HW-{_safe_text(hf.get('rule'), 80).upper() or 'AUDIT'}",
                        hf["severity"],
                        _safe_text(hf.get("title"), 240) or "硬件安全审查发现",
                        _safe_text(hf.get("detail"), 600),
                        _safe_text(hf.get("suggestion"), 600),
                        [("hardware", hw_src_path,
                          ", ".join(_bounded_text_list(
                              (hf.get("evidence") or {}).get("components")
                              if isinstance(hf.get("evidence"), dict) else None, 12))[:60]
                          or os.path.basename(hw_src_path))],
                    )
        if rootfs_health:
            for ff in _bounded_rows(rootfs_health.get("findings") if isinstance(rootfs_health, dict) else None, 128):
                if not isinstance(ff, dict):
                    continue
                if ff.get("level") in ("high", "medium") and len(findings) < MAX_FINDINGS:
                    rel_path = _safe_text(ff.get("path"), 240)
                    f_loc = str(root_p / rel_path) if (root_p and rel_path) else (str(root_p) if root_p else "")
                    _add_finding(
                        "TA-FW-HEALTH",
                        ff["level"],
                        _safe_text(ff.get("title"), 240) or "固件体检发现",
                        _safe_text(ff.get("detail"), 600),
                        "加固根文件系统权限、移除硬编码凭据并关闭明文调试服务。",
                        [("firmware", f_loc, rel_path or "rootfs")],
                    )

        chains.sort(key=lambda c: (_SEV_RANK.get(c["severity"], 9), -c["layers_spanned"]))
        findings.sort(key=lambda f: (0 if f["cross_layer"] else 1, _SEV_RANK.get(f["severity"], 9)))

        address_space = _address_space_snapshot(
            static_meta,
            source=(static_meta or {}).get("path") if isinstance(static_meta, dict) else "",
            override=address_space_override,
        ) if (static_meta or address_space_override) else None
        mmio_prof = None
        reg_tbl_arg = _safe_text(user_reg_table_path, 4096, strip=True).strip('"')
        if reg_tbl_arg and os.path.isfile(reg_tbl_arg):
            from . import chip_kb
            mmio_prof = chip_kb.load_user_reg_table(reg_tbl_arg)
        raw_scan = (static_meta or {}).get("raw_mmio_scan") if isinstance(static_meta, dict) else None
        raw_family_hint = (
            str(raw_scan.get("family") or "")
            if isinstance(raw_scan, dict) and raw_scan.get("profile_defined") else ""
        )
        if mmio_prof is None and not hwmap_data and (effective_soc or raw_family_hint or (static_meta or {}).get("proc")):
            mmio_prof = mmio_db.profile_for(
                effective_soc or raw_family_hint or (static_meta or {}).get("proc") or "",
                "",
                _safe_int_value((static_meta or {}).get("base"), 0, minimum=0) or 0,
            )
        # Unknown raw Cortex-M / bare-metal images retain bounded literal MMIO
        # candidates.  First try ChipKB IP-template offset-cluster inference
        # (explicitly labeled ``ip_template_inferred``); if no template matches,
        # keep raw low-confidence candidates without fabricating peripheral names.
        if mmio_prof is None and isinstance(raw_scan, dict) and not raw_scan.get("profile_defined", True):
            cand_addrs = [
                hit["mmio"] for hit in (raw_scan.get("hits") or [])[:128]
                if isinstance(hit, dict) and isinstance(hit.get("mmio"), int)
            ]
            mmio_prof = mmio_db.infer_ip_template_profile(
                cand_addrs,
                arch=str((static_meta or {}).get("proc") or raw_scan.get("family") or ""),
            )
            if mmio_prof is None:
                raw_rows = []
                for hit in (raw_scan.get("hits") or [])[:128]:
                    if not isinstance(hit, dict) or not isinstance(hit.get("mmio"), int):
                        continue
                    raw_rows.append({
                        "addr": hit["mmio"],
                        "name": hit.get("register") or f"MMIO_0x{hit['mmio']:08x}",
                        "peripheral": hit.get("peripheral") or "MMIO",
                        "category": hit.get("category") or "unknown_mmio",
                        "desc": hit.get("desc") or "raw MMIO candidate",
                        "read_sensitive": False,
                        "read_action": "",
                        "catalog_source": "raw_candidate",
                    })
                if raw_rows:
                    mmio_prof = {
                        "family": "unknown-cortex-m",
                        "pack_id": "",
                        "pack_version": "",
                        "catalog_source": "raw_candidate",
                        "reg_details": raw_rows,
                        "regs": tuple(),
                        "inferred_only": True,
                    }
        peripheral_index = mmio_index.build_mmio_index(
            hwmap=hwmap_data,
            mmio_profile=mmio_prof,
            board_pins=bpins,
            static_mmio=static_mmio,
            cfg_functions=cfg_functions_for_index,
            address_space=address_space,
        )
        # Step 5 handshake: if Ghidra static engine is active and bounded CFG
        # emitted pending ``base_unresolved`` functions, escalate ONLY those
        # functions to Ghidra PCode and merge back into the same index.
        pending_fn_eas = sorted({
            int(u["function_ea"]) for u in (peripheral_index.get("unresolved_accesses") or [])
            if isinstance(u, dict) and u.get("status") == "pending"
            and u.get("next_provider") == "ghidra_pcode"
            and isinstance(u.get("function_ea"), int)
        })[:16]
        if (pending_fn_eas and static_meta and static_engine is not None
                and not static_engine.busy() and getattr(static_engine, "alive", lambda: True)()):
            try:
                esc_res = static_engine.call("resolve_mmio_pcode", {"func_eas": pending_fn_eas})
                esc_rows = (esc_res or {}).get("accesses") if isinstance(esc_res, dict) else None
                if isinstance(esc_rows, list) and esc_rows:
                    cat = mmio_index.RegisterCatalog(
                        hwmap=hwmap_data, mmio_profile=mmio_prof, board_pins=bpins,
                    )
                    peripheral_index = mmio_index.merge_escalated_accesses(
                        peripheral_index, esc_rows, catalog=cat, address_space=address_space,
                    )
            except Exception:
                pass
        cfg_coverage = _cfg_coverage(
            static_mmio,
            cfg_anchors,
            static_available=bool(static_meta),
        )
        cfg_coverage["total_provider_functions"] = len(static_functions)
        cfg_coverage["mmio_indexed_functions"] = (peripheral_index.get("summary") or {}).get("functions_total", 0)
        cfg_coverage["mmio_indexed_peripherals"] = (peripheral_index.get("summary") or {}).get("peripherals_total", 0)
        stages = {
            "hardware": {
                "present": bool(hw_model),
                "path": hw_src_path,
                "name": os.path.basename(hw_src_path) if hw_src_path else "",
                "soc": board_soc,
                "components": len((hw_model or {}).get("components") or []),
                "nets": len((hw_model or {}).get("nets") or []),
                "audit_summary": (hw_audit or {}).get("summary") or {},
                # Bounded raw anchors let the evidence graph retain a stable
                # designator -> net hop without duplicating the complete board
                # model in every report.
                "pin_map": [
                    {"peripheral": _safe_text(k, 160), "nets": _bounded_text_list(v, 8)}
                    for k, v in _bounded_mapping_items(bpins or {}, 80)
                ],
            },
            "hwmap": {
                "present": bool(hwmap_data),
                "auto_discovered": hwmap_auto_src,
                "path": (hwmap_data or {}).get("path") or "",
                "kind": (hwmap_data or {}).get("kind") or "",
                "title": (hwmap_data or {}).get("title") or "",
                "soc": dt_soc,
                "console": cinfo,
                "npu_nodes": [n["name"] for n in dt_npu_nodes],
                "peripherals_enabled": ((hwmap_data or {}).get("stats") or {}).get("peripherals_enabled", 0),
                "subdevices": ((hwmap_data or {}).get("stats") or {}).get("subdevices", 0),
                "board_correlation": board_corr.get("summary") or {},
                "svd_dt": (
                    {
                        "svd": _safe_text(hwmap_data["svd_dt"].get("svd"), 160),
                        "dt": _safe_text(hwmap_data["svd_dt"].get("dt"), 160),
                        "matched": int(hwmap_data["svd_dt"].get("matched") or 0),
                        "dt_total": int(hwmap_data["svd_dt"].get("dt_total") or 0),
                        "svd_total": int(hwmap_data["svd_dt"].get("svd_total") or 0),
                    }
                    if isinstance((hwmap_data or {}).get("svd_dt"), dict) else None
                ),
                "peripherals": [
                    {
                        "name": _safe_text(p.get("name") or p.get("label"), 160),
                        "node": _safe_text(p.get("path") or p.get("node"), 240),
                        "base": _safe_text(p.get("base_hex") or p.get("base"), 80),
                        "status": _safe_text(p.get("status"), 32),
                        "compatible": _bounded_text_list(p.get("compatible"), 4),
                        "pinctrl": _bounded_text_list(p.get("pinctrl"), 4),
                        "pins": _bounded_text_list(p.get("pins"), 16),
                    }
                    for p in _bounded_rows((hwmap_data or {}).get("peripherals"), 120)
                    if isinstance(p, dict)
                ],
                "correlation_items": [
                    {
                        "kind": _safe_text(it.get("kind"), 48),
                        "verdict": _safe_text(it.get("verdict"), 48),
                        "dt_side": _safe_text(it.get("dt_side"), 240),
                        "board_side": _safe_text(it.get("board_side"), 240),
                        "components": _bounded_text_list(it.get("components"), 12),
                        "nets": _bounded_text_list(it.get("nets"), 12),
                    }
                    for it in _bounded_rows(board_corr.get("items"), 120)
                    if isinstance(it, dict)
                ],
            },
            "firmware": {
                "present": bool(fw_p or root_p or static_meta),
                "firmware_path": str(fw_p) if fw_p else "",
                "rootfs_path": str(root_p) if root_p else "",
                "static_path": (static_meta or {}).get("path") or "",
                "binaries_linked": len(rootfs_links["binaries"]),
                "elf_total": ((rootfs_health or {}).get("elf_summary") or {}).get("count", 0),
                "credentials": (rootfs_health or {}).get("credentials", 0),
                "mmio_xrefs": len((static_mmio or {}).get("items") or []),
                "mmio_items": [
                    {
                        "register": item.get("register") or "",
                        "mmio_hex": item.get("mmio_hex") or "",
                        "category": item.get("category") or "",
                        "functions": [
                            {"name": _safe_text(fn.get("name"), 160), "ea": _cfg_address(fn.get("ea"))}
                            for fn in _bounded_rows(item.get("functions"), 8)
                            if isinstance(fn, dict)
                        ],
                    }
                    for item in _bounded_rows((static_mmio or {}).get("items"), 120)
                    if isinstance(item, dict)
                ],
                "function_index": static_functions,
                "function_index_truncated": static_functions_truncated,
                "cfg_anchors": cfg_anchors,
                "cfg_coverage": cfg_coverage,
                "address_space": address_space,
                "raw_mmio_scan": ({
                    "family": _safe_text(raw_scan.get("family"), 80),
                    "profile_defined": bool(raw_scan.get("profile_defined", True)),
                    "base": _safe_text(raw_scan.get("base"), 32),
                    "base_source": _safe_text(raw_scan.get("base_source"), 48),
                    "candidate_count": len(raw_scan.get("hits") or []),
                    "inference_note": _safe_text(raw_scan.get("inference_note"), 240),
                } if isinstance(raw_scan, dict) else None),
                "peripheral_index": peripheral_index,
                "container_format": firmware_partitions.get("format") or "",
                "partitions": [
                    _firmware_partition_record(part)
                    for part in (firmware_partitions.get("partitions") or [])[:MAX_FIRMWARE_PARTITIONS]
                    if isinstance(part, dict)
                ],
                "partitions_truncated": bool(firmware_partitions.get("truncated")),
                "partitions_error": _safe_text(firmware_partitions.get("error"), 240),
            },
            "models": {
                "present": bool(analyzed_models),
                "count": len(analyzed_models),
                "high_risk": sum(1 for m in analyzed_models if m["risk_level"] == "high"),
                "items": analyzed_models,
            },
        }
        active_stage_count = sum(1 for k in ("hardware", "hwmap", "firmware", "models") if stages[k]["present"])
        summary = {
            "stages_active": active_stage_count,
            "soc": effective_soc,
            "chains_total": len(chains),
            "max_layers_spanned": max((c["layers_spanned"] for c in chains), default=0),
            "findings_total": len(findings),
            "cross_layer_findings": sum(1 for f in findings if f["cross_layer"]),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "low": sum(1 for f in findings if f["severity"] == "low"),
            "peripheral_index": peripheral_index.get("summary") or {},
            "address_space_status": (address_space or {}).get("verification_status") or "unspecified",
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        }
        identity_paths = []
        for candidate in (
                hw_src_path, (hwmap_data or {}).get("path") if isinstance(hwmap_data, dict) else "",
                str(fw_p) if fw_p else "", str(root_p) if root_p else "",
                (static_meta or {}).get("path") if isinstance(static_meta, dict) else ""):
            if candidate:
                identity_paths.append(str(candidate))
        identity_paths.extend(str(item) for item in all_model_files[:MAX_AUTO_MODELS])
        source_identities = {}
        for source_path in dict.fromkeys(identity_paths):
            identity = _source_identity(source_path)
            if identity:
                source_identities[source_path] = identity
        report = {
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "summary": summary,
            "stages": stages,
            "chains": chains[:MAX_CHAINS],
            "findings": findings[:MAX_FINDINGS],
            "binaries": rootfs_links["binaries"][:20],
            "rootfs_scan": rootfs_links.get("scan") or {},
            "source_identities": source_identities,
        }
        return evidence_graph.attach(report)
    finally:
        if temp_hw is not None:
            temp_hw.reset()


def to_sarif(report: dict) -> dict:
    """导出为 OASIS SARIF v2.1.0 标准格式（可直接上传 GitHub Code Scanning / DevSecOps 平台）。"""
    rules_map: dict[str, dict] = {}
    results = []
    for f in (report.get("findings") or []):
        rid = str(f.get("rule_id") or "TA-AUDIT")
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "shortDescription": {"text": f.get("title") or rid},
                "help": {"text": f.get("remediation") or "请参阅 TakeApart 全链路安全审计建议。"},
                "properties": {"tags": ["security", "embedded", "iot", "edge-ai"]},
            }
        locs = f.get("locations") or []
        primary_uri = _file_uri(locs[0]["path"]) if locs else "takeapart://workspace"
        related = []
        for idx, loc in enumerate(locs[1:], 1):
            related.append({
                "id": idx,
                "message": {"text": f"[{loc.get('layer')}] {loc.get('label') or ''}"},
                "physicalLocation": {
                    "artifactLocation": {"uri": _file_uri(loc.get("path") or "")},
                },
            })
        res_item = {
            "ruleId": rid,
            "level": _SARIF_LEVEL.get(f.get("severity") or "info", "note"),
            "message": {
                "text": f"{f.get('title')}: {f.get('detail')}"
                        + (f" 整改建议：{f.get('remediation')}" if f.get("remediation") else ""),
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": primary_uri},
                },
            }],
        }
        if related:
            res_item["relatedLocations"] = related
        results.append(res_item)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "TakeApart Full-Stack Hardware-BSP-Firmware-Model Auditor",
                    "informationUri": "https://github.com/polyi-mide/TakeApart",
                    "version": "2026.12",
                    "rules": list(rules_map.values()),
                },
            },
            "results": results,
        }],
    }


def to_markdown(report: dict) -> str:
    sm = report.get("summary") or {}
    st = report.get("stages") or {}
    fw_stage = st.get("firmware") or {}
    if fw_stage.get("rootfs_path"):
        fw_label = (f"解包目录 `{os.path.basename(fw_stage['rootfs_path'])}`（ELF {fw_stage.get('elf_total', 0)} 个 · "
                    f"关键交互进程 {fw_stage.get('binaries_linked', 0)} 个）")
    else:
        fw_label = os.path.basename(fw_stage.get("static_path") or fw_stage.get("firmware_path") or "") or "未加载"
    partitions = fw_stage.get("partitions") or []
    if partitions:
        fw_label += f"（{fw_stage.get('container_format') or '容器'} 分区 {len(partitions)} 个，偏移可复核）"
    lines = [
        "# TakeApart 全链路安全审计报告（物理硬件 → 设备树/BSP → 固件/二进制 → 端侧模型）",
        "",
        f"- 生成时间：{report.get('generated_at') or ''}",
        f"- 覆盖层级：**{sm.get('stages_active', 0)} / 4 层** · 识别主控：**{sm.get('soc') or '未标注'}** · 最高跨层深度：**{sm.get('max_layers_spanned', 0)} 层**",
        f"- 因果链路：**{sm.get('chains_total', 0)} 条** · 安全发现：**高危 {sm.get('high', 0)} / 中危 {sm.get('medium', 0)} / 低危 {sm.get('low', 0)}**（其中跨层复合风险 **{sm.get('cross_layer_findings', 0)}** 项）",
        f"- 证据图：**{len((report.get('evidence_graph') or {}).get('nodes') or [])} 个节点 / {len((report.get('evidence_graph') or {}).get('edges') or [])} 条边**，节点 ID 可用于复核原始路径、偏移和地址。",
        "",
        "## 一、四层资产概览",
        "",
        f"1. **物理硬件**：{st.get('hardware', {}).get('name') or '未加载'}"
        + (f"（元件 {st['hardware']['components']} · 网络 {st['hardware']['nets']}）" if st.get("hardware", {}).get("present") else ""),
        f"2. **设备树 / BSP**：{st.get('hwmap', {}).get('title') or '未加载'}"
        + (f"（启用外设 {st['hwmap']['peripherals_enabled']} · 从设备 {st['hwmap']['subdevices']}"
           + (f" · NPU {', '.join(st['hwmap']['npu_nodes'])}" if st["hwmap"].get("npu_nodes") else "")
           + "）" if st.get("hwmap", {}).get("present") else ""),
        f"3. **固件 / 二进制**：{fw_label}",
        f"4. **端侧 AI 模型**：共 {st.get('models', {}).get('count', 0)} 个"
        + (f"（高危 {st['models']['high_risk']} 个）" if st.get("models", {}).get("present") else ""),
        "",
        "## 二、跨层因果链路（Causal Chains）",
        "",
    ]
    for idx, ch in enumerate(report.get("chains") or [], 1):
        lines.append(f"### {idx}. [{ch['severity'].upper()}] {ch['title']}（贯通 {ch['layers_spanned']} 层）")
        for hop in (ch.get("hops") or []):
            eid = f" · evidence_id=`{hop['evidence_id']}`" if hop.get("evidence_id") else ""
            lines.append(f"- **{hop['badge']}**：`{hop['label']}` — {hop.get('detail') or ''}{eid}")
        if ch.get("remediation"):
            lines.append(f"- *建议*：{ch['remediation']}")
        lines.append("")

    lines += ["## 三、全链路安全发现清单", ""]
    if not (report.get("findings") or []):
        lines.append("- 未检出高/中危安全风险。")
    for f in (report.get("findings") or []):
        tag = "跨层复合" if f.get("cross_layer") else "单层审查"
        lines.append(f"- **[{f['severity'].upper()} · {tag} · `{f['rule_id']}`] {f['title']}**")
        lines.append(f"  - 详情：{f['detail']}")
        if f.get("locations"):
            loc_s = " → ".join(f"[{x['layer']}] `{x['label']}`" + (f" (`{x['evidence_id']}`)" if x.get("evidence_id") else "") for x in f["locations"])
            lines.append(f"  - 证据链：{loc_s}")
        if f.get("remediation"):
            lines.append(f"  - 修复建议：{f['remediation']}")

    pidx = fw_stage.get("peripheral_index") or {}
    cov = fw_stage.get("cfg_coverage") or {}
    aspace = fw_stage.get("address_space") or {}
    if aspace or cov or (pidx.get("by_peripheral") or []):
        lines += ["", "## 四、地址空间假设、覆盖矩阵与外设访问指纹", ""]
        if aspace:
            lines.append(
                f"- **地址空间假设**：`load_base={aspace.get('load_base') or '未指定'}` · "
                f"`runtime_base={aspace.get('runtime_base') or '未确认'}` · "
                f"来源 `{aspace.get('mapping_source') or 'unknown'}` · "
                f"核验状态 **`{aspace.get('verification_status') or 'unverified'}`**"
            )
            if pidx.get("confidence_cap_reason"):
                lines.append(f"  - 置信度封顶说明：{pidx['confidence_cap_reason']}")
        if cov:
            lines += [
                "",
                "| 覆盖项 | 数量 | 说明 |",
                "|---|---:|---|",
                f"| Provider 函数总数 | {cov.get('total_provider_functions', 0)} | 静态/原生引擎返回的函数索引总量 |",
                f"| MMIO 相关函数 | {cov.get('mmio_indexed_functions', cov.get('function_total', 0))} | 命中直接或数据流外设寄存器访问的函数 |",
                f"| 已生成 CFG 锚点 | {cov.get('decoder_available', 0)} / {cov.get('anchors_returned', 0)} | {cov.get('reason') or ''} |",
                f"| 截断锚点 | {cov.get('truncated_anchors', 0)} | 触及有界指令/块/时间预算的锚点 |",
            ]
        by_p = pidx.get("by_peripheral") or []
        if by_p:
            lines += ["", "### 外设访问指纹双向索引（外设 → 寄存器 → 访问函数）", ""]
            for pitem in by_p[:20]:
                nets_s = f" · 板图网络 `{', '.join(pitem['board_nets'][:3])}`" if pitem.get("board_nets") else ""
                lines.append(f"- **{pitem['peripheral']}** @ `{pitem.get('base_hex') or '?'}`（函数 {pitem.get('function_count', 0)} 个{nets_s}）")
                for reg in (pitem.get("registers") or [])[:8]:
                    rs_tag = f" ⚠read-sensitive({reg.get('read_action') or 'side-effect'})" if reg.get("read_sensitive") else ""
                    fn_tags = ", ".join(
                        f"`{fn['function_name']}@{fn.get('insn_ea_hex') or fn.get('function_ea_hex')}`[{fn.get('access_type')}, conf={fn.get('confidence')}]"
                        for fn in (reg.get("functions") or [])[:4]
                    )
                    lines.append(f"  - `{reg['register']}` (`{reg['mmio_hex']}`{rs_tag}) ← {fn_tags}")
    return "\n".join(lines) + "\n"
