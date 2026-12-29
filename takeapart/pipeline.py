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
    n = int(n or 0)
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f} GB"
    if n >= 1024 ** 2:
        return f"{n / (1024 ** 2):.2f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def _detect_soc_tag(texts: list[str]) -> str:
    blob = " ".join(str(t or "") for t in texts).upper().replace("-", "")
    for tok in _SOC_TOKENS:
        if tok in blob:
            return "RK3588" if tok == "RK3588S" else tok
    return ""


def _file_uri(path_str: str) -> str:
    s = str(path_str or "").strip()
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
        p = Path(str(path or "")).expanduser()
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
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value < (1 << 64) else None
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text, 0 if text.lower().startswith("0x") else 10)
    except (TypeError, ValueError, OverflowError):
        return None


def _cfg_arch(meta):
    """Map a Ghidra processor label to the independent CFG decoder family."""
    meta = meta if isinstance(meta, dict) else {}
    proc = str(meta.get("proc") or "").strip()
    low = proc.lower()
    try:
        bits = int(meta.get("bits") or 0)
    except (TypeError, ValueError, OverflowError):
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


def _collect_cfg_anchors(static_engine, static_meta, static_mmio):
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
    source = str(static_meta.get("path") or "")[:1024]
    arch = _cfg_arch(static_meta)
    rows = []
    seen = set()
    for item in ((static_mmio or {}).get("items") or [])[:120]:
        if not isinstance(item, dict):
            continue
        register = str(item.get("register") or "MMIO")[:120]
        mmio_hex = str(item.get("mmio_hex") or "")[:64]
        for fn in (item.get("functions") or [])[:8]:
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
            rows.append({
                "register": register,
                "mmio_hex": mmio_hex,
                "function_name": str(fn.get("name") or "subroutine")[:160],
                "function_ea": ea,
                "decoder_available": bool(graph.get("decoder_available")),
                "reason": str(graph.get("reason") or "")[:240],
                "truncated": bool(graph.get("truncated")),
                "stats": dict(graph.get("stats") or {}),
                "blocks": [
                    {
                        "evidence_id": str(block.get("evidence_id") or "")[:80],
                        "start": block.get("start"),
                        "end": block.get("end"),
                        "instruction_count": block.get("instruction_count", 0),
                        "confidence": block.get("confidence", 0),
                        "instructions": [str(item)[:80] for item in (block.get("instructions") or [])[:128]],
                    }
                    for block in (graph.get("blocks") or [])[:MAX_CFG_BLOCKS]
                    if isinstance(block, dict)
                ],
                "edges": [
                    {
                        "evidence_id": str(edge.get("evidence_id") or "")[:80],
                        "source": str(edge.get("source") or "")[:80],
                        "target": str(edge.get("target") or "")[:80],
                        "kind": str(edge.get("kind") or "")[:40],
                        "confidence": edge.get("confidence", 0),
                    }
                    for edge in (graph.get("edges") or [])[:MAX_CFG_EDGES]
                    if isinstance(edge, dict)
                ],
                "unknown": [
                    {key: row.get(key) for key in ("address", "target", "kind", "confidence") if key in row}
                    for row in (graph.get("unknown") or [])[:32]
                    if isinstance(row, dict)
                ],
                "dataflow": {
                    "links": [
                        {key: row.get(key) for key in (
                            "evidence_id", "source", "target", "definition_address",
                            "use_address", "register", "kind", "confidence",
                        ) if key in row}
                        for row in (graph.get("dataflow") or {}).get("links", [])[:MAX_CFG_DATAFLOW_LINKS]
                        if isinstance(row, dict)
                    ],
                    "unknown": [
                        {key: row.get(key) for key in ("evidence_id", "use", "address", "register", "kind", "confidence") if key in row}
                        for row in (graph.get("dataflow") or {}).get("unknown", [])[:32]
                        if isinstance(row, dict)
                    ],
                    "registers": list((graph.get("dataflow") or {}).get("registers") or [])[:128],
                    "iterations": int((graph.get("dataflow") or {}).get("iterations") or 0),
                    "truncated": bool((graph.get("dataflow") or {}).get("truncated")),
                    "method": str((graph.get("dataflow") or {}).get("method") or "")[:80],
                },
            })
    return rows


def _collect_firmware_partitions(path):
    """Read a bounded container header and return stable partition locators.

    This parses only RKFW/RKAF/FIT metadata. It never extracts bytes or copies
    a whole image, so a multi-gigabyte update package remains a read-only,
    low-memory input to the four-layer evidence graph.
    """
    p = Path(str(path or "").strip().strip('"'))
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
            if magic == b"RKFW":
                kind = "rkfw"
                rows = fwcontainers.rockchip(view, kind)
            elif magic == b"RKAF":
                kind = "rkaf"
                rows = fwcontainers.rockchip(view, kind)
            elif magic == b"\xd0\x0d\xfe\xed":
                kind = "fit"
                rows = fwcontainers.fit_parts(view)
            elif magic == b"UBI#":
                from . import ubi
                kind = "ubi"
                volumes = ubi.inspect(view)
                rows = [
                    (
                        f"{int(item.get('volume') or 0)}-{str(item.get('label') or 'volume')[:127]}"
                        + (".ubifs" if item.get("ubifs") else ".img"),
                        item.get("offset", 0),
                        item.get("size", 0),
                    )
                    for item in volumes
                    if isinstance(item, dict)
                ]
            else:
                return {"format": "", "partitions": [], "truncated": False, "error": "未识别容器"}
        rows = list(rows or [])[:MAX_FIRMWARE_PARTITIONS]
        partitions = []
        for name, offset, size in rows:
            try:
                off = max(0, int(offset))
                length = max(0, int(size))
            except (TypeError, ValueError, OverflowError):
                continue
            if not name or off > total or length > total - off:
                continue
            partitions.append({
                "name": str(name)[:160],
                "offset": off,
                "size": length,
                "format": kind,
            })
        return {
            "format": kind,
            "partitions": partitions,
            "truncated": len(rows) >= MAX_FIRMWARE_PARTITIONS,
            "error": "",
        }
    except Exception as exc:
        return {"format": "", "partitions": [], "truncated": False,
                "error": str(exc)[:240]}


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
            p = Path(str(cand).strip().strip('"')).expanduser()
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
) -> dict:
    """执行四层全链路因果分析：物理硬件 → 设备树/BSP → 固件/二进制 → 端侧模型。"""
    t0 = time.time()
    temp_hw = None
    try:
        # ---------------- Layer 1: 物理硬件 (Altium 原理图 / PCB) ----------------
        hw_model = None
        hw_dbg = None
        hw_audit = None
        hw_src_path = ""
        b_arg = str(board_path or "").strip().strip('"')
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
        fw_p = Path(str(firmware_path or "").strip().strip('"')).expanduser() if str(firmware_path or "").strip() else None
        if fw_p and not fw_p.is_file():
            fw_p = None
        root_p = Path(str(rootfs_path or "").strip().strip('"')).expanduser() if str(rootfs_path or "").strip() else None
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
        hm_arg = str(hwmap_path or "").strip().strip('"')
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
        bpins = svd_dtb.board_pins_for_hwmap(hwmap_data, hw_model) if (hwmap_data and hw_model) else {}

        # ---------------- Layer 3: 静态二进制 Ghidra MMIO 联动（若已打开静态目标） ----------------
        static_meta = getattr(static_engine, "meta", None) if static_engine is not None else None
        static_mmio = None
        if static_meta and static_engine is not None and not static_engine.busy():
            # 若已有设备树但尚未注入当前静态目标，自动热注入以获得精确 MMIO 交叉引用
            if hwmap_data:
                try:
                    payload = {
                        "title": hwmap_data.get("title") or hwmap_data.get("name") or "DTB/SVD",
                        "kind": hwmap_data.get("kind") or "dtb",
                        "path": hwmap_data.get("path") or "",
                        "memory": hwmap_data.get("memory") or [],
                        "peripherals": [p for p in (hwmap_data.get("peripherals") or []) if p.get("status") == "okay"],
                        "board_pins": bpins,
                    }
                    static_engine.call("apply_hwmap", payload)
                except Exception:
                    pass
            try:
                static_mmio = static_engine.call("mmio", {"board_pins": bpins})
            except Exception:
                static_mmio = None
        cfg_anchors = _collect_cfg_anchors(static_engine, static_meta, static_mmio)

        # ---------------- Layer 4: 端侧 AI 模型静态解析与安全审计 ----------------
        analyzed_models: list[dict] = []
        for mp in all_model_files:
            try:
                md = modelfmt.analyze(str(mp))
            except Exception as e:
                md = {"path": str(mp), "name": mp.name, "size": 0, "format": "unknown",
                      "format_name": "解析失败", "format_confidence": "unknown", "extension_only": False,
                      "findings": [{"level": "warn", "title": "模型解析异常", "detail": str(e)}],
                      "tensors": [], "metadata": []}
            rel_m = mp.name
            if root_p:
                try:
                    rel_m = mp.resolve().relative_to(root_p.resolve()).as_posix()
                except ValueError:
                    rel_m = mp.name
            m_findings = md.get("findings") or []
            has_high = any(f.get("level") in ("high", "danger") for f in m_findings)
            has_warn = any(f.get("level") in ("warn", "medium") for f in m_findings)
            risk_lv = "high" if has_high else ("medium" if has_warn else "ok")
            t_plat = str(md.get("target_platform") or "")
            if not t_plat:
                for mrow in (md.get("metadata") or []):
                    if "target" in str(mrow.get("key") or "").lower() or "platform" in str(mrow.get("key") or "").lower():
                        t_plat = str(mrow.get("value") or "").strip().upper()
                        break
            tensors = md.get("tensors") or []
            io_preview = [f"{t['name']}:{t['dtype']}{t['shape']}" for t in tensors[:3]]
            consumers = rootfs_links["consumers_by_model"].get(mp.name) or []
            # 若没有直接按文件名匹配的二进制，但只有一个 NPU 推理二进制与同格式模型，按运行时关联
            if not consumers and rootfs_links["binaries"]:
                fmt_low = str(md.get("format") or "").lower()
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
                "format": md.get("format") or "unknown",
                "format_name": md.get("format_name") or "",
                "format_confidence": md.get("format_confidence") or "unknown",
                "extension_only": bool(md.get("extension_only")),
                "size": md.get("size") or 0,
                "size_label": _fmt_bytes(md.get("size") or 0),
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
            for m in (hw_dbg.get("mcu") or []):
                hw_soc_texts.extend([m.get("comment") or "", m.get("matched") or "",
                                     ((m.get("profile") or {}).get("family") or "")])
        if hw_model:
            hw_soc_texts.append((hw_model.get("summary") or {}).get("file") or "")
            for doc_nm in (hw_model.get("documents") or [])[:20]:
                hw_soc_texts.append(doc_nm)
        dt_soc_texts = []
        if hwmap_data:
            dt_soc_texts.extend([hwmap_data.get("title") or "", hwmap_data.get("model") or ""])
            dt_soc_texts.extend(hwmap_data.get("compatible") or [])

        board_soc = _detect_soc_tag(hw_soc_texts)
        dt_soc = _detect_soc_tag(dt_soc_texts)
        effective_soc = board_soc or dt_soc

        dt_npu_nodes = [
            p for p in ((hwmap_data or {}).get("peripherals") or [])
            if p.get("status") == "okay" and (
                p.get("category") == "accel_media"
                and any(k in (" ".join(p.get("compatible") or []) + " " + p.get("name", "")).lower()
                        for k in ("rknn", "npu", "ethos", "dla", "kpu"))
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
                exposed_ifaces = [it for it in ((hw_dbg or {}).get("interfaces") or [])
                                  if it.get("type") in ("ethernet", "wifi_bt", "can", "rs485", "cellular")]
                if_desc = (" · 外联接口 " + ", ".join(f"{x.get('designator')}({x.get('model')})" for x in exposed_ifaces[:2])) if exposed_ifaces else ""
                c0 = (exposed_ifaces[0].get("designator") if exposed_ifaces else "")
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
                        "label": f"NPU 加速核 {npu0['name']} @ {npu0['base_hex']} (okay)",
                        "detail": ", ".join(npu0.get("compatible") or []) or hwmap_data.get("title") or "",
                        "action": {"type": "hwmap", "filter": npu0["name"]},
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
                f0 = (h0.get("functions") or [{}])[0]
                fn_lbl = f"{f0.get('name')} (0x{int(f0.get('ea') or 0):x})" if f0.get("ea") is not None else ""
                hops.append({
                    "layer": "firmware",
                    "badge": "3 固件/Ghidra反编译",
                    "label": f"MMIO 寄存器 {h0['register']} ({h0['mmio_hex']}) ← {fn_lbl}",
                    "detail": f"共 {len(mmio_uart_hits)} 处串口寄存器被二进制直接读写",
                    "action": {"type": "static_goto", "ea": f0.get("ea")} if f0.get("ea") is not None else {},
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
            m_bus_idx = re.search(r"\b(i2c|spi|uart)(\d+)\b", str(cit.get("dt_side") or "").lower())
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
            for hf in (hw_audit.get("findings") or []):
                if hf.get("severity") in ("high", "medium") and len(findings) < MAX_FINDINGS:
                    _add_finding(
                        f"TA-HW-{str(hf.get('rule') or 'AUDIT').upper()}",
                        hf["severity"],
                        hf.get("title") or "硬件安全审查发现",
                        hf.get("detail") or "",
                        hf.get("suggestion") or "",
                        [("hardware", hw_src_path, ", ".join((hf.get("evidence") or {}).get("components") or [])[:60] or os.path.basename(hw_src_path))],
                    )
        if rootfs_health:
            for ff in (rootfs_health.get("findings") or []):
                if ff.get("level") in ("high", "medium") and len(findings) < MAX_FINDINGS:
                    f_loc = str(root_p / ff["path"]) if (root_p and ff.get("path")) else (str(root_p) if root_p else "")
                    _add_finding(
                        "TA-FW-HEALTH",
                        ff["level"],
                        ff.get("title") or "固件体检发现",
                        ff.get("detail") or "",
                        "加固根文件系统权限、移除硬编码凭据并关闭明文调试服务。",
                        [("firmware", f_loc, ff.get("path") or "rootfs")],
                    )

        chains.sort(key=lambda c: (_SEV_RANK.get(c["severity"], 9), -c["layers_spanned"]))
        findings.sort(key=lambda f: (0 if f["cross_layer"] else 1, _SEV_RANK.get(f["severity"], 9)))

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
                    {"peripheral": str(k), "nets": list(v or [])[:8]}
                    for k, v in list((bpins or {}).items())[:80]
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
                "peripherals": [
                    {
                        "name": p.get("name") or p.get("label") or "",
                        "node": p.get("path") or p.get("node") or "",
                        "base": p.get("base_hex") or p.get("base") or "",
                        "status": p.get("status") or "",
                        "compatible": list(p.get("compatible") or [])[:4],
                    }
                    for p in list((hwmap_data or {}).get("peripherals") or [])[:120]
                    if isinstance(p, dict)
                ],
                "correlation_items": [
                    {
                        "kind": it.get("kind") or "",
                        "verdict": it.get("verdict") or "",
                        "dt_side": it.get("dt_side") or "",
                        "board_side": it.get("board_side") or "",
                        "components": list(it.get("components") or [])[:12],
                        "nets": list(it.get("nets") or [])[:12],
                    }
                    for it in list(board_corr.get("items") or [])[:120]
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
                            {"name": fn.get("name") or "", "ea": fn.get("ea")}
                            for fn in list(item.get("functions") or [])[:8]
                            if isinstance(fn, dict)
                        ],
                    }
                    for item in list((static_mmio or {}).get("items") or [])[:120]
                    if isinstance(item, dict)
                ],
                "cfg_anchors": cfg_anchors,
                "container_format": firmware_partitions.get("format") or "",
                "partitions": [
                    {
                        "name": str(part.get("name") or "")[:160],
                        "offset": int(part.get("offset") or 0),
                        "size": int(part.get("size") or 0),
                        "format": str(part.get("format") or "")[:32],
                    }
                    for part in (firmware_partitions.get("partitions") or [])[:MAX_FIRMWARE_PARTITIONS]
                    if isinstance(part, dict)
                ],
                "partitions_truncated": bool(firmware_partitions.get("truncated")),
                "partitions_error": str(firmware_partitions.get("error") or "")[:240],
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
            "elapsed_ms": round((time.time() - t0) * 1000, 1),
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
    return "\n".join(lines) + "\n"
