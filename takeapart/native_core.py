"""Bounded native-binary triage owned by TakeApart.

This module is intentionally smaller than a full decompiler.  It gives the
reverse-engineering root a local loader for ELF, PE and raw images, a bounded
symbol/string index and a call-target driven CFG walk.  It never executes the
sample, starts a provider, or follows an untrusted path outside the file that
the caller selected.  ``cfg_core`` remains the instruction decoder and
``reverse_core`` remains the stable evidence/dossier layer.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import struct
from pathlib import Path

from . import cfg_core, reverse_core

MAX_IMAGE_BYTES = 16 * 1024 * 1024
MAX_SEGMENTS = 128
MAX_SECTIONS = 256
MAX_SYMBOLS = 100_000
MAX_STRINGS = 4_000
MAX_STRING_LEN = 192
MAX_FUNCTIONS = 512
MAX_FUNCTION_BYTES = 8 * 1024
MAX_RELATIONS = 4_000
MAX_XREF_SCAN_BYTES = 2 * 1024 * 1024
_ADDR_MAX = (1 << 64) - 1
_PRINTABLE = set(range(0x20, 0x7F))
_HW_PATH_RE = re.compile(r"/(?:dev|sys/class|sys/bus|proc)/[A-Za-z0-9_@.+:/%=-]{2,192}")


def _safe_text(value, limit=256):
    text = str(value or "").replace("\x00", "")
    return "".join(ch for ch in text if ord(ch) >= 0x20 or ch in "\t\r\n")[:limit]


def _safe_int(value, default=0, lo=0, hi=_ADDR_MAX):
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(lo, min(value, hi))


def _bounded_bytes(value, limit=MAX_IMAGE_BYTES):
    if isinstance(value, (bytes, bytearray, memoryview)):
        view = memoryview(value)
        return bytes(view[:limit]), len(view) > limit
    try:
        raw = bytes(value or b"")
    except Exception:
        return b"", False
    return raw[:limit], len(raw) > limit


def _u(raw, offset, size, order):
    if offset < 0 or size <= 0 or offset + size > len(raw):
        return None
    return int.from_bytes(raw[offset:offset + size], order, signed=False)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _arch_for_machine(machine, bits):
    return {
        3: "x86",
        40: "arm",
        62: "x86-64",
        183: "arm64",
        243: "riscv64" if bits == 64 else "riscv32",
        8: "mips64" if bits == 64 else "mips",
        20: "ppc64" if bits == 64 else "ppc",
    }.get(machine, "unknown")


def _pe_arch(machine):
    return {
        0x14C: "x86",
        0x8664: "x86-64",
        0x1C0: "arm",
        0x1C4: "arm",
        0xAA64: "arm64",
        0x5032: "riscv32",
        0x5064: "riscv64",
    }.get(machine, "unknown")


def _segment(vaddr, data, file_offset, flags, mem_size=None, name=""):
    return {
        "name": _safe_text(name, 64),
        "vaddr": _safe_int(vaddr),
        "file_offset": _safe_int(file_offset),
        "size": len(data),
        "mem_size": _safe_int(mem_size if mem_size is not None else len(data)),
        "flags": _safe_int(flags, 0, 0, 0xFFFF),
        "executable": bool(flags & 1),
        "writable": bool(flags & 2),
        "data": data,
    }


def _slice(raw, offset, size):
    if offset < 0 or offset >= len(raw) or size <= 0:
        return b""
    return raw[offset:min(len(raw), offset + size)]


def _parse_elf(raw, name, load_base):
    if len(raw) < 16 or raw[:4] != b"\x7fELF":
        return None
    cls = raw[4]
    data_encoding = raw[5]
    bits = 32 if cls == 1 else 64 if cls == 2 else 0
    order = "little" if data_encoding == 1 else "big" if data_encoding == 2 else ""
    if not bits or not order:
        return {"format": "ELF", "valid": False, "reason": "ELF 类别或字节序无效"}
    hs = 52 if bits == 32 else 64
    if len(raw) < hs:
        return {"format": "ELF", "valid": False, "reason": "ELF 头部不完整"}
    machine = _u(raw, 18, 2, order)
    etype = _u(raw, 16, 2, order) or 0
    entry = _u(raw, 24, 4 if bits == 32 else 8, order) or 0
    phoff = _u(raw, 28 if bits == 32 else 32, 4 if bits == 32 else 8, order) or 0
    shoff = _u(raw, 32 if bits == 32 else 40, 4 if bits == 32 else 8, order) or 0
    phentsize = _u(raw, 42 if bits == 32 else 54, 2, order) or 0
    phnum = min(_u(raw, 44 if bits == 32 else 56, 2, order) or 0, MAX_SEGMENTS)
    shentsize = _u(raw, 46 if bits == 32 else 58, 2, order) or 0
    shnum = min(_u(raw, 48 if bits == 32 else 60, 2, order) or 0, MAX_SECTIONS)
    shstrndx = _u(raw, 50 if bits == 32 else 62, 2, order) or 0
    if phoff and phentsize < (32 if bits == 32 else 56):
        phnum = 0
    base = _safe_int(load_base)
    if etype != 3 and base:
        # A caller-supplied base is useful for firmware snapshots.  Keep it
        # explicit for every format rather than silently treating it as ASLR.
        pass
    segments = []
    for index in range(phnum):
        off = phoff + index * phentsize
        if bits == 32:
            p_type = _u(raw, off, 4, order)
            p_offset = _u(raw, off + 4, 4, order) or 0
            p_vaddr = _u(raw, off + 8, 4, order) or 0
            p_filesz = _u(raw, off + 16, 4, order) or 0
            p_memsz = _u(raw, off + 20, 4, order) or 0
            p_flags = _u(raw, off + 24, 4, order) or 0
        else:
            p_type = _u(raw, off, 4, order)
            p_flags = _u(raw, off + 4, 4, order) or 0
            p_offset = _u(raw, off + 8, 8, order) or 0
            p_vaddr = _u(raw, off + 16, 8, order) or 0
            p_filesz = _u(raw, off + 32, 8, order) or 0
            p_memsz = _u(raw, off + 40, 8, order) or 0
        if p_type != 1 or not p_filesz:
            continue
        part = _slice(raw, p_offset, min(p_filesz, MAX_IMAGE_BYTES))
        if not part:
            continue
        segments.append(_segment(p_vaddr + base, part, p_offset, p_flags,
                                 min(p_memsz, MAX_IMAGE_BYTES), f"LOAD_{index}"))

    image = {
        "format": "ELF", "valid": True, "name": _safe_text(name, 256),
        "arch": _arch_for_machine(machine, bits), "bits": bits,
        "endianness": order, "machine": machine, "type": etype,
        "entry": entry + base if entry else None, "load_base": base,
        "segments": segments, "symbols": [], "sections": [],
        "raw_size": len(raw), "sha256": _sha(raw),
        "truncated": False, "diagnostics": [],
    }
    if not segments:
        image["diagnostics"].append("没有可用的 PT_LOAD 段")
    _parse_elf_sections(image, raw, bits, order, shoff, shentsize, shnum, shstrndx)
    return image


def _parse_elf_sections(image, raw, bits, order, shoff, shentsize, shnum, shstrndx):
    if not shoff or not shentsize or not shnum:
        image["diagnostics"].append("未提供节表，符号索引可能不完整")
        return
    sections = []
    for idx in range(shnum):
        off = shoff + idx * shentsize
        min_size = 40 if bits == 32 else 64
        if off < 0 or off + min_size > len(raw):
            break
        if bits == 32:
            name_off = _u(raw, off, 4, order) or 0
            kind = _u(raw, off + 4, 4, order) or 0
            addr = _u(raw, off + 12, 4, order) or 0
            file_off = _u(raw, off + 16, 4, order) or 0
            size = _u(raw, off + 20, 4, order) or 0
            link = _u(raw, off + 24, 4, order) or 0
            entsize = _u(raw, off + 36, 4, order) or 0
            flags = _u(raw, off + 8, 4, order) or 0
        else:
            name_off = _u(raw, off, 4, order) or 0
            kind = _u(raw, off + 4, 4, order) or 0
            flags = _u(raw, off + 8, 8, order) or 0
            addr = _u(raw, off + 16, 8, order) or 0
            file_off = _u(raw, off + 24, 8, order) or 0
            size = _u(raw, off + 32, 8, order) or 0
            link = _u(raw, off + 40, 4, order) or 0
            entsize = _u(raw, off + 56, 8, order) or 0
        sections.append({"name_off": name_off, "kind": kind, "flags": flags,
                         "addr": addr, "offset": file_off, "size": size,
                         "link": link, "entsize": entsize})
    if not sections:
        return
    if 0 <= shstrndx < len(sections):
        table = _slice(raw, sections[shstrndx]["offset"], sections[shstrndx]["size"])
        for sec in sections:
            no = sec["name_off"]
            if no < len(table):
                end = table.find(b"\0", no, min(len(table), no + 256))
                sec["name"] = table[no:end if end >= 0 else len(table)].decode("utf-8", "replace")
            else:
                sec["name"] = ""
    else:
        for sec in sections:
            sec["name"] = ""
    image["sections"] = [{"name": _safe_text(s.get("name"), 96), "address": s["addr"],
                          "offset": s["offset"], "size": min(s["size"], MAX_IMAGE_BYTES),
                          "flags": s["flags"], "type": s["kind"]}
                         for s in sections[:MAX_SECTIONS]]
    base = image.get("load_base") or 0
    for sec in sections:
        if sec.get("kind") not in (2, 11):  # SHT_SYMTAB / SHT_DYNSYM
            continue
        link = sec.get("link", -1)
        if link < 0 or link >= len(sections):
            continue
        strtab = _slice(raw, sections[link]["offset"], sections[link]["size"])
        entsize = sec.get("entsize") or (16 if bits == 32 else 24)
        if entsize < (16 if bits == 32 else 24):
            continue
        count = min(sec.get("size", 0) // entsize, MAX_SYMBOLS)
        for index in range(count):
            off = sec["offset"] + index * entsize
            if bits == 32:
                st_name = _u(raw, off, 4, order) or 0
                value = _u(raw, off + 4, 4, order) or 0
                size = _u(raw, off + 8, 4, order) or 0
                info = _u(raw, off + 12, 1, order) or 0
                shndx = _u(raw, off + 14, 2, order) or 0
            else:
                st_name = _u(raw, off, 4, order) or 0
                info = _u(raw, off + 4, 1, order) or 0
                shndx = _u(raw, off + 6, 2, order) or 0
                value = _u(raw, off + 8, 8, order) or 0
                size = _u(raw, off + 16, 8, order) or 0
            if not value or not st_name or st_name >= len(strtab):
                continue
            end = strtab.find(b"\0", st_name, min(len(strtab), st_name + 256))
            sym_name = strtab[st_name:end if end >= 0 else len(strtab)].decode("utf-8", "replace")
            if not sym_name:
                continue
            value += base
            typ = info & 0x0F
            image["symbols"].append({"name": _safe_text(sym_name, 256), "address": value,
                                     "size": _safe_int(size), "type": "function" if typ == 2 else "data",
                                     "defined": shndx != 0})
            if len(image["symbols"]) >= MAX_SYMBOLS:
                image["diagnostics"].append("符号数量达到上限")
                return


def _parse_pe(raw, name, load_base):
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        return None
    pe_off = _u(raw, 0x3C, 4, "little") or 0
    if pe_off > len(raw) - 24 or raw[pe_off:pe_off + 4] != b"PE\0\0":
        return {"format": "PE", "valid": False, "reason": "PE 头部无效"}
    machine = _u(raw, pe_off + 4, 2, "little") or 0
    sec_count = min(_u(raw, pe_off + 6, 2, "little") or 0, MAX_SEGMENTS)
    opt_size = _u(raw, pe_off + 20, 2, "little") or 0
    opt = pe_off + 24
    if opt + 32 > len(raw):
        return {"format": "PE", "valid": False, "reason": "PE 可选头不完整"}
    magic = _u(raw, opt, 2, "little") or 0
    bits = 32 if magic == 0x10B else 64 if magic == 0x20B else 0
    if not bits:
        return {"format": "PE", "valid": False, "reason": "PE 可选头类型未知"}
    entry_rva = _u(raw, opt + 16, 4, "little") or 0
    image_base = _u(raw, opt + (28 if bits == 32 else 24), 4 if bits == 32 else 8, "little") or 0
    base = _safe_int(load_base)
    section_table = opt + opt_size
    segments = []
    for index in range(sec_count):
        off = section_table + index * 40
        if off + 40 > len(raw):
            break
        sec_name = raw[off:off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        virtual_size = _u(raw, off + 8, 4, "little") or 0
        virtual_addr = _u(raw, off + 12, 4, "little") or 0
        raw_size = _u(raw, off + 16, 4, "little") or 0
        raw_off = _u(raw, off + 20, 4, "little") or 0
        characteristics = _u(raw, off + 36, 4, "little") or 0
        part = _slice(raw, raw_off, min(raw_size, MAX_IMAGE_BYTES))
        if not part:
            continue
        flags = (1 if characteristics & 0x20000000 else 0) | (2 if characteristics & 0x80000000 else 0)
        segments.append(_segment(image_base + base + virtual_addr, part, raw_off, flags,
                                 max(virtual_size, len(part)), sec_name))
    return {"format": "PE", "valid": True, "name": _safe_text(name, 256),
            "arch": _pe_arch(machine), "bits": bits, "endianness": "little",
            "machine": machine, "type": "PE", "entry": image_base + base + entry_rva,
            "load_base": base, "image_base": image_base, "segments": segments,
            "symbols": [], "sections": [{"name": s["name"], "address": s["vaddr"],
                                           "offset": s["file_offset"], "size": s["size"],
                                           "flags": s["flags"]} for s in segments],
            "raw_size": len(raw), "sha256": _sha(raw), "truncated": False,
            "diagnostics": [] if segments else ["没有可用的 PE 节"]}


def load_image(data, *, name="blob", arch="", base=0, entry=None):
    """Parse bounded bytes into a JSON-safe native image record."""
    raw, truncated = _bounded_bytes(data)
    image = _parse_elf(raw, name, base) or _parse_pe(raw, name, base)
    if image is None:
        base_value = _safe_int(base)
        image = {"format": "raw", "valid": bool(raw), "name": _safe_text(name, 256),
                 "arch": _safe_text(arch, 40) or "unknown", "bits": 0,
                 "endianness": "little", "machine": None, "type": "raw",
                 "entry": base_value, "load_base": base_value,
                 "segments": [_segment(base_value, raw, 0, 1, len(raw), "RAW")] if raw else [],
                 "symbols": [], "sections": [], "raw_size": len(raw),
                 "sha256": _sha(raw), "truncated": False, "diagnostics": []}
        image["diagnostics"].append("原始镜像没有容器头，架构来自调用方")
    if arch and image.get("format") != "ELF" and image.get("format") != "PE":
        image["arch"] = _safe_text(arch, 40)
    if entry not in (None, ""):
        parsed = _safe_int(entry, -1, 0, _ADDR_MAX)
        if parsed >= 0:
            image["entry"] = parsed
    image["truncated"] = bool(truncated or image.get("truncated"))
    if truncated:
        image.setdefault("diagnostics", []).append("输入超过 16 MiB 上限，已截断")
    image["arch"] = _safe_text(image.get("arch"), 40) or "unknown"
    return image


def _segment_for(image, address, executable=None):
    try:
        address = int(address)
    except (TypeError, ValueError, OverflowError):
        return None
    for segment in image.get("segments") or ():
        if executable is True and not segment.get("executable"):
            continue
        start = segment.get("vaddr", 0)
        end = start + len(segment.get("data") or b"")
        if start <= address < end:
            return segment
    return None


def _strings(image):
    rows = []
    for segment in image.get("segments") or ():
        data = segment.get("data") or b""
        for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
            if len(rows) >= MAX_STRINGS:
                return rows
            value = match.group(0)[:MAX_STRING_LEN].decode("ascii", "replace")
            address = segment["vaddr"] + match.start()
            rows.append({"evidence_id": reverse_core.stable_function_id(image.get("name"), address, "string"),
                         "address": address, "text": value, "segment": segment.get("name", "")})
    rows.sort(key=lambda row: (row["address"], row["text"]))
    return rows


def _symbol_functions(image):
    rows = []
    seen = set()
    for symbol in image.get("symbols") or ():
        if symbol.get("type") != "function":
            continue
        address = reverse_core.parse_address(symbol.get("address"))
        if address is None or address in seen or _segment_for(image, address, True) is None:
            continue
        seen.add(address)
        rows.append({"address": address, "name": _safe_text(symbol.get("name"), 256) or f"sub_{address:x}",
                     "size": _safe_int(symbol.get("size"), 0), "source": "symbol"})
    return rows


def _function_window(image, address):
    segment = _segment_for(image, address, True)
    if segment is None:
        return b""
    offset = address - segment["vaddr"]
    return (segment.get("data") or b"")[offset:offset + MAX_FUNCTION_BYTES]


def _index_pointer_xrefs(image, strings):
    targets = {row["address"]: row for row in strings[:512]}
    for segment in image.get("segments") or ():
        if not segment.get("executable"):
            continue
        data = segment.get("data") or b""
        scan = data[:MAX_XREF_SCAN_BYTES]
        for offset in range(max(0, len(scan) - 8)):
            address = segment["vaddr"] + offset
            hit = None
            for width in (8, 4):
                if offset + width > len(scan):
                    continue
                value = int.from_bytes(scan[offset:offset + width], "little", signed=False)
                if value in targets:
                    hit = targets[value]
                    break
            if hit is not None:
                refs = hit.setdefault("xrefs", [])
                if address not in refs and len(refs) < 64:
                    refs.append(address)


def _hardware_hints(strings, source):
    """Turn literal device paths into reviewable, explicitly inferred hints."""
    rows = []
    seen = set()
    for string_row in strings:
        text = str(string_row.get("text") or "")
        for match in _HW_PATH_RE.finditer(text):
            path = match.group(0).rstrip(".,;)]}\"'")
            if path in seen or len(rows) >= 256:
                continue
            seen.add(path)
            low = path.casefold()
            if "/tty" in low or "serial" in low:
                subsystem = "uart"
            elif "/i2c" in low:
                subsystem = "i2c"
            elif "/spi" in low:
                subsystem = "spi"
            elif "gpio" in low:
                subsystem = "gpio"
            elif "watchdog" in low:
                subsystem = "watchdog"
            elif "/led" in low or "/light" in low:
                subsystem = "led"
            elif path == "/dev/mem" or "/mmio" in low:
                subsystem = "mmio"
            else:
                subsystem = "device"
            address = string_row.get("address")
            rows.append({
                "evidence_id": reverse_core.stable_function_id(source, address, path),
                "path": path,
                "subsystem": subsystem,
                "string_address": address,
                "confidence": 0.62,
                "provenance": "string_literal",
                "verification": "inferred",
                "note": "字符串线索不等于运行时打开或写入",
            })
    return rows


def analyze_image(data, *, name="blob", arch="", base=0, entry=None,
                  max_functions=MAX_FUNCTIONS):
    """Load and analyze a local image with bounded call-target discovery."""
    image = load_image(data, name=name, arch=arch, base=base, entry=entry)
    strings = _strings(image)
    _index_pointer_xrefs(image, strings)
    hardware_hints = _hardware_hints(strings, image.get("name") or "")
    seed_rows = _symbol_functions(image)
    if image.get("entry") is not None and _segment_for(image, image["entry"], True) is not None:
        seed_rows.insert(0, {"address": image["entry"], "name": "entry", "size": 0, "source": "entry"})
    if not seed_rows:
        for segment in image.get("segments") or ():
            if segment.get("executable") and segment.get("size"):
                seed_rows.append({"address": segment["vaddr"], "name": "sub_%x" % segment["vaddr"],
                                  "size": 0, "source": "segment"})
                break
    cap = _safe_int(max_functions, MAX_FUNCTIONS, 1, MAX_FUNCTIONS)
    queue = list(seed_rows[:cap])
    queued = {row["address"] for row in queue}
    functions = []
    function_map = {}
    relations = []
    cfg_truncated = False
    while queue and len(functions) < cap:
        seed = queue.pop(0)
        address = seed["address"]
        if address in function_map:
            continue
        raw = _function_window(image, address)
        if not raw:
            continue
        cfg = cfg_core.analyze_bytes(raw, arch=image.get("arch") or arch or "unknown",
                                     base=address, entry=address, source=image.get("name") or "",
                                     max_bytes=MAX_FUNCTION_BYTES, max_instructions=8_000,
                                     max_blocks=2_000, max_edges=4_000)
        cfg_truncated = cfg_truncated or bool(cfg.get("truncated"))
        insns = cfg.get("instructions") or []
        end = max((int(row.get("address", address)) + int(row.get("size", 0) or 0)
                   for row in insns if isinstance(row, dict)), default=address)
        name_value = _safe_text(seed.get("name"), 256) or f"sub_{address:x}"
        fn = {"evidence_id": reverse_core.stable_function_id(image.get("name"), address, name_value),
              "address": address, "name": name_value, "size": max(0, end - address),
              "end": end if end >= address else address, "source": seed.get("source", "discovered"),
              "coverage": "partial" if cfg.get("truncated") else "complete",
              "cfg": {"stats": cfg.get("stats") or {}, "truncated": bool(cfg.get("truncated")),
                      "unknown": (cfg.get("unknown") or [])[:64]},
              "confidence": 0.95 if seed.get("source") in ("symbol", "entry") else 0.72}
        functions.append(fn)
        function_map[address] = fn
        for call in (cfg.get("calls") or [])[:MAX_RELATIONS]:
            if not isinstance(call, dict):
                continue
            target = reverse_core.parse_address(call.get("target"))
            if target is None:
                continue
            relations.append({"caller": {"ea": address, "name": name_value},
                              "callee": {"ea": target, "name": f"sub_{target:x}"},
                              "kind": "call", "confidence": call.get("confidence", 0.82),
                              "ref": call.get("address")})
            if target not in queued and len(queued) < cap and _segment_for(image, target, True) is not None:
                queued.add(target)
                queue.append({"address": target, "name": f"sub_{target:x}", "size": 0, "source": "call"})
    if len(functions) >= cap and queue:
        cfg_truncated = True
    graph = reverse_core.build_function_dossiers(functions, relations, source=image.get("name") or "",
                                                 max_functions=cap, max_edges=MAX_RELATIONS)
    coverage_status = "partial" if image.get("truncated") or cfg_truncated else "complete"
    limitations = ["仅分析已读入的本地字节窗口", "调用目标和符号发现受数量上限约束"]
    if image.get("format") == "raw":
        limitations.append("裸镜像没有容器元数据，架构和基址必须由调用方提供")
    if cfg_truncated:
        limitations.append("至少一个函数的 CFG 达到边界")
    graph["coverage"] = {"status": coverage_status, "discovery": True,
                          "limited_directions": ["indirect_calls", "unmapped_data_refs"],
                          "limitations": limitations, "diagnostics": image.get("diagnostics") or []}
    return {"version": 1, "image": {key: value for key, value in image.items() if key != "segments"},
            "segments": [{key: value for key, value in segment.items() if key != "data"}
                         for segment in image.get("segments") or ()],
            "symbols": image.get("symbols") or [], "strings": strings,
            "hardware_hints": hardware_hints,
            "functions": functions, "function_graph": graph,
            "coverage": graph["coverage"], "stats": {
                "functions": len(functions), "symbols": len(image.get("symbols") or []),
                "strings": len(strings), "relations": len(relations),
                "segments": len(image.get("segments") or []),
            }}


def analyze_path(path, *, arch="", base=0, entry=None, max_bytes=MAX_IMAGE_BYTES,
                 max_functions=MAX_FUNCTIONS):
    """Read at most ``max_bytes`` from one existing local file and analyze it."""
    p = Path(str(path or "")).expanduser()
    try:
        size = p.stat().st_size
        if not p.is_file():
            raise ValueError("目标不是普通文件")
        cap = _safe_int(max_bytes, MAX_IMAGE_BYTES, 1, MAX_IMAGE_BYTES)
        with p.open("rb") as fh:
            raw = fh.read(cap + 1)
    except (OSError, ValueError, TypeError) as exc:
        raise RuntimeError(f"无法读取原生目标: {exc}") from exc
    result = analyze_image(raw[:cap], name=str(p), arch=arch, base=base, entry=entry,
                           max_functions=max_functions)
    result["image"]["file_size"] = size
    result["image"]["truncated"] = bool(size > cap or result["image"].get("truncated"))
    if size > cap and "文件超过本地分析窗口" not in result["coverage"]["limitations"]:
        result["coverage"]["status"] = "partial"
        result["coverage"]["limitations"].append("文件超过本地分析窗口")
    return result


__all__ = ["MAX_IMAGE_BYTES", "load_image", "analyze_image", "analyze_path"]
