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
import itertools
import math
import os
import re
import struct
from collections import deque
from pathlib import Path

from . import cfg_core, reverse_core
from .binary_metadata import elf_metadata, java_header, pe_metadata
from .safe_text import safe_text as _bounded_safe_text, safe_int as _safe_int_value

MAX_IMAGE_BYTES = 16 * 1024 * 1024
MAX_SEGMENTS = 128
MAX_SECTIONS = 256
MAX_SYMBOLS = 100_000
MAX_EXPORTS = 32_768
MAX_STRINGS = 4_000
MAX_STRING_LEN = 192
MAX_FUNCTIONS = 512
MAX_FUNCTION_BYTES = 8 * 1024
MAX_RELATIONS = 4_000
MAX_XREF_SCAN_BYTES = 2 * 1024 * 1024
MAX_SECTION_DATA_BYTES = 8 * 1024 * 1024
MAX_COMPARE_ITEMS = 4_096
_ADDR_MAX = (1 << 64) - 1
_PRINTABLE = set(range(0x20, 0x7F))
_HW_PATH_RE = re.compile(r"/(?:dev|sys/class|sys/bus|proc)/[A-Za-z0-9_@.+:/%=-]{2,192}")


def _safe_text(value, limit=256):
    try:
        cap = max(0, int(limit))
    except (TypeError, ValueError, OverflowError):
        cap = 256
    return _bounded_safe_text(value, cap, clean=True)


def _safe_int(value, default=0, lo=0, hi=_ADDR_MAX):
    value = _safe_int_value(value, None, minimum=lo, maximum=hi)
    return default if value is None else value


def _bounded_bytes(value, limit=MAX_IMAGE_BYTES):
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError, OverflowError):
        limit = MAX_IMAGE_BYTES
    if isinstance(value, (bytes, bytearray, memoryview)):
        view = memoryview(value)
        return bytes(view[:limit]), len(view) > limit
    try:
        iterator = iter(value if value is not None else ())
    except Exception:
        return b"", False
    # An iterable may be attacker-controlled.  Consume only the byte budget
    # plus one sentinel instead of calling ``bytes(value)`` and materialising
    # an unbounded generator before the cap can be applied.
    out = bytearray()
    try:
        for index, item in enumerate(itertools.islice(iterator, limit + 1)):
            if index >= limit:
                return bytes(out), True
            out.append(item)
    except Exception:
        # Preserve a useful prefix when a lazy provider fails mid-stream.
        # The caller must see an incomplete image instead of a clean empty
        # result that could be mistaken for a valid parse.
        return bytes(out), True
    return bytes(out), False


def _u(raw, offset, size, order):
    if offset < 0 or size <= 0 or offset + size > len(raw):
        return None
    return int.from_bytes(raw[offset:offset + size], order, signed=False)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _is_thumb_arch(arch):
    text = _safe_text(arch, 80).lower()
    return "thumb" in text or "v7-m" in text or "v8-m" in text


def _normalise_code_address(address, arch):
    value = _safe_int_value(address, None, minimum=0, maximum=_ADDR_MAX)
    if value is None:
        return None
    return value & ~1 if _is_thumb_arch(arch) else value


def _pe_arch(machine):
    return {
        0x14C: "x86",
        0x8664: "x86-64",
        0x1C0: "arm",
        0x1C4: "arm",
        0xAA64: "arm64",
        0x5032: "riscv32",
        0x5064: "riscv64",
        0x6264: "loongarch64",
    }.get(machine, "unknown")


_MACHO_MAGIC = {
    b"\xce\xfa\xed\xfe": ("little", 32),
    b"\xfe\xed\xfa\xce": ("big", 32),
    b"\xcf\xfa\xed\xfe": ("little", 64),
    b"\xfe\xed\xfa\xcf": ("big", 64),
}
_MACHO_CPU = {
    7: "x86", 0x01000007: "x86-64", 12: "arm",
    0x0100000C: "arm64", 0x01000012: "arm64_32",
    18: "ppc", 0x0200000C: "arm64_32",
}
_MACHO_FAT_SPECS = {
    b"\xca\xfe\xba\xbe": ("big", 20, 4),     # FAT_MAGIC
    b"\xbe\xba\xfe\xca": ("little", 20, 4),  # FAT_CIGAM
    b"\xca\xfe\xba\xbf": ("big", 32, 8),     # FAT_MAGIC_64
    b"\xbf\xba\xfe\xca": ("little", 32, 8),  # FAT_CIGAM_64
}


def _macho_unixthread_pc(raw, cmd_off, cmdsize, order, arch):
    """Extract thread-state entry PC from LC_UNIXTHREAD without trusting bounds."""
    if cmdsize < 16 or cmd_off + 16 > len(raw):
        return None
    flavor = _u(raw, cmd_off + 8, 4, order) or 0
    state_off = cmd_off + 16
    if arch == "x86-64" and flavor == 4 and state_off + 17 * 8 <= cmd_off + cmdsize:
        return _u(raw, state_off + 16 * 8, 8, order)
    if arch == "arm64" and flavor == 6 and state_off + 33 * 8 <= cmd_off + cmdsize:
        return _u(raw, state_off + 32 * 8, 8, order)
    if arch == "x86" and flavor == 1 and state_off + 11 * 4 <= cmd_off + cmdsize:
        return _u(raw, state_off + 10 * 4, 4, order)
    if arch == "arm" and flavor == 1 and state_off + 16 * 4 <= cmd_off + cmdsize:
        return _u(raw, state_off + 15 * 4, 4, order)
    return None


def _macho_add_addr(base_addr, offset_val):
    if base_addr is None or offset_val is None:
        return None
    val = int(base_addr) + int(offset_val)
    return val if 0 <= val <= _ADDR_MAX else None


def _macho_peek_entry(raw, need, ncmds, sizeofcmds, order, bits, arch):
    """Scan bounded Mach-O load commands for __TEXT vmaddr and LC_MAIN/LC_UNIXTHREAD."""
    cmd_off = need
    cmd_end = min(len(raw), need + sizeofcmds)
    text_vmaddr = None
    entryoff = None
    thread_pc = None
    for _ in range(min(ncmds, 4096)):
        if cmd_off + 8 > cmd_end:
            break
        cmd = _u(raw, cmd_off, 4, order) or 0
        cmdsize = _u(raw, cmd_off + 4, 4, order) or 0
        if cmdsize < 8 or cmd_off + cmdsize > cmd_end:
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = raw[cmd_off + 8:cmd_off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
            if segname == "__TEXT":
                text_vmaddr = _u(raw, cmd_off + 24, 8, order)
        elif cmd == 0x1 and cmdsize >= 56:  # LC_SEGMENT
            segname = raw[cmd_off + 8:cmd_off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
            if segname == "__TEXT":
                text_vmaddr = _u(raw, cmd_off + 24, 4, order)
        elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
            entryoff = _u(raw, cmd_off + 8, 8, order)
        elif cmd == 0x5 and thread_pc is None:  # LC_UNIXTHREAD
            thread_pc = _macho_unixthread_pc(raw, cmd_off, cmdsize, order, arch)
        cmd_off += cmdsize
    if entryoff is not None and text_vmaddr is not None:
        return _macho_add_addr(text_vmaddr, entryoff) or 0
    if thread_pc:
        return thread_pc if 0 <= thread_pc <= _ADDR_MAX else 0
    return 0


def _macho_preferred_slice_key(item):
    return (0 if item["cpu"] in (0x01000007, 0x0100000C) else 1, item["offset"])


def _normalize_macho_proc_hint(proc):
    key = str(proc or "").strip().lower()
    if not key:
        return ""
    if key in ("arm64", "aarch64", "arm:armv8-a", "arm:armv8a") or key.startswith("aarch64:"):
        return "arm64"
    if key in ("x86-64", "x86_64", "x64", "amd64") or "x86:le:64" in key:
        return "x86-64"
    if key in ("x86", "i386", "i686") or "x86:le:32" in key:
        return "x86"
    if key in ("arm", "armv7", "thumb") or key.startswith("arm:"):
        return "arm"
    if key in ("ppc64", "powerpc64") or "powerpc:be:64" in key or "powerpc:le:64" in key:
        return "ppc64"
    if key in ("ppc", "powerpc") or key.startswith("powerpc:"):
        return "ppc"
    return ""


def _parse_macho_header(raw, base=0, total_size=None):
    if len(raw) < 8:
        return None
    magic = bytes(raw[:4])
    if magic in _MACHO_FAT_SPECS:
        endian, record_size, width = _MACHO_FAT_SPECS[magic]
        nfat = _u(raw, 4, 4, endian) or 0
        table_size = 8 + nfat * record_size
        if not 0 < nfat <= 32:
            return {"format": "Mach-O universal", "valid": False, "reason": "fat 片段数量无效"}
        if table_size > 4096 or len(raw) < table_size:
            return {"format": "Mach-O universal", "valid": False,
                    "reason": "fat 架构记录表不完整"}
        limit = (int(total_size) if isinstance(total_size, int) and total_size >= len(raw)
                 else len(raw))
        slices = []
        for index in range(nfat):
            off = 8 + index * record_size
            cpu = _u(raw, off, 4, endian) or 0
            payload_off = _u(raw, off + 8, width, endian)
            payload_size = _u(raw, off + 8 + width, width, endian)
            if payload_off is None or payload_size is None or payload_size <= 0:
                return {"format": "Mach-O universal", "valid": False,
                        "reason": "fat 架构记录的载荷范围无效"}
            if payload_off > (1 << 63) or payload_size > (1 << 63) - payload_off:
                return {"format": "Mach-O universal", "valid": False,
                        "reason": "fat 架构记录的载荷范围溢出"}
            # A fat header is not valid merely because its table fits.  A
            # truncated upload could otherwise be reported as a usable native
            # container while every advertised slice lies past EOF.
            if payload_off + payload_size > limit:
                return {"format": "Mach-O universal", "valid": False,
                        "reason": "fat 架构载荷不完整或超出文件范围"}
            slices.append({
                "arch": _MACHO_CPU.get(cpu, f"cpu-{cpu:#x}"),
                "cpu": cpu,
                "offset": payload_off,
                "size": payload_size,
            })
        preferred = sorted(slices, key=_macho_preferred_slice_key)[0]
        out = {"format": "Mach-O universal", "valid": True, "reason": "",
               "universal": True, "arch": "universal", "bits": 0,
               "endianness": endian,
               "machine": None, "nfat_arch": nfat, "fat64": record_size == 32,
               "slices": slices, "selected_slice": preferred,
               "entry": 0, "runtime_entry": _safe_int(base)}
        if preferred["offset"] + 28 <= len(raw):
            slice_end = min(len(raw), preferred["offset"] + preferred["size"])
            sub = _parse_macho_header(raw[preferred["offset"]:slice_end], base=base,
                                      total_size=preferred["size"])
            if sub and sub.get("valid") and sub.get("format") in ("Mach-O32", "Mach-O64"):
                out.update(
                    arch=sub["arch"], bits=sub["bits"], machine=sub["machine"],
                    entry=sub["entry"], runtime_entry=sub["runtime_entry"],
                )
        return out
    spec = _MACHO_MAGIC.get(magic)
    if spec is None:
        return None
    order, bits = spec
    prefix = "<" if order == "little" else ">"
    need = 32 if bits == 64 else 28
    if len(raw) < need:
        return {"format": f"Mach-O{bits}", "valid": False, "reason": "Mach-O 头部不完整"}
    cpu = _u(raw, 4, 4, order) or 0
    ncmds = _u(raw, 16, 4, order) or 0
    sizeofcmds = _u(raw, 20, 4, order) or 0
    if cpu not in _MACHO_CPU:
        arch = f"cpu-{cpu:#x}"
    else:
        arch = _MACHO_CPU[cpu]
    valid = 0 < ncmds <= 4096 and sizeofcmds <= 64 * 1024 * 1024
    if valid and len(raw) < need + sizeofcmds:
        valid = False
    entry = (_macho_peek_entry(raw, need, ncmds, sizeofcmds, order, bits, arch)
             if valid else 0)
    base_val = _safe_int(base)
    return {"format": f"Mach-O{bits}", "valid": valid,
            "reason": "" if valid else "Mach-O load commands 不完整或越界",
            "arch": arch, "bits": bits, "endianness": "little" if prefix == "<" else "big",
            "machine": cpu, "ncmds": ncmds, "sizeofcmds": sizeofcmds,
            "entry": entry, "runtime_entry": (_macho_add_addr(entry, base_val) or base_val) if entry else base_val}


def _parse_macho_thin(raw, name, load_base, *, outer_sha="", outer_size=None):
    """Parse a bounded thin Mach-O 32/64 image into segments, sections, symbols, and entry."""
    if len(raw) < 8:
        return None
    spec = _MACHO_MAGIC.get(bytes(raw[:4]))
    if spec is None:
        return None
    order, bits = spec
    need = 32 if bits == 64 else 28
    base = _safe_int(load_base)
    if len(raw) < need:
        return {"format": f"Mach-O{bits}", "valid": False, "reason": "Mach-O 头部不完整",
                "name": _safe_text(name, 256), "arch": "unknown", "bits": bits,
                "endianness": order, "machine": None, "type": 0, "entry": None,
                "load_base": base, "segments": [], "symbols": [], "sections": [],
                "raw_size": outer_size if outer_size is not None else len(raw),
                "sha256": outer_sha or _sha(raw), "truncated": False,
                "diagnostics": ["Mach-O 头部不完整"]}
    cpu = _u(raw, 4, 4, order) or 0
    filetype = _u(raw, 12, 4, order) or 0
    ncmds = _u(raw, 16, 4, order) or 0
    sizeofcmds = _u(raw, 20, 4, order) or 0
    arch = _MACHO_CPU.get(cpu, f"cpu-{cpu:#x}")
    valid = 0 < ncmds <= 4096 and sizeofcmds <= 64 * 1024 * 1024 and len(raw) >= need + sizeofcmds
    diagnostics = []
    segments = []
    sections = []
    section_exec = []  # 1-based section index -> is executable code section
    symbols = []
    segment_budget = MAX_IMAGE_BYTES
    segment_budget_hit = False
    text_vmaddr = None
    entryoff = None
    thread_pc = None
    symtab_cmd = None

    if not valid:
        diagnostics.append("Mach-O load commands 不完整或越界")
    else:
        cmd_off = need
        cmd_end = min(len(raw), need + sizeofcmds)
        for _ in range(min(ncmds, 4096)):
            if cmd_off + 8 > cmd_end:
                diagnostics.append("Mach-O load command 表提前结束")
                break
            cmd = _u(raw, cmd_off, 4, order) or 0
            cmdsize = _u(raw, cmd_off + 4, 4, order) or 0
            if cmdsize < 8 or cmd_off + cmdsize > cmd_end:
                diagnostics.append("Mach-O load command 长度越界")
                break
            if cmd in (0x1, 0x19):  # LC_SEGMENT / LC_SEGMENT_64
                is64 = cmd == 0x19
                hdr_len = 72 if is64 else 56
                sect_len = 80 if is64 else 68
                if cmdsize >= hdr_len:
                    segname = raw[cmd_off + 8:cmd_off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
                    if is64:
                        vmaddr = _u(raw, cmd_off + 24, 8, order) or 0
                        vmsize = _u(raw, cmd_off + 32, 8, order) or 0
                        fileoff = _u(raw, cmd_off + 40, 8, order) or 0
                        filesize = _u(raw, cmd_off + 48, 8, order) or 0
                        initprot = _u(raw, cmd_off + 60, 4, order) or 0
                        nsects = _u(raw, cmd_off + 64, 4, order) or 0
                    else:
                        vmaddr = _u(raw, cmd_off + 24, 4, order) or 0
                        vmsize = _u(raw, cmd_off + 28, 4, order) or 0
                        fileoff = _u(raw, cmd_off + 32, 4, order) or 0
                        filesize = _u(raw, cmd_off + 36, 4, order) or 0
                        initprot = _u(raw, cmd_off + 44, 4, order) or 0
                        nsects = _u(raw, cmd_off + 48, 4, order) or 0
                    if segname == "__TEXT" and text_vmaddr is None:
                        text_vmaddr = vmaddr
                    seg_exec = bool(initprot & 4)
                    seg_flags = (1 if seg_exec else 0) | (2 if (initprot & 2) else 0)
                    if filesize > 0 and len(segments) < MAX_SEGMENTS:
                        if segment_budget <= 0:
                            segment_budget_hit = True
                        else:
                            if filesize > segment_budget:
                                segment_budget_hit = True
                            part = _slice(raw, fileoff, min(filesize, segment_budget))
                            if part:
                                segment_budget -= len(part)
                                segments.append(_segment(
                                    vmaddr + base, part, fileoff, seg_flags,
                                    min(vmsize, MAX_IMAGE_BYTES), segname or f"SEG_{len(segments)}",
                                ))
                    # Parse section headers inside this segment.
                    sect_off = cmd_off + hdr_len
                    max_sects = min(nsects, (cmdsize - hdr_len) // sect_len, MAX_SECTIONS)
                    for _si in range(max_sects):
                        if len(section_exec) >= MAX_SECTIONS:
                            break
                        sname = raw[sect_off:sect_off + 16].split(b"\0", 1)[0].decode("ascii", "replace")
                        if is64:
                            saddr = _u(raw, sect_off + 32, 8, order) or 0
                            ssize = _u(raw, sect_off + 40, 8, order) or 0
                            soff = _u(raw, sect_off + 48, 4, order) or 0
                            sflags = _u(raw, sect_off + 64, 4, order) or 0
                        else:
                            saddr = _u(raw, sect_off + 32, 4, order) or 0
                            ssize = _u(raw, sect_off + 36, 4, order) or 0
                            soff = _u(raw, sect_off + 40, 4, order) or 0
                            sflags = _u(raw, sect_off + 56, 4, order) or 0
                        is_code_sect = bool(seg_exec or (sflags & 0x80000400))
                        section_exec.append(is_code_sect)
                        if len(sections) < MAX_SECTIONS:
                            sections.append({
                                "name": _safe_text(f"{segname},{sname}" if segname else sname, 96),
                                "address": _macho_add_addr(saddr, base) or 0,
                                "offset": soff,
                                "size": min(ssize, MAX_IMAGE_BYTES),
                                "flags": sflags,
                            })
                        sect_off += sect_len
            elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
                entryoff = _u(raw, cmd_off + 8, 8, order)
            elif cmd == 0x5 and thread_pc is None:  # LC_UNIXTHREAD
                thread_pc = _macho_unixthread_pc(raw, cmd_off, cmdsize, order, arch)
            elif cmd == 0x2 and cmdsize >= 24 and symtab_cmd is None:  # LC_SYMTAB
                symtab_cmd = (
                    _u(raw, cmd_off + 8, 4, order) or 0,   # symoff
                    _u(raw, cmd_off + 12, 4, order) or 0,  # nsyms
                    _u(raw, cmd_off + 16, 4, order) or 0,  # stroff
                    _u(raw, cmd_off + 20, 4, order) or 0,  # strsize
                )
            cmd_off += cmdsize

    # Parse LC_SYMTAB symbols within strict memory and count bounds.
    if symtab_cmd is not None:
        symoff, nsyms, stroff, strsize = symtab_cmd
        if stroff and strsize:
            capped_str = min(strsize, MAX_SECTION_DATA_BYTES)
            strtab = _slice(raw, stroff, capped_str)
            if strsize > capped_str:
                segment_budget_hit = True
                diagnostics.append("Mach-O 符号字符串表超出分析预算，已截断")
            entsize = 16 if bits == 64 else 12
            max_syms = min(nsyms, MAX_SYMBOLS)
            for idx in range(max_syms):
                off = symoff + idx * entsize
                if off + entsize > len(raw):
                    break
                n_strx = _u(raw, off, 4, order) or 0
                n_type = raw[off + 4]
                n_sect = raw[off + 5]
                n_value = (_u(raw, off + 8, 8, order) if bits == 64 else _u(raw, off + 8, 4, order)) or 0
                if (n_type & 0xE0) != 0:  # STAB debug entry
                    continue
                if (n_type & 0x0E) != 0x0E or n_sect == 0 or not n_value:  # require N_SECT defined
                    continue
                if not n_strx or n_strx >= len(strtab):
                    continue
                end = strtab.find(b"\0", n_strx, min(len(strtab), n_strx + 256))
                sym_name = strtab[n_strx:end if end >= 0 else len(strtab)].decode("utf-8", "replace")
                if not sym_name:
                    continue
                sym_addr = _macho_add_addr(n_value, base)
                if sym_addr is None:
                    continue
                is_fn = 0 < n_sect <= len(section_exec) and section_exec[n_sect - 1]
                symbols.append({
                    "name": _safe_text(sym_name, 256),
                    "address": sym_addr,
                    "size": 0,
                    "type": "function" if is_fn else "data",
                    "defined": True,
                })
                if len(symbols) >= MAX_SYMBOLS:
                    diagnostics.append("符号数量达到上限")
                    break

    entry = None
    if entryoff is not None:
        if text_vmaddr is not None:
            entry = _macho_add_addr(_macho_add_addr(text_vmaddr, entryoff), base)
        else:
            for seg in segments:
                fo = seg.get("file_offset", 0)
                if seg.get("executable") and fo <= entryoff < fo + seg.get("size", 0):
                    entry = _macho_add_addr(seg["vaddr"], entryoff - fo)
                    break
    elif thread_pc:
        entry = _macho_add_addr(thread_pc, base)

    if valid and not segments:
        diagnostics.append("没有可用的 Mach-O 可加载段")
    if segment_budget_hit:
        diagnostics.append("Mach-O 段总大小达到分析预算，后续段已截断")
    return {
        "format": f"Mach-O{bits}", "valid": valid,
        "reason": "" if valid else "Mach-O load commands 不完整或越界",
        "name": _safe_text(name, 256),
        "arch": arch, "bits": bits, "endianness": order,
        "machine": cpu, "type": filetype, "ncmds": ncmds, "sizeofcmds": sizeofcmds,
        "entry": entry, "runtime_entry": entry if entry is not None else base,
        "load_base": base, "segments": segments, "symbols": symbols,
        "sections": sections,
        "raw_size": outer_size if outer_size is not None else len(raw),
        "sha256": outer_sha or _sha(raw),
        "truncated": segment_budget_hit, "diagnostics": diagnostics,
    }


def _parse_macho(raw, name, load_base):
    """Parse thin or fat/universal Mach-O images with strict bounds."""
    if len(raw) < 8:
        return None
    magic = bytes(raw[:4])
    if magic in _MACHO_MAGIC:
        return _parse_macho_thin(raw, name, load_base)
    if magic not in _MACHO_FAT_SPECS:
        return None
    header = _parse_macho_header(raw, base=load_base)
    outer_sha = _sha(raw)
    if not header or not header.get("valid"):
        out = dict(header or {"format": "Mach-O universal", "valid": False})
        out.update(name=_safe_text(name, 256), load_base=_safe_int(load_base),
                   segments=[], symbols=[], sections=[], raw_size=len(raw),
                   sha256=outer_sha, truncated=False,
                   diagnostics=[out.get("reason") or "Mach-O universal 头无效"])
        return out
    endian, record_size, width = _MACHO_FAT_SPECS[magic]
    nfat = _u(raw, 4, 4, endian) or 0
    slices = []
    for index in range(min(nfat, 32)):
        off = 8 + index * record_size
        cpu = _u(raw, off, 4, endian) or 0
        payload_off = _u(raw, off + 8, width, endian) or 0
        payload_size = _u(raw, off + 8 + width, width, endian) or 0
        if payload_size > 0 and payload_off + payload_size <= len(raw):
            slices.append((cpu, payload_off, payload_size))
    # Prefer native 64-bit slices when multiple architectures are present.
    preferred = sorted(
        slices,
        key=lambda item: (0 if item[0] in (0x01000007, 0x0100000C) else 1, item[1]),
    )
    for _cpu, payload_off, payload_size in preferred:
        sub = _parse_macho_thin(
            raw[payload_off:payload_off + payload_size],
            name, load_base, outer_sha=outer_sha, outer_size=len(raw),
        )
        if sub and sub.get("valid"):
            sub["universal"] = True
            sub["nfat_arch"] = nfat
            sub.setdefault("diagnostics", []).append(
                f"Mach-O universal 共 {nfat} 个切片，原生分析当前展开 {sub.get('arch')} 切片"
            )
            return sub
    out = dict(header)
    out.update(name=_safe_text(name, 256), load_base=_safe_int(load_base),
               segments=[], symbols=[], sections=[], raw_size=len(raw),
               sha256=outer_sha, truncated=False,
               diagnostics=["Mach-O universal 未找到可解析的切片"])
    return out


def _parse_zboot_header(raw, base=0):
    """Recognize Linux EFI zImage/LoongArch zboot before the embedded PE stub."""
    if len(raw) < 8 or bytes(raw[:8]) != b"MZ\x00\x00zimg":
        return None
    machine = (_u(raw, 0x44, 2, "little") or 0) if len(raw) >= 0x46 else 0
    arch = _pe_arch(machine)
    if arch == "unknown":
        arch = "loongarch64" if machine == 0x6264 else "unknown"
    gzip_offset = bytes(raw).find(b"\x1f\x8b\x08", 0x40)
    return {"format": "Linux Image", "valid": True, "reason": "",
            "arch": arch, "bits": 64, "endianness": "little", "machine": machine,
            "type": "kernel", "entry": 0, "runtime_entry": _safe_int(base),
            "efi_stub": True, "zboot": True,
            "compressed_offset": gzip_offset if gzip_offset >= 0 else None}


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
    segment_budget = MAX_IMAGE_BYTES
    segment_budget_hit = False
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
        if segment_budget <= 0:
            segment_budget_hit = True
            break
        if p_filesz > segment_budget:
            segment_budget_hit = True
        part = _slice(raw, p_offset, min(p_filesz, segment_budget))
        if not part:
            continue
        segment_budget -= len(part)
        segments.append(_segment(p_vaddr + base, part, p_offset, p_flags,
                                 min(p_memsz, MAX_IMAGE_BYTES), f"LOAD_{index}"))

    image = {
        "format": "ELF", "valid": True, "name": _safe_text(name, 256),
        "arch": cfg_core.elf_arch(machine, bits, order, entry) or "unknown", "bits": bits,
        "endianness": order, "machine": machine, "type": etype,
        "entry": entry + base if entry else None, "load_base": base,
        "segments": segments, "symbols": [], "sections": [],
        "raw_size": len(raw), "sha256": _sha(raw),
        "truncated": segment_budget_hit, "diagnostics": [],
    }
    if not segments:
        image["diagnostics"].append("没有可用的 PT_LOAD 段")
    if segment_budget_hit:
        image["diagnostics"].append("PT_LOAD 总大小达到分析预算，后续段已截断")
    image.update(elf_metadata(raw))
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
    section_data_budget = MAX_SECTION_DATA_BYTES
    if 0 <= shstrndx < len(sections):
        table_size = min(sections[shstrndx]["size"], section_data_budget)
        table = _slice(raw, sections[shstrndx]["offset"], table_size)
        section_data_budget -= len(table)
        if sections[shstrndx]["size"] > table_size:
            image["truncated"] = True
            image["diagnostics"].append("节名称表超出分析预算，已截断")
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
    strtab_cache = {}
    for sec in sections:
        if sec.get("kind") not in (2, 11):  # SHT_SYMTAB / SHT_DYNSYM
            continue
        link = sec.get("link", -1)
        if link < 0 or link >= len(sections):
            continue
        if link in strtab_cache:
            strtab = strtab_cache[link]
        else:
            if section_data_budget <= 0:
                image["truncated"] = True
                image["diagnostics"].append("节字符串表达到分析预算")
                break
            table_size = min(sections[link]["size"], section_data_budget)
            strtab = _slice(raw, sections[link]["offset"], table_size)
            section_data_budget -= len(strtab)
            if sections[link]["size"] > table_size:
                image["truncated"] = True
                image["diagnostics"].append("符号字符串表超出分析预算，已截断")
            strtab_cache[link] = strtab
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


def _pe_rva_read(image, rva, size):
    """Read a bounded PE RVA from already materialised load segments."""
    try:
        rva = int(rva)
        size = max(0, int(size))
    except (TypeError, ValueError, OverflowError):
        return b""
    if rva < 0 or size <= 0:
        return b""
    target = int(image.get("image_base") or 0) + int(image.get("load_base") or 0) + rva
    for segment in image.get("segments") or ():
        start = int(segment.get("vaddr") or 0)
        data = segment.get("data") or b""
        if start <= target < start + len(data):
            offset = target - start
            return data[offset:offset + size]
    return b""


def _parse_pe_exports(image, raw, opt, bits):
    """Index PE export names without following forwarders or executing code."""
    directory_offset = 96 if bits == 32 else 112
    if opt + directory_offset + 8 > len(raw):
        return
    export_rva = _u(raw, opt + directory_offset, 4, "little") or 0
    export_size = _u(raw, opt + directory_offset + 4, 4, "little") or 0
    if not export_rva or export_size < 40:
        return
    directory = _pe_rva_read(image, export_rva, 40)
    if len(directory) < 40:
        return
    fields = [int.from_bytes(directory[offset:offset + 4], "little")
              for offset in (12, 16, 20, 24, 28, 32, 36)]
    name_rva, ordinal_base, function_count, name_count, functions_rva, names_rva, ordinals_rva = fields
    name_count = min(name_count, function_count, MAX_EXPORTS)
    if not name_count or not functions_rva or not names_rva or not ordinals_rva:
        return
    functions = _pe_rva_read(image, functions_rva, min(function_count, MAX_EXPORTS) * 4)
    names = _pe_rva_read(image, names_rva, name_count * 4)
    ordinals = _pe_rva_read(image, ordinals_rva, name_count * 2)
    if len(functions) < 4 or len(names) < 4 or len(ordinals) < 2:
        return
    for index in range(name_count):
        name_off = index * 4
        ordinal_off = index * 2
        if name_off + 4 > len(names) or ordinal_off + 2 > len(ordinals):
            break
        symbol_name_rva = int.from_bytes(names[name_off:name_off + 4], "little")
        ordinal = int.from_bytes(ordinals[ordinal_off:ordinal_off + 2], "little")
        function_index = ordinal
        function_off = function_index * 4
        if function_off + 4 > len(functions):
            continue
        function_rva = int.from_bytes(functions[function_off:function_off + 4], "little")
        if not function_rva:
            continue
        raw_name = _pe_rva_read(image, symbol_name_rva, 256).split(b"\0", 1)[0]
        symbol_name = raw_name.decode("utf-8", "replace")
        if not symbol_name:
            continue
        # Forwarders point back into the export directory and are names of
        # other DLLs, not local code addresses. Keep them as diagnostic data
        # only by excluding them from the function seed table.
        if export_rva <= function_rva < export_rva + export_size:
            continue
        address = int(image.get("image_base") or 0) + int(image.get("load_base") or 0) + function_rva
        image.setdefault("symbols", []).append({
            "name": _safe_text(symbol_name, 256), "address": address,
            "size": 0, "type": "function", "defined": True,
            "ordinal": int(ordinal_base) + function_index,
        })
        if len(image["symbols"]) >= MAX_SYMBOLS:
            image.setdefault("diagnostics", []).append("导出符号数量达到上限")
            return


def _parse_pe(raw, name, load_base, *, header_only=False):
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        return None
    pe_off = _u(raw, 0x3C, 4, "little") or 0
    if pe_off > len(raw) - 24 or raw[pe_off:pe_off + 4] != b"PE\0\0":
        return {"format": "PE", "valid": False, "reason": "PE 头部无效"} if header_only else None
    machine = _u(raw, pe_off + 4, 2, "little") or 0
    sec_count = min(_u(raw, pe_off + 6, 2, "little") or 0, MAX_SEGMENTS)
    opt_size = _u(raw, pe_off + 20, 2, "little") or 0
    opt = pe_off + 24
    if opt_size < 32 or opt + 32 > len(raw):
        return {"format": "PE", "valid": False, "reason": "PE 可选头不完整"} if header_only else None
    magic = _u(raw, opt, 2, "little") or 0
    bits = 32 if magic == 0x10B else 64 if magic == 0x20B else 0
    if not bits:
        return {"format": "PE", "valid": False, "reason": "PE 可选头类型未知"} if header_only else None
    entry_rva = _u(raw, opt + 16, 4, "little") or 0
    image_base = _u(raw, opt + (28 if bits == 32 else 24), 4 if bits == 32 else 8, "little") or 0
    base = _safe_int(load_base)
    if header_only:
        entry = image_base + entry_rva
        if not 0 <= entry + base < (1 << 64) or entry >= (1 << bits):
            return {"format": "PE", "valid": False, "reason": "PE 入口地址溢出"}
        return {"format": "PE", "valid": True, "reason": "", "machine": machine,
                "arch": _pe_arch(machine), "bits": bits, "endianness": "little",
                "entry": entry, "runtime_entry": entry + base, **pe_metadata(raw, opt, bits)}
    section_table = opt + opt_size
    segments = []
    segment_budget = MAX_IMAGE_BYTES
    segment_budget_hit = False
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
        if segment_budget <= 0:
            segment_budget_hit = True
            break
        if raw_size > segment_budget:
            segment_budget_hit = True
        part = _slice(raw, raw_off, min(raw_size, segment_budget))
        if not part:
            continue
        segment_budget -= len(part)
        flags = (1 if characteristics & 0x20000000 else 0) | (2 if characteristics & 0x80000000 else 0)
        segments.append(_segment(image_base + base + virtual_addr, part, raw_off, flags,
                                 max(virtual_size, len(part)), sec_name))
    image = {"format": "PE", "valid": True, "name": _safe_text(name, 256),
            "arch": _pe_arch(machine), "bits": bits, "endianness": "little",
            "machine": machine, "type": "PE", "entry": image_base + base + entry_rva,
            "load_base": base, "image_base": image_base, "segments": segments,
            "symbols": [], "sections": [{"name": s["name"], "address": s["vaddr"],
                                           "offset": s["file_offset"], "size": s["size"],
                                           "flags": s["flags"]} for s in segments],
            "raw_size": len(raw), "sha256": _sha(raw), "truncated": segment_budget_hit,
            "diagnostics": [] if segments else ["没有可用的 PE 节"]}
    if segment_budget_hit:
        image["diagnostics"].append("PE 节总大小达到分析预算，后续节已截断")
    image.update(pe_metadata(raw, opt, bits))
    _parse_pe_exports(image, raw, opt, bits)
    return image


def native_header(raw, *, base=0, max_bytes=65536, total_size=None):
    """Read only fixed ELF/PE/Mach-O fields within the supplied prefix budget."""
    cap = _safe_int(max_bytes, 65536, 0, MAX_IMAGE_BYTES)
    result = cfg_core.discover_entry_points(raw, base=base, max_bytes=cap)
    if isinstance(raw, (bytes, bytearray, memoryview)):
        prefix = bytes(memoryview(raw)[:cap])
        java = java_header(prefix)
        if java:
            result.update(java)
            return result
        zboot = _parse_zboot_header(prefix, base=base)
        macho = _parse_macho_header(prefix, base=base, total_size=total_size)
        if zboot:
            result.update(zboot)
        elif macho:
            result.update(macho)
        elif cfg_core.is_arm64_image(prefix):
            result.update(format="Linux Image", arch="arm64", bits=64, valid=True,
                          reason="", entry=0, runtime_entry=_safe_int(base),
                          endianness="big" if prefix[24] & 1 else "little",
                          efi_stub=prefix.startswith(b"MZ"))
        elif prefix[:2] == b"MZ":
            result.update(_parse_pe(prefix, "", base, header_only=True)
                          or {"format": "PE", "valid": False, "reason": "PE 头部不完整"})
        elif result.get("format") == "ELF" and result.get("valid"):
            result.update(elf_metadata(prefix))
    return result


def native_header_path(path, *, base=0, max_bytes=65536):
    """Read bounded header metadata from a local file without full-file reads.

    Passes the actual file length to universal Mach-O bounds checks and seeks
    into bounded PE resource tables or the preferred Mach-O thin slice
    header when it starts past the initial prefix window.
    """
    cap = _safe_int(max_bytes, 65536, 64, MAX_IMAGE_BYTES)
    file_size = os.path.getsize(path)
    with open(path, "rb") as fh:
        raw = fh.read(cap + 1)
        result = native_header(raw, base=base, max_bytes=cap, total_size=file_size)
        if result.get("format") == "PE" and result.get("valid") and cap >= 65536:
            result.update(pe_metadata(raw, _u(raw, 60, 4, "little") + 24, result["bits"], fh))
        elif result.get("format") == "ELF" and result.get("valid") and cap >= 65536:
            result.update(elf_metadata(raw, fh))
        if result.get("format") == "Mach-O universal" and result.get("valid"):
            sel = result.get("selected_slice")
            if isinstance(sel, dict) and result.get("arch") == "universal":
                s_off = sel.get("offset", 0)
                s_size = sel.get("size", 0)
                if 0 <= s_off < file_size and s_size >= 28:
                    fh.seek(s_off)
                    slice_head = fh.read(min(s_size, cap))
                    sub = _parse_macho_header(slice_head, base=base, total_size=s_size)
                    if sub and sub.get("valid") and sub.get("format") in ("Mach-O32", "Mach-O64"):
                        result.update(
                            arch=sub["arch"], bits=sub["bits"], machine=sub["machine"],
                            entry=sub["entry"], runtime_entry=sub["runtime_entry"],
                        )
    return result


def select_macho_fat_slice(path, proc=""):
    """Inspect a local file and select a bounded thin slice if it is a Universal Mach-O.

    Returns ``None`` for non-fat files (including Java ``.class`` files that
    share the ``0xCAFEBABE`` magic with ``nfat > 32``).  Raises ``RuntimeError``
    if a Universal Mach-O header has truncated or invalid slice entries.
    """
    try:
        file_size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None
    if len(head) < 8 or bytes(head[:4]) not in _MACHO_FAT_SPECS:
        return None
    endian, _record_size, _width = _MACHO_FAT_SPECS[bytes(head[:4])]
    nfat = _u(head, 4, 4, endian) or 0
    if not 0 < nfat <= 32:
        # Java class files begin with 0xCAFEBABE followed by minor/major versions
        # (typically >= 45), so nfat > 32 is not a Fat Mach-O container.
        return None
    hdr = _parse_macho_header(head, base=0, total_size=file_size)
    if not hdr or not hdr.get("valid"):
        raise RuntimeError((hdr or {}).get("reason") or "Mach-O universal 头无效")
    valid_slices = []
    try:
        with open(path, "rb") as fh:
            for item in hdr.get("slices") or ():
                off, size = item["offset"], item["size"]
                if size < 28 or off + size > file_size:
                    continue
                fh.seek(off)
                smagic = fh.read(4)
                if smagic in _MACHO_MAGIC:
                    valid_slices.append(dict(item))
    except OSError as exc:
        raise RuntimeError(f"读取 Mach-O universal 切片失败: {exc}") from exc
    if not valid_slices:
        raise RuntimeError("Mach-O universal 未找到有效的薄切片（thin Mach-O）")
    want_arch = _normalize_macho_proc_hint(proc)
    matched = [s for s in valid_slices if want_arch and s["arch"] == want_arch]
    if matched:
        chosen = sorted(matched, key=_macho_preferred_slice_key)[0]
        matched_proc = True
    else:
        chosen = sorted(valid_slices, key=_macho_preferred_slice_key)[0]
        matched_proc = False
    return {
        "offset": chosen["offset"],
        "size": chosen["size"],
        "arch": chosen["arch"],
        "cpu": chosen["cpu"],
        "nfat_arch": hdr["nfat_arch"],
        "slices": valid_slices,
        "matched_proc": matched_proc,
    }


def load_image(data, *, name="blob", arch="", base=0, entry=None):
    """Parse bounded bytes into a JSON-safe native image record."""
    raw, truncated = _bounded_bytes(data)
    zboot = _parse_zboot_header(raw, base=base)
    if zboot:
        comp_off = zboot.get("compressed_offset")
        diag = (f"Linux EFI zImage 压缩内核外壳，载荷偏移 0x{comp_off:x}；可先用固件提取解压载荷"
                if isinstance(comp_off, int) else "Linux EFI zImage 外壳，未在当前窗口定位压缩载荷")
        zboot.update(
            name=_safe_text(name, 256), load_base=_safe_int(base),
            segments=[], symbols=[], sections=[], raw_size=len(raw),
            sha256=_sha(raw), truncated=False, diagnostics=[diag],
        )
    java = java_header(raw)
    if java:
        return dict(java, name=_safe_text(name, 256), type="bytecode", segments=[], symbols=[],
                    sections=[], load_base=0, raw_size=len(raw), sha256=_sha(raw), truncated=truncated,
                    diagnostics=["JVM 字节码，原生指令分析不适用"])
    macho = None if zboot else _parse_macho(raw, name, base)
    kernel = bool(zboot or cfg_core.is_arm64_image(raw))
    image = zboot or macho or (None if kernel else (_parse_elf(raw, name, base) or _parse_pe(raw, name, base)))
    if image is None:
        base_value = _safe_int(base)
        if _is_thumb_arch(arch):
            base_value &= ~1
        image = {"format": "raw", "valid": bool(raw), "name": _safe_text(name, 256),
                 "arch": _safe_text(arch, 40) or "unknown", "bits": 0,
                 "endianness": "little", "machine": None, "type": "raw",
                 "entry": base_value, "load_base": base_value,
                 "segments": [_segment(base_value, raw, 0, 1, len(raw), "RAW")] if raw else [],
                 "symbols": [], "sections": [], "raw_size": len(raw),
                 "sha256": _sha(raw), "truncated": False, "diagnostics": []}
        if kernel:
            image.update(format="Linux Image", arch="arm64", bits=64, type="kernel",
                         endianness="big" if raw[24] & 1 else "little", efi_stub=raw.startswith(b"MZ"))
        else:
            image["diagnostics"].append("原始镜像没有容器头，架构来自调用方")
    if arch and image.get("format") not in ("ELF", "PE", "Mach-O32", "Mach-O64"):
        image["arch"] = _safe_text(arch, 40)
    if _is_thumb_arch(image.get("arch")) and image.get("entry") is not None:
        image["entry"] = _normalise_code_address(image.get("entry"), image.get("arch"))
    if entry not in (None, ""):
        parsed = _normalise_code_address(entry, image.get("arch"))
        if parsed is not None:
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


def _evidence_source(image):
    """Use content identity for evidence IDs so moving a sample is harmless."""
    digest = _safe_text(image.get("sha256"), 64).lower()
    if re.fullmatch(r"[0-9a-f]{64}", digest):
        suffix = ":partial" if image.get("truncated") else ""
        return f"sha256:{digest}{suffix}"
    return _safe_text(image.get("name"), 256)


def _strings(image, source=None):
    source = _safe_text(source, 256) or _evidence_source(image)
    rows = []
    scan_budget = MAX_IMAGE_BYTES
    for segment in image.get("segments") or ():
        if scan_budget <= 0:
            break
        data = segment.get("data") or b""
        data = data[:scan_budget]
        scan_budget -= len(data)
        for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
            if len(rows) >= MAX_STRINGS:
                return rows
            value = match.group(0)[:MAX_STRING_LEN].decode("ascii", "replace")
            address = segment["vaddr"] + match.start()
            rows.append({"evidence_id": reverse_core.stable_function_id(source, address, "string"),
                         "address": address, "text": value, "segment": segment.get("name", "")})
    rows.sort(key=lambda row: (row["address"], row["text"]))
    return rows


def _symbol_functions(image):
    rows = []
    seen = set()
    symbols = [symbol for symbol in (image.get("symbols") or ()) if isinstance(symbol, dict)]
    symbols.sort(key=lambda symbol: (
        _normalise_code_address(symbol.get("address"), image.get("arch")) is None,
        _normalise_code_address(symbol.get("address"), image.get("arch")) or 0,
        _safe_text(symbol.get("name"), 256).casefold()))
    for symbol in symbols:
        if symbol.get("type") != "function":
            continue
        address = reverse_core.parse_address(symbol.get("address"))
        address = _normalise_code_address(address, image.get("arch"))
        if address is None or address in seen or _segment_for(image, address, True) is None:
            continue
        seen.add(address)
        rows.append({"address": address, "name": _safe_text(symbol.get("name"), 256) or f"sub_{address:x}",
                     "size": _safe_int(symbol.get("size"), 0), "source": "symbol"})
    return rows


def _function_window(image, address, limit=None):
    address = _normalise_code_address(address, image.get("arch"))
    if address is None:
        return b""
    segment = _segment_for(image, address, True)
    if segment is None:
        return b""
    offset = address - segment["vaddr"]
    cap = MAX_FUNCTION_BYTES
    try:
        requested = int(limit)
        if requested > 0:
            cap = min(cap, requested)
    except (TypeError, ValueError, OverflowError):
        pass
    return (segment.get("data") or b"")[offset:offset + cap]


def _function_limit(seed, address, known_starts):
    """Choose the safest bounded window from symbol size and next symbol."""
    try:
        size = int(seed.get("size") or 0)
    except (TypeError, ValueError, OverflowError):
        size = 0
    limits = [size] if size > 0 else []
    # Providers do not guarantee symbol order.  Taking the minimum greater
    # start avoids decoding through an adjacent function even when a caller
    # supplies an unsorted or incrementally discovered set of addresses.
    following = [start for start in known_starts
                 if isinstance(start, int) and start > address]
    if following:
        limits.append(min(following) - address)
    return min(limits) if limits else None


def _index_pointer_xrefs(image, strings):
    targets = {row["address"]: row for row in strings[:512]}
    # Limit the total scan budget across all executable segments. A malformed
    # ELF can advertise many overlapping PT_LOAD segments, each individually
    # below ``MAX_XREF_SCAN_BYTES``. Applying the cap per segment would turn a
    # 16 MiB input into hundreds of MiB of pointer-walk work.
    remaining = MAX_XREF_SCAN_BYTES
    for segment in image.get("segments") or ():
        if remaining <= 0:
            break
        if not segment.get("executable"):
            continue
        data = segment.get("data") or b""
        scan = data[:remaining]
        remaining -= len(scan)
        # Include every offset where the smallest supported pointer width can
        # fit. The previous ``len(scan) - 7`` bound skipped trailing 32-bit
        # references whenever a scan ended with fewer than eight bytes.
        order = "big" if _safe_text(image.get("endianness"), 12).casefold() in {"big", "be", "msb"} else "little"
        bits = _safe_int_value(image.get("bits"), 0, minimum=0, maximum=128) or 0
        widths = (8,) if bits >= 64 else (4,) if bits == 32 else (8, 4)
        for offset in range(max(0, len(scan) - 3)):
            address = segment["vaddr"] + offset
            hit = None
            for width in widths:
                if offset + width > len(scan):
                    continue
                value = int.from_bytes(scan[offset:offset + width], order, signed=False)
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
        text = _safe_text(string_row.get("text"), MAX_STRING_LEN)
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


def _startup_candidates(image):
    """SysV startup passes main in RDI, including musl's _start_c trampoline."""
    entry = image.get("entry")
    if image.get("arch") != "x86-64" or image.get("format") != "ELF" or entry is None:
        return
    decoder, _ = cfg_core._decoder("x86-64")
    if not decoder:
        return
    start = entry
    for depth in range(2):
        raw = _function_window(image, start, 128)
        candidate = None
        for ins in decoder.disasm(raw, start, count=24):
            b = bytes(ins.bytes)
            if ins.mnemonic in ("call", "jmp"):
                if candidate is not None and candidate != entry and _segment_for(image, candidate, True):
                    yield candidate, "startup_argument"
                    return
                target = cfg_core._immediate_target(ins)
                if target is not None and target != entry and start == entry and _segment_for(image, target, True):
                    start = target
                    break
                return
            if ins.mnemonic.startswith(("ret", "j")):
                return
            if ins.op_str.split(",")[0] in ("rdi", "edi", "di", "dil"):
                candidate = _rdi_value(b, ins.address)
        else:
            return


def _rdi_value(b, address):
    if b.startswith(b"\xbf") and len(b) == 5:
        return int.from_bytes(b[1:], "little")
    if b.startswith(b"\x48\xc7\xc7") and len(b) == 7:
        return int.from_bytes(b[3:], "little", signed=True)
    if b.startswith(b"\x48\x8d\x3d") and len(b) == 7:
        return address+7+int.from_bytes(b[3:], "little", signed=True)


def _fallback_candidates(image):
    """Bounded secondary seeds for stripped images. Never treat them as symbols."""
    arch = image.get("arch", "")
    if image.get("format") != "ELF" or not (arch == "x86-64" or arch.startswith("mips")):
        return
    budget = MAX_XREF_SCAN_BYTES
    for seg in image.get("segments", []):
        if not seg.get("executable") or budget <= 0:
            continue
        raw = seg["data"][:budget]
        budget -= len(raw)
        base = seg["vaddr"]
        if arch == "x86-64":
            counts = {}
            for m in itertools.islice(re.finditer(b"\xe8", raw), 65536):
                i = m.start()
                if i+5 > len(raw):
                    break
                dst = i+5+struct.unpack_from("<i", raw, i+1)[0]
                if 0 <= dst < len(raw) and raw[dst] not in (0, 0xcc, 0xff):
                    counts[dst] = counts.get(dst, 0)+1
            for dst, n in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])):
                if n < 2:
                    break
                yield base+dst, "repeated_call_candidate"
        else:
            # addiu/daddiu sp,sp,-frame followed by sw/sd ra,offset(sp).
            order = "<I" if image["endianness"] == "little" else ">I"
            for i in range(0, len(raw)-4, 4):
                op = struct.unpack_from(order, raw, i)[0]
                if op >> 16 not in (0x27bd, 0x67bd) or not op & 0x8000 or op & 7:
                    continue
                frame = 65536-(op & 65535)
                for j in range(i+4, min(i+40, len(raw)-3), 4):
                    store = struct.unpack_from(order, raw, j)[0]
                    if store >> 16 in (0xafbf, 0xffbf) and (store & 65535) < frame:
                        yield base+i, "frame_candidate"
                        break


def analyze_image(data, *, name="blob", arch="", base=0, entry=None,
                  max_functions=MAX_FUNCTIONS, source_truncated=False):
    """Load and analyze a local image with bounded call-target discovery."""
    image = load_image(data, name=name, arch=arch, base=base, entry=entry)
    if source_truncated:
        image["truncated"] = True
    evidence_source = _evidence_source(image)
    strings = _strings(image, evidence_source)
    _index_pointer_xrefs(image, strings)
    hardware_hints = _hardware_hints(strings, evidence_source)
    if image.get("format") == "ELF" and image.get("type") == 1:
        # Relocatable objects have no runtime mapping. Keep file offsets out
        # of pointer and instruction analysis while surfacing .modinfo and
        # bounded .rodata strings for kernel modules and object files.
        modinfo = {}
        ro_budget = 1024 * 1024
        ro_added = 0
        for section in image["sections"]:
            sec_name = section.get("name") or ""
            if section.get("type") != 1:
                continue
            start, size = section["offset"], section["size"]
            if sec_name == ".modinfo":
                if size > 1024 * 1024 or start + size > len(data):
                    image["diagnostics"].append(".modinfo 超出文件或读取预算")
                    continue
                blob = bytes(data[start:start + size])
                for item in re.finditer(rb"[^\x00]+(?=\x00)", blob):
                    if len(strings) >= MAX_STRINGS:
                        image["truncated"] = True
                        break
                    text = item.group()[:MAX_STRING_LEN].decode("utf8", "replace")
                    off = start + item.start()
                    strings.append(dict(address=None, file_offset=off, segment=".modinfo", text=text,
                                        evidence_id=reverse_core.stable_function_id(evidence_source, off, "modinfo")))
                    if "=" in text:
                        mk, mv = text.split("=", 1)
                        if mk in ("vermagic", "license", "depends", "description", "author", "name", "srcversion"):
                            modinfo[mk] = mv
                            if mk == "vermagic":
                                image["vermagic"] = mv
            elif (sec_name == ".rodata" or sec_name.startswith(".rodata.")) and ro_budget > 0 and ro_added < 128:
                if start < 0 or start >= len(data) or size <= 0:
                    continue
                take = min(size, ro_budget, len(data) - start)
                ro_budget -= take
                blob = bytes(data[start:start + take])
                for item in re.finditer(rb"[\x20-\x7e]{5,}", blob):
                    if len(strings) >= MAX_STRINGS or ro_added >= 128:
                        break
                    text = item.group()[:MAX_STRING_LEN].decode("ascii", "replace")
                    off = start + item.start()
                    strings.append(dict(address=None, file_offset=off, segment=sec_name, text=text,
                                        evidence_id=reverse_core.stable_function_id(evidence_source, off, "rodata")))
                    ro_added += 1
        if modinfo:
            image["modinfo"] = modinfo
    seed_rows = _symbol_functions(image)
    if image.get("entry") is not None and _segment_for(image, image["entry"], True) is not None:
        existing = next((r for r in seed_rows if r["address"] == image["entry"]), None)
        if existing:
            seed_rows.remove(existing)
        seed_rows.insert(0, existing or {"address": image["entry"], "name": "entry", "size": 0, "source": "entry"})
        for target, source in _startup_candidates(image):
            if not any(r["address"] == target for r in seed_rows):
                seed_rows.insert(1, dict(address=target, name=f"sub_{target:x}", size=0, source=source))
    if not seed_rows:
        for segment in image.get("segments") or ():
            if segment.get("executable") and segment.get("size"):
                seed_rows.append({"address": segment["vaddr"], "name": "sub_%x" % segment["vaddr"],
                                  "size": 0, "source": "segment"})
                break
    cap = _safe_int(max_functions, MAX_FUNCTIONS, 1, MAX_FUNCTIONS)
    # Symbol sizes and the next known symbol boundary keep a function window
    # from decoding into an adjacent symbol when the provider supplied a
    # sparse or missing return instruction. Discovered call targets without a
    # symbol retain the normal bounded preview window.
    known_starts = {row.get("address") for row in seed_rows
                    if isinstance(row.get("address"), int)}

    # The call-target work-list is bounded by ``cap`` but can still contain
    # hundreds of discovered functions. Keep FIFO discovery deterministic
    # without paying list ``pop(0)``'s O(n) shift on every function.
    queue = deque(seed_rows[:cap])
    queued = {row["address"] for row in queue}
    functions = []
    function_map = {}
    relations = []
    cfg_truncated = len(seed_rows) > cap
    fallback = _fallback_candidates(image)
    while len(functions) < cap:
        if not queue:
            candidate = next(((a, src) for a, src in fallback if a not in queued), None)
            if not candidate:
                break
            addr, src = candidate
            queued.add(addr)
            known_starts.add(addr)
            queue.append(dict(address=addr, name=f"sub_{addr:x}", source=src, size=0))
        seed = queue.popleft()
        address = seed["address"]
        if address in function_map:
            continue
        raw = _function_window(image, address, _function_limit(seed, address, known_starts))
        if not raw:
            continue
        # Use the content identity for instruction/edge evidence as well as
        # functions and strings. A moved copy of the same binary must not
        # invalidate CFG evidence references merely because its path changed.
        cfg = cfg_core.analyze_bytes(raw, arch=image.get("arch") or arch or "unknown",
                                     base=address, entry=address, source=evidence_source,
                                     max_bytes=MAX_FUNCTION_BYTES, max_instructions=8_000,
                                     max_blocks=2_000, max_edges=4_000)
        if not cfg.get("decoder_available"):
            image.setdefault("diagnostics", []).append(cfg.get("reason") or "解码器不可用")
            cfg_truncated = True
            break
        cfg_truncated = cfg_truncated or bool(cfg.get("truncated")) or bool(cfg.get("decode_error"))
        insns = cfg.get("instructions") or []
        end = max((int(row.get("address", address)) + int(row.get("size", 0) or 0)
                   for row in insns if isinstance(row, dict)), default=address)
        # A direct unconditional transfer that leaves this bounded function
        # window is a common tail-call shape.  CFG cannot prove the callee's
        # ABI or whether the jump reaches a shared epilogue, so retain it as a
        # low-confidence candidate instead of silently dropping the relation.
        # Conditional branches and register-indirect transfers remain unknown.
        tail_call_candidates = []
        for transfer in (cfg.get("unknown") or ()):
            if not isinstance(transfer, dict):
                continue
            transfer_kind = _safe_text(transfer.get("transfer"), 32).casefold()
            status = _safe_text(transfer.get("status"), 32).casefold()
            if transfer_kind != "unconditional" or status not in {"", "direct", "resolved"}:
                continue
            target = reverse_core.parse_address(transfer.get("target"))
            if target is None or target == address or _segment_for(image, target, True) is None:
                continue
            if len(tail_call_candidates) >= MAX_RELATIONS:
                break
            tail_call_candidates.append({
                "source": transfer.get("address"),
                "target": target,
                "kind": "tail_call_candidate",
                "status": "inferred",
                "evidence_id": transfer.get("evidence_id"),
                "confidence": 0.46,
                "note": "函数窗口外的直接无条件跳转，可能是尾调用或共享尾部",
            })
        name_value = _safe_text(seed.get("name"), 256) or f"sub_{address:x}"
        fn = {"evidence_id": reverse_core.stable_function_id(evidence_source, address, name_value),
              "address": address, "name": name_value, "size": max(0, end - address),
              "end": end if end >= address else address, "source": seed.get("source", "discovered"),
              "coverage": "partial" if cfg.get("truncated") or cfg.get("decode_error") else "complete",
              "cfg": {"evidence_source": evidence_source, "stats": cfg.get("stats") or {},
                      "truncated": bool(cfg.get("truncated")),
                      "unknown": (cfg.get("unknown") or [])[:64],
                      "tail_call_candidates": tail_call_candidates[:64]},
              "confidence": 0.95 if seed.get("source") in ("symbol", "entry") else
                            0.5 if seed.get("source", "").endswith("_candidate") else 0.72}
        functions.append(fn)
        function_map[address] = fn
        for call in (cfg.get("calls") or [])[:MAX_RELATIONS]:
            if not isinstance(call, dict):
                continue
            target = reverse_core.parse_address(call.get("target"))
            if target is None:
                continue
            if len(relations) >= MAX_RELATIONS:
                cfg_truncated = True
                break
            relations.append({"caller": {"ea": address, "name": name_value},
                              "callee": {"ea": target, "name": f"sub_{target:x}"},
                              "kind": "call", "confidence": call.get("confidence", 0.82),
                              "ref": call.get("address", call.get("source"))})
            if target not in queued and len(queued) < cap and _segment_for(image, target, True) is not None:
                known_starts.add(target)
                queued.add(target)
                queue.append({"address": target, "name": f"sub_{target:x}", "size": 0, "source": "call"})
        for tail in tail_call_candidates:
            target = tail.get("target")
            if target is None:
                continue
            if len(relations) >= MAX_RELATIONS:
                cfg_truncated = True
                break
            relations.append({"caller": {"ea": address, "name": name_value},
                              "callee": {"ea": target, "name": f"sub_{target:x}"},
                              "kind": "tail_call_candidate", "confidence": tail.get("confidence", 0.46),
                              "ref": tail.get("source") or tail.get("evidence_id")})
            if target not in queued and len(queued) < cap and _segment_for(image, target, True) is not None:
                known_starts.add(target)
                queued.add(target)
                queue.append({"address": target, "name": f"sub_{target:x}", "size": 0, "source": "tail_call_candidate"})
    if len(functions) >= cap:
        cfg_truncated = True
    graph = reverse_core.build_function_dossiers(functions, relations, source=evidence_source,
                                                 max_functions=cap, max_edges=MAX_RELATIONS)
    structured_fmt = image.get("format") in ("ELF", "PE", "Mach-O32", "Mach-O64")
    entry_only = (structured_fmt and len(functions) == 1
                  and functions[0].get("source") == "entry")
    has_unresolved_flow = any(bool((fn.get("cfg") or {}).get("unknown")) for fn in functions)
    exec_bytes = sum(int(seg.get("size") or 0) for seg in (image.get("segments") or ()) if seg.get("executable"))
    fn_bytes = sum(int(fn.get("size") or 0) for fn in functions)
    stripped_uncovered = (structured_fmt and not image.get("symbols")
                          and exec_bytes > 4096 and fn_bytes * 2 < exec_bytes)
    coverage_status = ("partial" if image.get("truncated") or cfg_truncated or entry_only
                       or has_unresolved_flow or stripped_uncovered or not functions else "complete")
    limitations = ["仅分析已读入的本地字节窗口", "调用目标和符号发现受数量上限约束"]
    if entry_only or not functions:
        limitations.append("仅识别入口，未确认其他函数" if entry_only else "未识别函数")
    if has_unresolved_flow:
        limitations.append("存在未解析的间接调用/跳转或解码中断，函数发现未覆盖全部控制流")
    if stripped_uncovered:
        limitations.append("目标无符号表，可执行段仍有大量未遍历代码")
    if image.get("format") == "raw":
        limitations.append("裸镜像没有容器元数据，架构和基址必须由调用方提供")
    if cfg_truncated:
        limitations.append("函数发现或指令解码未覆盖全部目标")
    graph["coverage"] = {"status": coverage_status, "discovery": True,
                          "limited_directions": ["indirect_calls", "unmapped_data_refs"],
                          "limitations": limitations, "diagnostics": image.get("diagnostics") or []}
    # Hoist triage metadata so API/UI/E2E consumers can read PE subsystem,
    # file version, Java class, vermagic etc. without digging into image{}.
    flat_keys = (
        "format", "type", "elf_type", "linking", "interpreter", "name", "valid", "reason",
        "arch", "bits", "endianness", "entry", "runtime_entry", "machine", "universal", "slices",
        "subsystem", "subsystem_name", "file_version", "fixed_file_version",
        "product_version", "file_description", "original_filename", "company_name", "resources",
        "vermagic", "modinfo", "class_major", "class_minor",
    )
    flat = {key: image.get(key) for key in flat_keys if key in image}
    return {"version": 1, "image": {key: value for key, value in image.items() if key != "segments"},
            "segments": [{key: value for key, value in segment.items() if key != "data"}
                         for segment in image.get("segments") or ()],
            "symbols": image.get("symbols") or [], "strings": strings,
            "hardware_hints": hardware_hints,
            "evidence_source": evidence_source,
            "functions": functions, "function_graph": graph,
            "coverage": graph["coverage"], "stats": {
                "functions": len(functions), "symbols": len(image.get("symbols") or []),
                "strings": len(strings), "relations": len(relations),
                "segments": len(image.get("segments") or []),
            },
            **flat}


def analyze_path(path, *, arch="", base=0, entry=None, max_bytes=MAX_IMAGE_BYTES,
                 max_functions=MAX_FUNCTIONS):
    """Read at most ``max_bytes`` from one existing local file and analyze it."""
    try:
        # Keep the direct API safe as well as the HTTP boundary.  A caller can
        # invoke this function with a hostile str/PathLike subclass, so never
        # call its overloaded conversion before the bounded scalar policy.
        if type(path) not in (str, type(Path())):
            raise ValueError("路径类型无效")
        raw_path = str(path)
        if len(raw_path) > 4096 or any(ord(c) < 32 for c in raw_path):
            raise ValueError("路径无效")
        p = Path(raw_path).expanduser()
        size = p.stat().st_size
        if not p.is_file():
            raise ValueError("目标不是普通文件")
        cap = _safe_int(max_bytes, MAX_IMAGE_BYTES, 1, MAX_IMAGE_BYTES)
        with p.open("rb") as fh:
            raw = fh.read(cap + 1)
    except (OSError, ValueError, TypeError, RuntimeError, UnicodeError) as exc:
        raise RuntimeError(f"无法读取原生目标: {exc}") from exc
    result = analyze_image(raw[:cap], name=_safe_text(p, 4096), arch=arch, base=base, entry=entry,
                           max_functions=max_functions, source_truncated=size > cap)
    if size > cap and result.get("format") == "PE" and result.get("valid"):
        pe_off = _u(raw, 60, 4, "little")
        if pe_off is not None and pe_off + 24 < len(raw):
            try:
                with p.open("rb") as fh:
                    extra = pe_metadata(raw[:cap], pe_off + 24, result.get("bits") or 0, fh)
                result["image"].update(extra)
                result.update(extra)
            except OSError:
                pass
    result["image"]["file_size"] = size
    result["image"]["truncated"] = bool(size > cap or result["image"].get("truncated"))
    if size > cap and "文件超过本地分析窗口" not in result["coverage"]["limitations"]:
        result["coverage"]["status"] = "partial"
        result["coverage"]["limitations"].append("文件超过本地分析窗口")
    return result


def _comparison_address(value):
    """Extract a bounded function address from a provider row."""
    if isinstance(value, dict):
        nested = value.get("function")
        if isinstance(nested, dict):
            value = nested
        for key in ("address", "ea", "start", "entry", "offset"):
            candidate = value.get(key)
            parsed = reverse_core.parse_address(candidate)
            if parsed is not None:
                return parsed
        return None
    return reverse_core.parse_address(value)


def _comparison_addresses(rows, cap=MAX_COMPARE_ITEMS):
    """Return a sorted, bounded set of function addresses from any provider."""
    try:
        limit = max(1, min(int(cap), MAX_COMPARE_ITEMS))
    except (TypeError, ValueError, OverflowError):
        limit = MAX_COMPARE_ITEMS
    if isinstance(rows, dict):
        rows = rows.get("functions") or rows.get("items") or ()
    try:
        iterator = iter(rows if rows is not None else ())
    except Exception:
        return set(), True
    addresses = set()
    truncated = False
    for index, row in enumerate(iterator):
        if index >= limit:
            truncated = True
            break
        address = _comparison_address(row)
        if address is not None:
            addresses.add(address)
    return addresses, truncated


def compare_with_provider(native_result, provider_functions=(), *, provider_name="Ghidra",
                          max_items=MAX_COMPARE_ITEMS):
    """Diff native function discovery against a provider's function rows.

    The native loader and Ghidra deliberately have different coverage.  This
    helper makes that disagreement explicit instead of allowing either side to
    silently overwrite the other.  It is read-only, deterministic, JSON-safe,
    and reports bounded address sets plus precision/recall style overlap.
    """
    try:
        item_cap = max(1, min(int(max_items), MAX_COMPARE_ITEMS))
    except (TypeError, ValueError, OverflowError):
        item_cap = MAX_COMPARE_ITEMS
    native_rows = native_result.get("functions") if isinstance(native_result, dict) else ()
    native, native_truncated = _comparison_addresses(native_rows, item_cap)
    provider, provider_truncated = _comparison_addresses(provider_functions, item_cap)
    matched = native & provider
    native_only = sorted(native - provider)
    provider_only = sorted(provider - native)
    union = native | provider
    precision = len(matched) / len(native) if native else 0.0
    recall = len(matched) / len(provider) if provider else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if precision + recall else 0.0)
    complete = not native_truncated and not provider_truncated
    status = "match" if complete and not native_only and not provider_only else "partial"
    return {
        "version": 1,
        "provider": _safe_text(provider_name, 80) or "provider",
        "status": status,
        "complete": complete,
        "native_count": len(native),
        "provider_count": len(provider),
        "matched_count": len(matched),
        "native_only": [f"0x{address:x}" for address in native_only[:item_cap]],
        "provider_only": [f"0x{address:x}" for address in provider_only[:item_cap]],
        "matched": [f"0x{address:x}" for address in sorted(matched)[:item_cap]],
        "metrics": {"precision": round(precision, 6), "recall": round(recall, 6),
                    "f1": round(f1, 6), "union": len(union)},
        "truncated": not complete,
        "diagnostics": (["native 或 provider 函数列表达到比较上限，差异集合可能不完整"]
                        if not complete else []),
    }


__all__ = ["MAX_IMAGE_BYTES", "load_image", "analyze_image", "analyze_path",
           "compare_with_provider"]
