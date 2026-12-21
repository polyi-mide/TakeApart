"""Firmware signature scanning and carving, standard library only."""

import bz2
import hashlib
import io
import json
import lzma
import math
import os
import shutil
import struct
import tarfile
import threading
import time
import zipfile
import zlib

from collections import Counter
from pathlib import Path

from . import rootfs

MAX_SCAN = 512 * 1024 * 1024
MAX_HITS = 300
PER_SIGNATURE_HITS = 80
MAX_DEEP = 32 * 1024 * 1024
DEFAULT_DEEP = 8 * 1024 * 1024
MAX_UNPACK = 512 * 1024 * 1024
MAX_FILES = 10000

_DEEP_CACHE = {}
_DEEP_CACHE_MAX = 8
_DEEP_LOCK = threading.Lock()
# 快速扫描结果缓存（按路径 + mtime + 大小 + 偏移）：重复扫描同一固件直接复用，文件变化自动失效
_SCAN_CACHE = {}
_SCAN_CACHE_MAX = 8
_SCAN_LOCK = threading.Lock()

_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL",
                 "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
                 "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"}

ELF_MACHINES = {
    3: "x86", 8: "MIPS", 40: "ARM", 62: "x86-64", 83: "AVR",
    94: "Xtensa", 105: "MSP430", 183: "AArch64", 243: "RISC-V",
}

# (kind, label, magic, anchor, extra)
# anchor: item starts at hit_pos - anchor
SIGNATURES = [
    ("elf", "ELF", b"\x7fELF", 0, None),
    ("pe", "PE", b"MZ", 0, None),
    ("gzip", "gzip", b"\x1f\x8b\x08", 0, None),
    ("xz", "xz", b"\xfd7zXZ\x00", 0, None),
    ("bzip2", "bzip2", b"BZh", 0, None),
    ("zstd", "zstd", b"\x28\xb5\x2f\xfd", 0, None),
    ("lz4", "lz4", b"\x04\x22\x4d\x18", 0, None),
    ("squashfs", "SquashFS LE", b"hsqs", 0, None),
    ("squashfs", "SquashFS BE", b"sqsh", 0, None),
    ("cramfs", "cramfs", b"\x45\x3d\xcd\x28", 0, None),
    ("jffs2", "JFFS2 LE", b"\x85\x19", 0, None),
    ("jffs2", "JFFS2 BE", b"\x19\x85", 0, None),
    ("ubifs", "UBIFS node", b"\x31\x18\x10\x06", 0, None),
    ("ubi", "UBI eraseblock", b"UBI#", 0, None),
    ("cpio", "cpio newc", b"070701", 0, None),
    ("cpio", "cpio crc", b"070702", 0, None),
    ("tar", "tar", b"ustar", 0x101, None),
    ("ext", "ext2/3/4", b"\x53\xef", 0x438, None),
    ("fat", "FAT12/16", b"FAT12", 0x36, None),
    ("fat", "FAT12/16", b"FAT16", 0x36, None),
    ("fat", "FAT32", b"FAT32", 0x52, None),
    ("uimage", "uImage (U-Boot)", b"\x27\x05\x19\x56", 0, None),
    ("dtb", "Device Tree Blob", b"\xd0\x0d\xfe\xed", 0, None),
    ("android_boot", "Android boot.img", b"ANDROID!", 0, None),
    ("trx", "TRX", b"HDR0", 0, None),
    ("png", "PNG", b"\x89PNG\r\n\x1a\n", 0, None),
    ("zip", "ZIP", b"PK\x03\x04", 0, None),
    ("7z", "7z", b"7z\xbc\xaf\x27\x1c", 0, None),
    ("rar", "RAR", b"Rar!\x1a\x07", 0, None),
]

EXT = {
    "elf": "elf", "pe": "exe", "squashfs": "squashfs.img", "cramfs": "cramfs.img",
    "jffs2": "jffs2.img", "ubifs": "ubifs.img", "ubi": "ubi.img", "ext": "ext.img",
    "fat": "fat.img", "cpio": "cpio", "tar": "tar", "uimage": "uimage.bin",
    "dtb": "dtb", "android_boot": "boot.img", "trx": "trx.bin", "png": "png",
    "zip": "zip", "7z": "7z", "rar": "rar",
}


def _elf_label(data, pos):
    if pos + 20 > len(data):
        return "ELF"
    cls, = struct.unpack_from("<B", data, pos + 4)
    endian = "<" if data[pos + 5] == 1 else ">"
    mach, = struct.unpack_from(endian + "H", data, pos + 18)
    bits = 64 if cls == 2 else 32
    return f"ELF{bits} {ELF_MACHINES.get(mach, hex(mach))}"


def _pe_ok(data, pos):
    if pos + 0x40 > len(data):
        return False
    e_lfanew, = struct.unpack_from("<I", data, pos + 0x3C)
    off = pos + e_lfanew
    return 0 <= e_lfanew < 0x10000000 and off + 4 <= len(data) and data[off:off + 4] == b"PE\x00\x00"


def _jffs2_ok(data, pos, little):
    if pos + 8 > len(data):
        return False
    endian = "little" if little else "big"
    nodetype = int.from_bytes(data[pos + 2:pos + 4], endian)
    if (nodetype & 0xFF00) != 0xE000:
        return False
    totlen = int.from_bytes(data[pos + 4:pos + 8], endian)
    return 8 <= totlen <= len(data) - pos and not (totlen & 3)


def _hit_size(data, kind, off):
    try:
        if kind == "uimage" and off + 64 <= len(data):
            body, = struct.unpack_from(">I", data, off + 12)
            return 64 + body
        if kind == "squashfs" and off + 0x30 <= len(data):
            le = data[off:off + 4] == b"hsqs"
            used, = struct.unpack_from(("<" if le else ">") + "Q", data, off + 0x28)
            return min(used, len(data) - off)
        if kind == "ext" and off + 0x400 + 0x1C <= len(data):
            blocks, = struct.unpack_from("<I", data, off + 0x400 + 0x4)
            log_bs, = struct.unpack_from("<I", data, off + 0x400 + 0x18)
            bs = 1024 << min(log_bs, 6)
            return min(blocks * bs, len(data) - off)
    except Exception:
        pass
    return 0


def _entropy(data):
    if len(data) > 32 * 1024 * 1024:
        step = len(data) // (32 * 1024 * 1024) + 1
        data = data[::step]
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((n / total) * math.log2(n / total) for n in counts.values()), 2)


def scan_firmware(path: str, offset: int = 0):
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"文件不存在: {p}")
    st = p.stat()
    size = st.st_size
    offset = max(0, int(offset or 0))
    if size and offset >= size:
        raise RuntimeError("偏移超出文件范围")
    key = (str(p.resolve()), st.st_mtime_ns, size, offset)
    with _SCAN_LOCK:
        cached = _SCAN_CACHE.get(key)
    if cached is not None:
        out = dict(cached)
        out["hits"] = [dict(h) for h in cached.get("hits") or []]
        return out
    with p.open("rb") as f:
        if offset:
            f.seek(offset)
        data = f.read(MAX_SCAN + 1)
    truncated = len(data) > MAX_SCAN
    data = data[:MAX_SCAN]
    base = offset

    hits = []
    seen = set()
    capped = False
    for kind, label, magic, anchor, _ in SIGNATURES:
        start = 0
        found = 0
        while found < PER_SIGNATURE_HITS:
            pos = data.find(magic, start)
            if pos < 0:
                break
            start = pos + 1
            if kind == "jffs2":
                if (pos + base) % 2:
                    continue
                if not _jffs2_ok(data, pos, magic == b"\x85\x19"):
                    continue
            off = pos - anchor
            if off < 0:
                continue
            if kind == "pe" and not _pe_ok(data, pos):
                continue
            if kind == "tar" and off + 0x120 > len(data):
                continue
            if kind == "elf":
                label = _elf_label(data, pos)
            hit_key = (base + off, kind)
            if hit_key in seen:
                continue
            seen.add(hit_key)
            hits.append({
                "offset": base + off,
                "kind": kind,
                "label": label,
                "size": _hit_size(data, kind, off),
            })
            found += 1
        if found >= PER_SIGNATURE_HITS:
            capped = True
    hits.sort(key=lambda h: (h["offset"], h["kind"]))
    if any(h["kind"] in ("tar", "zip", "cpio") for h in hits):
        from . import fwmagic
        hits = fwmagic.dedupe_containers(hits, data, base)

    result = {
        "path": str(p),
        "file_size": size,
        "scanned": base + len(data),
        "truncated": truncated,
        "entropy": _entropy(data),
        "hits": hits[:MAX_HITS],
        "hit_truncated": capped or len(hits) > MAX_HITS,
    }
    with _SCAN_LOCK:
        if len(_SCAN_CACHE) >= _SCAN_CACHE_MAX:
            _SCAN_CACHE.pop(next(iter(_SCAN_CACHE)))
        _SCAN_CACHE[key] = result
    return result


def deep_scan_firmware(path: str, offset: int = 0, size: int = DEFAULT_DEEP,
                       max_hits: int = 400):
    """Scan a firmware window with the vendored binwalk signature database."""
    from . import fwmagic

    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"文件不存在: {p}")
    st = p.stat()
    total = st.st_size
    offset = max(0, int(offset or 0))
    if offset >= total:
        raise RuntimeError("偏移超出文件范围")
    want = int(size or DEFAULT_DEEP)
    want = max(1, min(want, MAX_DEEP, total - offset))
    max_hits = max(1, min(int(max_hits or 400), 1000))
    key = (str(p.resolve()), st.st_mtime_ns, total, offset, want, max_hits)
    with _DEEP_LOCK:
        cached = _DEEP_CACHE.get(key)
    if cached is not None:
        out = dict(cached)
        out["hits"] = [dict(h) for h in cached.get("hits") or []]
        out["cached"] = True
        return out

    with p.open("rb") as f:
        f.seek(offset)
        data = f.read(want)
    if not data:
        raise RuntimeError("偏移超出文件范围")
    started = time.time()
    hits = fwmagic.scan(data, base_offset=offset, max_hits=max_hits)
    elapsed = round(time.time() - started, 2)
    end = offset + len(data)
    result = {
        "path": str(p),
        "file_size": total,
        "offset": offset,
        "scanned": end,
        "scanned_bytes": len(data),
        "truncated": end < total,
        "entropy": _entropy(data),
        "hits": hits,
        "hit_truncated": len(hits) >= max_hits,
        "engine": "binwalk 2.4.3 (Kali 魔数库)",
        "signatures": fwmagic.signature_count(),
        "elapsed": elapsed,
        "cached": False,
    }
    with _DEEP_LOCK:
        if len(_DEEP_CACHE) >= _DEEP_CACHE_MAX:
            _DEEP_CACHE.pop(next(iter(_DEEP_CACHE)))
        _DEEP_CACHE[key] = result
    return result


def _carve_ext(kind):
    return EXT.get(kind, "bin")


def _safe_parts(name):
    name = str(name or "").replace("\\", "/")
    parts = []
    for part in name.split("/"):
        part = part.strip().rstrip(" .")
        if not part or part in (".", ".."):
            continue
        part = part.replace(":", "_")[:180]
        if part.split(".", 1)[0].upper() in _WIN_RESERVED:
            part = "_" + part
        parts.append(part)
    return parts


def _note_add(note, text):
    return f"{note}；{text}" if note else text


def _dst_for(base, name):
    parts = _safe_parts(name)
    if not parts:
        return None
    return base.joinpath(*parts)


def _copy_limited(src, dst, remain):
    dst.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    with open(dst, "wb") as f:
        while total < remain:
            chunk = src.read(min(1 << 20, remain - total))
            if not chunk:
                break
            f.write(chunk)
            total += len(chunk)
    return total


def _unique_dir(out_dir, stem, offset, kind):
    base = out_dir / f"{stem}_{offset:08x}_{kind}"
    n = 1
    while base.exists():
        base = out_dir / f"{stem}_{offset:08x}_{kind}_{n}"
        n += 1
    base.mkdir(parents=True)
    return base


def _unpack_tar(blob, base):
    files = total = 0
    skipped = 0
    note = ""
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tf:
        try:
            for m in tf:
                if files >= MAX_FILES or total >= MAX_UNPACK:
                    note = "达到解包上限"
                    break
                if m.isdir():
                    dst = _dst_for(base, m.name)
                    if dst:
                        dst.mkdir(parents=True, exist_ok=True)
                    continue
                if not m.isfile():
                    continue
                dst = _dst_for(base, m.name)
                if not dst:
                    continue
                remain = MAX_UNPACK - total
                if m.size > remain:
                    note = "达到解包上限"
                    break
                try:
                    src = tf.extractfile(m)
                except (tarfile.TarError, OSError):
                    skipped += 1
                    continue
                if src is None:
                    skipped += 1
                    continue
                try:
                    with src:
                        total += _copy_limited(src, dst, remain)
                except (tarfile.TarError, OSError):
                    skipped += 1
                    continue
                files += 1
        except (tarfile.TarError, OSError) as e:
            note = _note_add(note, f"解包中断: {e}")
    if skipped:
        note = _note_add(note, f"跳过 {skipped} 个无法读取的条目")
    return files, total, note


def _unpack_zip(blob, base):
    files = total = 0
    skipped = 0
    note = ""
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        for info in zf.infolist():
            if files >= MAX_FILES or total >= MAX_UNPACK:
                note = "达到解包上限"
                break
            if info.is_dir():
                dst = _dst_for(base, info.filename)
                if dst:
                    dst.mkdir(parents=True, exist_ok=True)
                continue
            dst = _dst_for(base, info.filename)
            if not dst:
                continue
            remain = MAX_UNPACK - total
            if info.file_size > remain:
                note = "达到解包上限"
                break
            try:
                with zf.open(info) as src:
                    total += _copy_limited(src, dst, remain)
            except (RuntimeError, NotImplementedError, zipfile.BadZipFile, OSError):
                skipped += 1
                continue
            files += 1
    if skipped:
        note = _note_add(note, f"跳过 {skipped} 个无法读取的条目")
    return files, total, note


def _unpack_cpio(blob, base):
    files = total = 0
    note = ""
    pos = 0
    while pos + 110 <= len(blob):
        hdr = blob[pos:pos + 110]
        if hdr[:6] not in (b"070701", b"070702"):
            note = "cpio 头结束" if pos else "不是 newc/crc cpio"
            break
        try:
            vals = [int(hdr[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        except ValueError:
            note = "cpio 头损坏"
            break
        mode, fsize, namesize = vals[1], vals[6], vals[11]
        if namesize < 1 or namesize > 4096:
            note = "cpio 文件名长度异常"
            break
        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > len(blob):
            note = "cpio 文件名越界"
            break
        name = blob[name_start:name_end - 1].decode("utf-8", "replace")
        data_start = pos + ((110 + namesize + 3) & ~3)
        if fsize > len(blob) - data_start:
            note = "cpio 数据截断"
            break
        if name == "TRAILER!!!":
            break
        dst = _dst_for(base, name)
        ftype = mode & 0o170000
        if ftype == 0o040000 and dst:
            dst.mkdir(parents=True, exist_ok=True)
        elif ftype == 0o100000 and dst:
            if files >= MAX_FILES or total >= MAX_UNPACK:
                note = "达到解包上限"
                break
            remain = MAX_UNPACK - total
            if fsize > remain:
                note = "达到解包上限"
                break
            dst.parent.mkdir(parents=True, exist_ok=True)
            with open(dst, "wb") as f:
                f.write(blob[data_start:data_start + fsize])
            total += fsize
            files += 1
        pos = data_start + ((fsize + 3) & ~3)
    return files, total, note


def _unpack_firmware(path, blob, kind, offset):
    out_dir = Path(__file__).resolve().parent.parent / "data" / "fw"
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(path).stem.replace(" ", "_")[:40] or "firmware"
    base = _unique_dir(out_dir, stem, offset, kind)
    if kind == "tar":
        files, total, note = _unpack_tar(blob, base)
    elif kind == "zip":
        files, total, note = _unpack_zip(blob, base)
    else:
        files, total, note = _unpack_cpio(blob, base)
    return {"path": str(base), "size": total, "files": files, "kind": kind,
            "source": str(path), "offset": offset, "note": note, "dir": True}


def _cap_decompressed(out, note):
    if len(out) > MAX_UNPACK:
        limit = MAX_UNPACK // (1024 * 1024)
        return out[:MAX_UNPACK], _note_add(note, f"解压结果超过 {limit} MB，已截断")
    return out, note


def extract_firmware(path: str, offset: int, kind: str = "", size: int = 0):
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"文件不存在: {p}")
    offset = max(0, int(offset))
    want = int(size or 0)
    if want > 0:
        want = min(want, MAX_SCAN)
    else:
        want = MAX_SCAN
    with p.open("rb") as f:
        f.seek(offset)
        blob = f.read(want)
    if not blob:
        raise RuntimeError("偏移超出文件范围")
    if not kind:
        for k, _label, magic, anchor, _ in SIGNATURES:
            if blob.startswith(magic):
                kind = k
                break
    declared = int(size or 0)
    if kind in ("tar", "zip", "cpio"):
        try:
            return _unpack_firmware(p, blob, kind, offset)
        except Exception as e:
            raise RuntimeError(f"{kind} 解包失败: {e}")

    out_dir = Path(__file__).resolve().parent.parent / "data" / "fw"
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = p.stem.replace(" ", "_")[:40] or "firmware"
    note = ""
    if rootfs.can_unpack(kind):
        base = _unique_dir(out_dir, stem, offset, kind)
        try:
            stats = rootfs.unpack(blob, kind, base)
        except rootfs.UnsupportedRootfs as e:
            shutil.rmtree(base, ignore_errors=True)
            note = _note_add(note, f"根文件系统解包暂不支持：{e}；已切出镜像文件")
        except rootfs.RootfsError as e:
            shutil.rmtree(base, ignore_errors=True)
            note = _note_add(note, f"根文件系统解包失败：{e}；已切出镜像文件")
        else:
            return {"path": str(base), "size": stats.get("size", 0),
                    "files": stats.get("files", 0), "kind": kind,
                    "source": str(path), "offset": offset,
                    "note": stats.get("note", ""), "dir": True,
                    "dirs": stats.get("dirs", 0), "links": stats.get("links", 0),
                    "compression": stats.get("compression", "")}

    if declared > 0 and len(blob) < min(declared, MAX_SCAN):
        note = _note_add(note, "文件在声明大小前结束")
    out = blob
    try:
        if kind in ("gzip", "zlib"):
            d = (zlib.decompressobj(16 + zlib.MAX_WBITS) if kind == "gzip"
                 else zlib.decompressobj())
            out = d.decompress(blob, MAX_UNPACK + 1)
            out, note = _cap_decompressed(out, note)
            if d.unused_data:
                note = _note_add(note, f"压缩流后还有 {len(d.unused_data)} 字节")
        elif kind == "bzip2":
            d = bz2.BZ2Decompressor()
            out = d.decompress(blob, MAX_UNPACK + 1)
            out, note = _cap_decompressed(out, note)
            if d.unused_data:
                note = _note_add(note, f"压缩流后还有 {len(d.unused_data)} 字节")
        elif kind == "xz":
            d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
            out = d.decompress(blob, MAX_UNPACK + 1)
            out, note = _cap_decompressed(out, note)
            if d.unused_data:
                note = _note_add(note, f"压缩流后还有 {len(d.unused_data)} 字节")
        elif kind == "lzma":
            d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            out = d.decompress(blob, MAX_UNPACK + 1)
            out, note = _cap_decompressed(out, note)
            if d.unused_data:
                note = _note_add(note, f"压缩流后还有 {len(d.unused_data)} 字节")
        elif kind == "uimage":
            if len(blob) < 64:
                raise RuntimeError("uImage 头不完整")
            body, = struct.unpack_from(">I", blob, 12)
            out = blob[64:64 + body]
            if len(out) < body:
                note = f"头部声明 {body} 字节，实际截断"
        elif kind in ("squashfs", "ext", "fat", "ubifs", "jffs2", "cramfs", "ubi",
                      "android_boot", "trx"):
            hit_size = _hit_size(blob, kind, 0)
            if hit_size:
                out = blob[:hit_size]
            if kind in ("ubifs", "jffs2", "ubi"):
                note = _note_add(note, "根文件系统解包暂不支持该格式，已切出镜像文件")
        elif kind == "zstd":
            raise RuntimeError("zstd 解压需要额外依赖，请先提取原始数据再用 zstd 解压")
    except RuntimeError:
        raise
    except Exception as e:
        raise RuntimeError(f"{kind} 解压失败: {e}")

    dst = out_dir / f"{stem}_{offset:08x}.{_carve_ext(kind)}"
    dst.write_bytes(out)
    return {"path": str(dst), "size": len(out), "files": 1, "kind": kind,
            "source": str(p), "offset": offset, "note": note, "dir": False}


# ---------------- uImage / device tree / strings ----------------

_UIMAGE_OS = {
    0: "Invalid", 1: "OpenBSD", 2: "NetBSD", 3: "FreeBSD", 4: "4.4BSD",
    5: "Linux", 6: "SVR4", 7: "Esix", 8: "Solaris", 9: "Irix", 10: "SCO",
    11: "Dell", 12: "NCR", 13: "LynxOS", 14: "VxWorks", 15: "psOS", 16: "QNX",
    17: "U-Boot", 18: "RTEMS", 19: "ARTOS", 20: "Unity OS", 21: "INTEGRITY",
    22: "OSE", 23: "Plan 9", 24: "OpenRTOS", 25: "ARM Trusted FW",
    26: "TF-A", 27: "OP-TEE", 28: "OpenSBI", 29: "EFI Firmware",
}
_UIMAGE_ARCH = {
    0: "Invalid", 1: "Alpha", 2: "ARM", 3: "Intel x86", 4: "IA64", 5: "MIPS",
    6: "MIPS64", 7: "PowerPC", 8: "PPC64", 9: "Sandbox", 10: "NDS32",
    11: "MicroBlaze", 12: "NIOS2", 13: "OpenRISC", 14: "ARM64", 15: "ARC",
    16: "x86_64", 17: "Xtensa", 18: "RISC-V", 19: "LoongArch",
}
_UIMAGE_TYPE = {
    0: "Invalid", 1: "独立程序", 2: "内核镜像", 3: "内存盘", 4: "多文件镜像",
    5: "固件镜像", 6: "脚本", 7: "文件系统镜像", 8: "设备树", 9: "Kirkwood",
    10: "i.MX 启动镜像", 11: "DaVinci UBL", 12: "OMAP 配置", 13: "TF-A",
    14: "VxWorks 镜像", 15: "PBL 镜像",
}
_UIMAGE_COMP = {0: "不压缩", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}


def uimage_info(path: str, offset: int = 0):
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"文件不存在: {p}")
    with p.open("rb") as f:
        f.seek(offset)
        hdr = f.read(64)
    if len(hdr) < 64 or hdr[:4] != b"\x27\x05\x19\x56":
        raise RuntimeError("该偏移处不是 uImage（magic 0x27051956 不匹配）")
    (magic, hcrc, ts, size, load, ep, dcrc, os_, arch, typ, comp) = struct.unpack(">IIIIIIIBBBB", hdr[:32])
    hcopy = bytearray(hdr)
    hcopy[4:8] = b"\x00\x00\x00\x00"
    hcrc_ok = (zlib.crc32(bytes(hcopy)) & 0xFFFFFFFF) == hcrc
    import time as _time
    dcrc_ok = None
    available = max(0, p.stat().st_size - offset - 64)
    if size and size <= available:
        crc = 0
        with p.open("rb") as f:
            f.seek(offset + 64)
            left = size
            while left > 0:
                chunk = f.read(min(1 << 20, left))
                if not chunk:
                    break
                crc = zlib.crc32(chunk, crc)
                left -= len(chunk)
        dcrc_ok = (crc & 0xFFFFFFFF) == dcrc
    name = hdr[32:64].split(b"\x00", 1)[0]
    try:
        name_s = name.decode("utf-8")
    except UnicodeDecodeError:
        name_s = name.decode("gbk", errors="replace")
    return {
        "offset": offset,
        "size": size,
        "load": load,
        "entry": ep,
        "os": _UIMAGE_OS.get(os_, f"未知({os_})"),
        "arch": _UIMAGE_ARCH.get(arch, f"未知({arch})"),
        "type": _UIMAGE_TYPE.get(typ, f"未知({typ})"),
        "comp": _UIMAGE_COMP.get(comp, f"未知({comp})"),
        "name": name_s,
        "time": _time.strftime("%Y-%m-%d %H:%M:%S", _time.localtime(ts)) if ts else "",
        "hcrc": f"0x{hcrc:08x}",
        "hcrc_ok": hcrc_ok,
        "dcrc": f"0x{dcrc:08x}",
        "dcrc_ok": dcrc_ok,
        "data_available": available,
    }


def _fdt_cells(raw):
    return " ".join(f"0x{struct.unpack_from('>I', raw, i)[0]:x}" for i in range(0, len(raw), 4))


def dtb_text(path: str, offset: int = 0, max_lines: int = 20000):
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"文件不存在: {p}")
    fsize = p.stat().st_size
    with p.open("rb") as f:
        f.seek(offset)
        head = f.read(40)
        if len(head) < 40 or head[:4] != b"\xd0\x0d\xfe\xed":
            raise RuntimeError("该偏移处不是设备树（magic 0xd00dfeed 不匹配）")
        totalsize = struct.unpack_from(">I", head, 4)[0]
        off_struct = struct.unpack_from(">I", head, 8)[0]
        off_strings = struct.unpack_from(">I", head, 12)[0]
        if totalsize < 40 or totalsize > fsize - offset:
            raise RuntimeError("设备树 totalsize 越界")
        f.seek(offset)
        blob = f.read(totalsize)
    if off_struct >= len(blob) or off_strings >= len(blob):
        raise RuntimeError("设备树结构区偏移越界")

    def cstr(buf, start):
        end = buf.find(b"\x00", start)
        if end < 0:
            end = len(buf)
        return buf[start:end].decode("utf-8", errors="replace")

    lines = []
    depth = 0
    pos = off_struct
    n = len(blob)
    str_block = blob[off_strings:]

    def emit(text):
        lines.append("    " * depth + text)

    while pos + 4 <= n and len(lines) < max_lines:
        tok = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        if tok == 1:  # FDT_BEGIN_NODE
            name = cstr(blob, pos)
            pos = (pos + len(name.encode("utf-8", errors="replace")) + 1 + 3) & ~3
            if depth == 0 and not name:
                name = "/"
            lines.append("    " * depth + f"{name} {{")
            depth += 1
        elif tok == 2:  # FDT_END_NODE
            depth = max(0, depth - 1)
            emit("};")
        elif tok == 3:  # FDT_PROP
            if pos + 8 > n:
                break
            plen, nameoff = struct.unpack_from(">II", blob, pos)
            pos += 8
            raw = blob[pos:pos + plen]
            pos = (pos + plen + 3) & ~3
            name = cstr(str_block, nameoff)
            if not raw:
                value = "= <空>"
            elif len(raw) == 4:
                value = f"= <0x{struct.unpack('>I', raw)[0]:x}>"
            elif len(raw) % 4 == 0 and (name.startswith("#") or name in (
                    "reg", "interrupts", "clocks", "resets", "dma-cells", "phandle",
                    "linux,phandle", "gpios", "pinctrl-0", "pinctrl-names")):
                value = f"= <{_fdt_cells(raw)}>"
            else:
                try:
                    text = raw.rstrip(b"\x00").decode("utf-8")
                    printable = all(32 <= ord(ch) < 127 or ch in "\t\r\n" for ch in text)
                    if text and printable:
                        parts = raw.split(b"\x00")
                        if len(parts) > 1 and all(parts[:-1]):
                            value = ", ".join(f'"{x.decode("utf-8", "replace")}"' for x in parts if x)
                        else:
                            value = f'"{text}"'
                    elif len(raw) % 4 == 0:
                        value = f"= <{_fdt_cells(raw)}>"
                    else:
                        value = f"= [{raw.hex()}]"
                except (UnicodeDecodeError, ValueError):
                    value = f"= <{_fdt_cells(raw)}>" if len(raw) % 4 == 0 else f"= [{raw.hex()}]"
            emit(f"{name} {value};")
        elif tok == 4:  # FDT_NOP
            continue
        elif tok == 9:  # FDT_END
            break
        else:
            raise RuntimeError(f"设备树结构损坏：未知 token 0x{tok:x} @ {pos - 4:#x}")
    if len(lines) >= max_lines:
        lines.append("... （输出已截断）")
    return {"offset": offset, "size": totalsize, "lines": len(lines), "text": "\n".join(lines)}


def firmware_strings(path: str, offset: int = 0, size: int = 0,
                     min_len: int = 4, max_count: int = 3000):
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"文件不存在: {p}")
    min_len = max(1, min(int(min_len), 256))
    max_count = max(1, min(int(max_count), 20000))
    total = p.stat().st_size
    if offset < 0 or offset >= total:
        raise RuntimeError("偏移越界")
    limit = 64 * 1024 * 1024
    want = int(size) if int(size or 0) > 0 else total - offset
    want = min(want, limit, total - offset)
    with p.open("rb") as f:
        f.seek(offset)
        data = f.read(want)
    out = []
    truncated = False
    i = 0
    n = len(data)
    while i < n and len(out) < max_count:
        b = data[i]
        if 0x20 <= b <= 0x7E:
            j = i + 1
            while j < n and 0x20 <= data[j] <= 0x7E:
                j += 1
            if j - i >= min_len:
                out.append({"offset": offset + i, "enc": "ascii",
                            "text": data[i:j].decode("latin-1")})
            i = j
        else:
            i += 1
    i = 0
    while i + 1 < n and len(out) < max_count:
        b = data[i]
        if 0x20 <= b <= 0x7E and data[i + 1] == 0:
            chars = []
            j = i
            while j + 1 < n and 0x20 <= data[j] <= 0x7E and data[j + 1] == 0:
                chars.append(chr(data[j]))
                j += 2
            if len(chars) >= min_len:
                out.append({"offset": offset + i, "enc": "utf16le", "text": "".join(chars)})
            i = max(j, i + 1)
        else:
            i += 1
    if len(out) >= max_count:
        truncated = True
    out.sort(key=lambda x: x["offset"])
    return {"path": str(p), "offset": offset, "scanned": len(data),
            "strings": out, "truncated": truncated}


# ---------------- 根文件系统版本对比 ----------------

MAX_DIFF_FILES = 120000
MAX_DIFF_ITEMS = 400
MAX_HASH_FILE = 64 * 1024 * 1024
MAX_HASH_TOTAL = 512 * 1024 * 1024
_DIFF_META_SKIP = {"_takeapart_meta.json", "_symlinks.json"}


def _sha1_file(path, budget):
    """流式哈希；总预算用尽后返回空串（该文件只按大小比较）。"""
    if budget[0] <= 0:
        return ""
    h = hashlib.sha1()
    read = 0
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                read += len(chunk)
                if read > MAX_HASH_FILE:
                    return ""
    except OSError:
        return ""
    budget[0] -= read
    return h.hexdigest()


def _load_rootfs_meta(root):
    try:
        doc = json.loads((root / "_takeapart_meta.json").read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _collect_tree(root, budget, state):
    """收集相对路径 → 类型/大小/哈希/权限；不跟随符号链接。"""
    entries = {}
    meta = _load_rootfs_meta(root)
    files_meta = meta.get("files") if isinstance(meta.get("files"), dict) else {}
    links_meta = meta.get("symlinks") if isinstance(meta.get("symlinks"), dict) else {}

    def walk(base, relbase, depth):
        if state["truncated"] or depth > 48:
            return
        try:
            names = sorted(os.scandir(base), key=lambda e: e.name)
        except OSError:
            return
        for ent in names:
            rel = (relbase + "/" + ent.name).lstrip("/")
            if len(entries) >= MAX_DIFF_FILES:
                state["truncated"] = True
                return
            try:
                if ent.is_symlink():
                    try:
                        target = os.readlink(ent.path)
                    except OSError:
                        target = ""
                    entries[rel] = {"type": "link", "target": target}
                    continue
                if ent.is_dir(follow_symlinks=False):
                    entries[rel] = {"type": "dir"}
                    walk(ent.path, rel, depth + 1)
                    continue
            except OSError:
                continue
            if rel in _DIFF_META_SKIP:
                continue
            try:
                st = ent.stat(follow_symlinks=False)
            except OSError:
                continue
            item = {"type": "file", "size": st.st_size}
            if st.st_size <= MAX_HASH_FILE:
                digest = _sha1_file(ent.path, budget)
                if digest:
                    item["sha1"] = digest
            m = files_meta.get(rel) if isinstance(files_meta.get(rel), dict) else {}
            if isinstance(m.get("mode"), int):
                item["mode"] = m["mode"] & 0o7777
            if isinstance(m.get("uid"), int):
                item["uid"] = m["uid"]
            entries[rel] = item

    walk(root, "", 0)
    for rel, m in links_meta.items():
        if not isinstance(m, dict) or rel in entries:
            continue
        item = {"type": "link", "target": str(m.get("target") or "")}
        if isinstance(m.get("mode"), int):
            item["mode"] = m["mode"] & 0o7777
        entries[str(rel)] = item
    return entries


def _diff_note(changes):
    if "suid" in changes:
        return "SUID/SGID 变化"
    return "内容/权限变化"


def _meta_changes(a, b):
    out = []
    if a.get("size") != b.get("size"):
        out.append("size")
    if a.get("sha1") and b.get("sha1") and a["sha1"] != b["sha1"]:
        out.append("content")
    if a.get("target") != b.get("target"):
        out.append("target")
    # 只有两边都记录了权限/uid 时才比较，避免与手工解包的目录对比时全量误报
    if "mode" in a and "mode" in b and a["mode"] != b["mode"]:
        out.append("mode")
        if (a["mode"] ^ b["mode"]) & 0o6000:
            out.append("suid")
    if "uid" in a and "uid" in b and a["uid"] != b["uid"]:
        out.append("uid")
    return out


def diff_rootfs(path_a: str, path_b: str, max_items: int = MAX_DIFF_ITEMS):
    """对比两个已解包的根文件系统目录（旧 → 新），返回结构化差异与文本报告。"""
    a_root = Path(str(path_a or "")).expanduser()
    b_root = Path(str(path_b or "")).expanduser()
    for label, p in (("旧版本", a_root), ("新版本", b_root)):
        if not p.is_dir():
            raise RuntimeError(f"{label}目录不存在：{p}")
    max_items = max(10, min(int(max_items or MAX_DIFF_ITEMS), 2000))
    budget_a, budget_b = [MAX_HASH_TOTAL], [MAX_HASH_TOTAL]
    state = {"truncated": False}
    a = _collect_tree(a_root, budget_a, state)
    b = _collect_tree(b_root, budget_b, state)

    added, removed, changed = [], [], []
    same = 0
    for rel, ia in a.items():
        ib = b.get(rel)
        if ib is None:
            removed.append(rel)
            continue
        if ia.get("type") != ib.get("type"):
            changed.append({"path": rel, "type": "type",
                            "a": ia.get("type"), "b": ib.get("type"),
                            "changes": ["type"]})
            continue
        if ia.get("type") == "dir":
            same += 1
            continue
        diffs = _meta_changes(ia, ib)
        if diffs:
            changed.append({"path": rel, "type": ia.get("type"),
                            "size_a": ia.get("size"), "size_b": ib.get("size"),
                            "changes": diffs, "note": _diff_note(diffs),
                            "mode_a": ia.get("mode"), "mode_b": ib.get("mode"),
                            "uid_a": ia.get("uid"), "uid_b": ib.get("uid")})
        else:
            same += 1
    for rel in b:
        if rel not in a:
            added.append(rel)

    # 重命名候选：内容哈希相同的“删除 + 新增”
    def hashed(items, tree):
        out = {}
        for rel in items:
            it = tree.get(rel) or {}
            if it.get("type") == "file" and it.get("sha1") and it.get("size"):
                out.setdefault(it["sha1"], []).append(rel)
        return out
    rem_hash = hashed(removed, a)
    add_hash = hashed(added, b)
    renamed = []
    for digest, olds in rem_hash.items():
        news = add_hash.get(digest) or []
        if len(olds) == 1 and len(news) == 1:
            renamed.append({"from": olds[0], "to": news[0],
                            "size": a[olds[0]].get("size")})
    renamed_from = {r["from"] for r in renamed}
    renamed_to = {r["to"] for r in renamed}
    removed = [r for r in removed if r not in renamed_from]
    added = [r for r in added if r not in renamed_to]

    def count_types(tree):
        files = sum(1 for v in tree.values() if v.get("type") == "file")
        dirs = sum(1 for v in tree.values() if v.get("type") == "dir")
        links = sum(1 for v in tree.values() if v.get("type") == "link")
        return files, dirs, links

    af, ad, al = count_types(a)
    bf, bd, bl = count_types(b)
    suid = [c["path"] for c in changed if "suid" in c.get("changes", [])]

    summary = {
        "files_a": af, "files_b": bf, "dirs_a": ad, "dirs_b": bd,
        "links_a": al, "links_b": bl, "same": same,
        "added": len(added), "removed": len(removed),
        "changed": len(changed), "renamed": len(renamed),
        "suid_changed": len(suid),
    }

    def trim(items):
        total = len(items)
        return items[:max_items], total > max_items

    added_cut, added_more = trim(added)
    removed_cut, removed_more = trim(removed)
    changed_cut, changed_more = trim(changed)

    lines = [
        "根文件系统版本对比（旧 → 新）",
        f"旧版本: {a_root}",
        f"新版本: {b_root}",
        "",
        f"文件 {summary['files_a']} → {summary['files_b']}（{summary['files_b'] - summary['files_a']:+d}）"
        f" · 目录 {summary['dirs_a']} → {summary['dirs_b']}"
        f" · 符号链接 {summary['links_a']} → {summary['links_b']}",
        f"新增 {summary['added']} · 删除 {summary['removed']} · 修改 {summary['changed']}"
        f" · 重命名 {summary['renamed']} · 相同 {summary['same']}"
        + (f" · SUID/SGID 变化 {summary['suid_changed']}" if summary["suid_changed"] else ""),
    ]
    if state["truncated"]:
        lines.append("注意：文件数超过上限，结果已截断")
    for title, items, more in (("新增", added_cut, added_more),
                               ("删除", removed_cut, removed_more)):
        if not items:
            continue
        lines += ["", f"== {title}（{summary['added'] if title == '新增' else summary['removed']}）=="]
        for rel in items[:max_items]:
            rel = rel.replace("\\", "/")
            lines.append(("+ " if title == "新增" else "- ") + rel)
        if more:
            lines.append(f"…（还有更多，仅显示前 {max_items} 条）")
    if changed_cut:
        lines += ["", f"== 修改（{summary['changed']}）=="]
        for c in changed_cut:
            extra = []
            if c.get("size_a") != c.get("size_b"):
                extra.append(f"{c.get('size_a')}→{c.get('size_b')} 字节")
            if "suid" in c.get("changes", []):
                extra.append("SUID/SGID 变化")
            elif "mode" in c.get("changes", []):
                extra.append("权限变化")
            if "uid" in c.get("changes", []):
                extra.append(f"uid {c.get('uid_a')}→{c.get('uid_b')}")
            if c.get("type") != "file":
                extra.append(str(c.get("type")))
            lines.append("* " + c["path"] + ("（" + "；".join(extra) + "）" if extra else ""))
        if changed_more:
            lines.append(f"…（还有更多，仅显示前 {max_items} 条）")
    if renamed:
        lines += ["", f"== 重命名（{len(renamed)}）=="]
        for r in renamed[:max_items]:
            lines.append(f"~ {r['from']} → {r['to']}")
    if not (added or removed or changed or renamed):
        lines += ["", "两个目录内容一致（按大小、SHA-1、权限与链接目标比较）"]

    return {
        "a": str(a_root), "b": str(b_root), "summary": summary,
        "added": added_cut, "removed": removed_cut, "changed": changed_cut,
        "renamed": renamed[:max_items],
        "truncated": bool(state["truncated"] or added_more or removed_more or changed_more),
        "text": "\n".join(lines),
    }
