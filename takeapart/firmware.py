"""Firmware signature scanning and carving, standard library only."""

from bisect import bisect_right
import bz2
import copy
import stat
import hashlib
import io
import json
import lzma
import math
import mmap
import re
import os
import shutil
import struct
import tarfile
import tempfile
import threading
import time
import zipfile
import zlib

from collections import Counter
from pathlib import Path

from . import fwcontainers, fwmagic, rootfs
from .runtime_paths import app_data_dir, rootfs_path

MAX_SCAN = 512 * 1024 * 1024
MAX_BUFFERED_ROOTFS = 512 * 1024 * 1024
MAX_HITS = 300
PER_SIGNATURE_HITS = 80
_STRUCTURAL_KINDS = frozenset({
    "mbr", "gpt", "fip", "macho",
    "rkfw", "rkaf", "fit", "ubi", "android_sparse", "ext", "squashfs",
    "cramfs", "romfs", "jffs2", "ubifs", "fat", "uimage", "tar", "zip", "cpio", "ar",
})
_STRUCTURAL_PRIORITY = {
    "mbr": 0, "gpt": 0, "fip": 0, "macho": 2,
    "rkfw": 0, "rkaf": 1, "fit": 2, "ubi": 3, "android_sparse": 4,
    "uimage": 5, "ext": 6, "squashfs": 7, "cramfs": 8, "romfs": 8, "jffs2": 9,
    "ubifs": 10, "fat": 11, "tar": 12, "zip": 13, "cpio": 14, "ar": 15,
}
MAX_DEEP = 32 * 1024 * 1024
DEFAULT_DEEP = 8 * 1024 * 1024
MAX_UNPACK = 512 * 1024 * 1024
MAX_FILES = 10000
MAX_ARCHIVE_SECONDS = 60
MAX_ARCHIVE_RATIO = 1000
STREAM_RATIO_GRACE = 32 << 20
# This is a disk-output guard. Individual readers still enforce their much
# smaller in-memory/decompression limits. Keep it high enough that a legitimate
# multi-part firmware can be inspected after previous results are retained.
MAX_FW_OUTPUT_TOTAL = 8 * 1024 ** 3
MAX_FW_OUTPUT_ENTRIES = 100_000

class _ResultCache:
    """Keep I/O outside the lock and invalidate pending writes on clear()."""

    def __init__(self, limit):
        self.limit = limit
        self.lock = threading.Lock()
        self.entries = {}
        self.epoch = 0

    def __len__(self):
        with self.lock:
            return len(self.entries)

    def lookup(self, key):
        with self.lock:
            return self.epoch, self.entries.get(key)

    def store(self, epoch, key, value):
        with self.lock:
            if epoch != self.epoch:
                return
            if len(self.entries) >= self.limit and key not in self.entries:
                self.entries.pop(next(iter(self.entries)))
            self.entries[key] = value

    def clear(self):
        with self.lock:
            self.epoch += 1
            self.entries.clear()


_SCAN_CACHE = _ResultCache(4)
_DEEP_CACHE = _ResultCache(4)
_STREAM_CACHE = _ResultCache(128)
_TREE_CACHE = _ResultCache(32)
_EXTRACT_LOCK = threading.Lock()


def clear_caches():
    """释放扫描缓存和解压复用索引，保留已提取的文件。"""
    for cache in (_SCAN_CACHE, _DEEP_CACHE, _STREAM_CACHE, _TREE_CACHE):
        cache.clear()


def firmware_output_dir():
    """Return the private directory used for carved/decompressed firmware data.

    Keeping this path in one helper avoids callers rebuilding the output path
    independently.  The directory is deliberately under the application data
    root, rather than beside an input image.
    """
    return app_data_dir(Path(__file__).resolve().parent.parent) / "fw"


def _is_reparse_or_link(info):
    """Detect POSIX links and Windows reparse points without following them."""
    attrs = int(getattr(info, "st_file_attributes", 0) or 0)
    reparse = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    return bool(stat.S_ISLNK(info.st_mode) or
                getattr(info, "st_reparse_tag", 0) or (attrs & reparse))


def _remove_tree_no_follow(path):
    """Delete one owned tree while treating links/junctions as leaf entries."""
    path = Path(path)
    try:
        info = path.lstat()
    except OSError:
        return 0, 0
    if _is_reparse_or_link(info):
        try:
            path.unlink()
        except OSError:
            pass
        return 1, 0
    if not stat.S_ISDIR(info.st_mode):
        try:
            path.unlink()
        except OSError:
            pass
        return 1, int(info.st_size) if stat.S_ISREG(info.st_mode) else 0
    removed = total = 0
    try:
        with os.scandir(path) as it:
            children = [Path(entry.path) for entry in it]
    except OSError:
        children = []
    for child in children:
        r, size = _remove_tree_no_follow(child)
        removed += r
        total += size
    try:
        path.rmdir()
    except OSError:
        pass
    return removed + 1, total


def purge_firmware_outputs(*, keep=False, target_path=None):
    """Remove extracted firmware artifacts owned by this process.

    Firmware extraction can materialize plaintext files, including decrypted
    UBIFS entries.  The desktop/server lifecycle calls this on shutdown so a
    normal exit does not leave sensitive output behind.  ``keep=True`` is an
    explicit opt-out for controlled export workflows.  When ``target_path``
    is supplied, only that direct child of the application-owned ``fw``
    directory is removed.  This keeps a one-shot CLI cleanup from deleting a
    concurrent GUI session's extraction.  Without a target, all direct
    children are removed for the application shutdown lifecycle.  Symlinks and
    reparse points are unlinked without following them.
    """
    if keep or str(os.environ.get("TAKEAPART_KEEP_FW_OUTPUTS") or "").strip().lower() in {
        "1", "true", "yes", "on"
    }:
        return {"removed": 0, "bytes": 0, "kept": True}
    root = firmware_output_dir()
    target = None
    if target_path is not None:
        try:
            root_abs = os.path.normcase(os.path.abspath(os.fspath(root)))
            target_abs = os.path.normcase(os.path.abspath(os.fspath(target_path)))
            # Extraction allocates every result as a direct child.  Requiring
            # that shape prevents a caller from turning this helper into a
            # recursive arbitrary-path deleter, even when the path is below fw.
            if target_abs == root_abs or os.path.dirname(target_abs) != root_abs:
                return {"removed": 0, "bytes": 0, "kept": False,
                        "skipped": "目标不在 fw 直接子项范围内"}
            target = Path(target_abs)
        except (TypeError, ValueError, OSError):
            return {"removed": 0, "bytes": 0, "kept": False,
                    "skipped": "目标路径无效"}
    try:
        root.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(root):
            root_info = root.lstat()
            if _is_reparse_or_link(root_info) or not stat.S_ISDIR(root_info.st_mode):
                return {"removed": 0, "bytes": 0, "kept": False,
                        "skipped": "fw 不是普通目录"}
        else:
            root.mkdir()
    except OSError:
        return {"removed": 0, "bytes": 0, "kept": False}
    if target is not None:
        removed, total = _remove_tree_no_follow(target)
        return {"removed": removed, "bytes": total, "kept": False,
                "target": str(target)}
    removed = total = 0
    try:
        with os.scandir(root) as it:
            entries = [Path(entry.path) for entry in it]
    except OSError:
        return {"removed": 0, "bytes": 0, "kept": False}
    for entry in entries:
        r, size = _remove_tree_no_follow(entry)
        removed += r
        total += size
    return {"removed": removed, "bytes": total, "kept": False}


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
    ("ar", "ar archive", b"!<arch>\n", 0, None),
    ("pdf", "PDF", b"%PDF-", 0, None),
    ("romfs", "ROMFS", b"-rom1fs-", 0, None),
    ("arcadyan", "Arcadyan", b"\x00\xd5\x08\x00", 0x68, None),
    ("yaffs2", "YAFFS object", b"\0\0\0\1\0\0\0\xff\xff", 1, None),
    ("kernel", "Linux ARM64 Image", b"ARM\x64", 56, None),
    ("kernel", "Linux EFI zImage (LoongArch)", b"MZ\x00\x00zimg", 0, None),
    ("elf", "ELF", b"\x7fELF", 0, None),
    ("macho", "Mach-O", b"\xcf\xfa\xed\xfe", 0, None),
    ("macho", "Mach-O", b"\xce\xfa\xed\xfe", 0, None),
    ("macho", "Mach-O", b"\xfe\xed\xfa\xcf", 0, None),
    ("macho", "Mach-O", b"\xfe\xed\xfa\xce", 0, None),
    ("macho", "Mach-O universal", b"\xca\xfe\xba\xbe", 0, None),
    ("macho", "Mach-O universal", b"\xbe\xba\xfe\xca", 0, None),
    ("macho", "Mach-O universal 64", b"\xca\xfe\xba\xbf", 0, None),
    ("macho", "Mach-O universal 64", b"\xbf\xba\xfe\xca", 0, None),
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
    ("rkfw", "Rockchip RKFW (update.img)", b"RKFW", 0, None),
    ("rkaf", "Rockchip RKAF", b"RKAF", 0, None),
    ("android_sparse", "Android Sparse", b"\x3a\xff\x26\xed", 0, None),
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
    "romfs": "romfs.img", "jffs2": "jffs2.img", "ubifs": "ubifs.img", "ubi": "ubi.img",
    "ext": "ext.img", "fat": "fat.img", "cpio": "cpio", "tar": "tar", "ar": "ar",
    "uimage": "uimage.bin", "dtb": "dtb", "android_boot": "boot.img", "trx": "trx.bin",
    "macho": "macho",
    "png": "png", "zip": "zip", "7z": "7z", "rar": "rar", "pdf": "pdf",
}


def _elf_label(data, pos):
    if pos + 20 > len(data):
        return "ELF"
    cls, = struct.unpack_from("<B", data, pos + 4)
    endian = "<" if data[pos + 5] == 1 else ">"
    mach, = struct.unpack_from(endian + "H", data, pos + 18)
    bits = 64 if cls == 2 else 32
    return f"ELF{bits} {ELF_MACHINES.get(mach, hex(mach))}"


def _pe_ok(data, pos, read_abs=None):
    if pos + 0x40 > len(data):
        if read_abs is None:
            return False
        head = read_abs(pos, 0x40)
        if len(head) < 0x40:
            return False
        e_lfanew, = struct.unpack_from("<I", head, 0x3C)
        if not (0 <= e_lfanew < 0x10000000):
            return False
        return read_abs(pos + e_lfanew, 4) == b"PE\x00\x00"
    e_lfanew, = struct.unpack_from("<I", data, pos + 0x3C)
    if not (0 <= e_lfanew < 0x10000000):
        return False
    off = pos + e_lfanew
    if off + 4 <= len(data):
        return data[off:off + 4] == b"PE\x00\x00"
    return read_abs is not None and read_abs(off, 4) == b"PE\x00\x00"


_MACHO_MAGIC = {
    b"\xce\xfa\xed\xfe": ("little", 32),
    b"\xfe\xed\xfa\xce": ("big", 32),
    b"\xcf\xfa\xed\xfe": ("little", 64),
    b"\xfe\xed\xfa\xcf": ("big", 64),
}
_MACHO_CPU = {
    7: "x86",
    0x01000007: "x86-64",
    12: "arm",
    0x0100000C: "arm64",
    18: "ppc",
    0x01000012: "arm64_32",
    0x0200000C: "arm64_32",
}


def _macho_header_ok(data, pos, read_abs=None):
    """Validate a Mach-O or fat/universal header without trusting offsets."""
    head = data[pos:pos + 32]
    if len(head) < 8 and read_abs is not None:
        head = read_abs(pos, 32)
    if len(head) < 8:
        return False
    magic = bytes(head[:4])
    fat_specs = {
        b"\xca\xfe\xba\xbe": (">", 20, 4),  # FAT_MAGIC
        b"\xbe\xba\xfe\xca": ("<", 20, 4),  # FAT_CIGAM
        b"\xca\xfe\xba\xbf": (">", 32, 8),  # FAT_MAGIC_64
        b"\xbf\xba\xfe\xca": ("<", 32, 8),  # FAT_CIGAM_64
    }
    if magic in fat_specs:
        order, record_size, width = fat_specs[magic]
        nfat = struct.unpack_from(order + "I", head, 4)[0]
        table_size = 8 + nfat * record_size
        if not 0 < nfat <= 32 or table_size > 4096:
            return False
        if len(head) < table_size:
            if read_abs is None:
                return False
            head = read_abs(pos, table_size)
        if len(head) < table_size:
            return False
        for index in range(nfat):
            record = head[8 + index * record_size:8 + (index + 1) * record_size]
            if len(record) < record_size:
                return False
            payload_off = int.from_bytes(record[8:8 + width], "big" if order == ">" else "little")
            payload_size = int.from_bytes(record[8 + width:8 + width * 2],
                                          "big" if order == ">" else "little")
            if payload_size <= 0 or payload_off > (1 << 63) or payload_size > (1 << 63) - payload_off:
                return False
            if read_abs is not None and len(read_abs(pos + payload_off + payload_size - 1, 1)) != 1:
                return False
        return True
    spec = _MACHO_MAGIC.get(magic)
    if spec is None or len(head) < (32 if spec[1] == 64 else 28):
        return False
    order, bits = spec
    endian = "<" if order == "little" else ">"
    cputype, _subtype, _filetype, ncmds, sizeofcmds = struct.unpack_from(
        endian + "IIIII", head, 4)
    if cputype not in _MACHO_CPU or not 0 < ncmds <= 4096 or sizeofcmds > 64 * 1024 * 1024:
        return False
    if read_abs is not None:
        commands = read_abs(pos + (32 if bits == 64 else 28), sizeofcmds)
        return len(commands) == sizeofcmds
    return len(data) - pos >= (32 if bits == 64 else 28) + sizeofcmds


def _macho_label(data, pos, read_abs=None):
    head = data[pos:pos + 16]
    if len(head) < 16 and read_abs is not None:
        head = read_abs(pos, 16)
    if len(head) < 8:
        return "Mach-O"
    spec = _MACHO_MAGIC.get(bytes(head[:4]))
    if spec is None:
        return "Mach-O universal"
    order, bits = spec
    endian = "<" if order == "little" else ">"
    cpu = struct.unpack_from(endian + "I", head, 4)[0]
    return f"Mach-O{bits} {_MACHO_CPU.get(cpu, hex(cpu))}"


def _jffs2_ok(data, pos, little):
    if pos + 12 > len(data):
        return False
    typ, length, crc = struct.unpack_from(("<" if little else ">") + "HII", data, pos + 2)
    # Clean markers and padding alone are common constants in flash utilities.
    if typ in (0x2003, 0x2004):
        nxt = pos + ((length + 3) & ~3)
        if length < 12 or nxt+12 > len(data) or data[nxt:nxt+2] != data[pos:pos+2]:
            return False
    return (typ in (0xe001, 0xe002, 0x2003, 0x2004, 0x2006, 0xe008, 0xe009)
            and length >= 12 and zlib.crc32(data[pos:pos + 8], 0xffffffff) ^ 0xffffffff == crc)


def _fit_header(head):
    if len(head) < 40 or head[:4] != b"\xd0\x0d\xfe\xed":
        return False
    total, tree = struct.unpack_from(">II", head, 4)
    return 40 <= tree < total and b"\0\0\0\x01images\0" in head[tree:total]


def _entropy(data):
    if len(data) > 32 * 1024 * 1024:
        step = len(data) // (32 * 1024 * 1024) + 1
        data = data[::step]
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((n / total) * math.log2(n / total) for n in counts.values()), 2)


def _entropy_counts(counts):
    total = sum(counts.values())
    if not total:
        return 0.0
    return round(-sum((n / total) * math.log2(n / total) for n in counts.values()), 2)


_SCAN_CHUNK = 8 * 1024 * 1024
_SCAN_OVERLAP = 4096  # 块前后重叠：覆盖 anchor 最大 0x438 与头字段读取 0x41C


class _FileWindow:
    """只读文件窗口视图：给容器去重按需读取，避免把整个扫描窗口读进内存。"""

    def __init__(self, path, start, length):
        self._path = str(path)
        self._start = int(start)
        self._len = max(0, int(length))
        self._f = None
        self._cache_off = -1
        self._cache = b""

    def __len__(self):
        return self._len

    def _fh(self):
        if self._f is None:
            self._f = open(self._path, "rb")
        return self._f

    def _read(self, off, n):
        if n <= 0 or off >= self._len:
            return b""
        off = max(0, off)
        n = min(n, self._len - off)
        if not (self._cache_off <= off and off + n <= self._cache_off + len(self._cache)):
            block = max(n, 1 << 20)
            fh = self._fh()
            fh.seek(self._start + off)
            self._cache = fh.read(min(block, self._len - off))
            self._cache_off = off
            if len(self._cache) < n:
                fh.seek(self._start + off)
                self._cache = fh.read(n)
        a = off - self._cache_off
        return self._cache[a:a + n]

    def __getitem__(self, key):
        if isinstance(key, slice):
            start, stop, step = key.indices(self._len)
            if step != 1:
                return bytes(self[i] for i in range(start, stop, step))
            return self._read(start, max(0, stop - start))
        if key < 0:
            key += self._len
        if key < 0 or key >= self._len:
            raise IndexError(key)
        return self._read(key, 1)[0]

    def find(self, sub, start=0, end=None):
        if not sub:
            return max(0, start)
        end = self._len if end is None else min(end, self._len)
        pos = max(0, start)
        overlap = b""
        while pos < end:
            block = self._read(pos, min(1 << 20, end - pos))
            if not block:
                break
            data = overlap + block
            idx = data.find(sub)
            if idx >= 0:
                at = pos - len(overlap) + idx
                if at < end:
                    return at
            overlap = data[-len(sub):] if len(data) >= len(sub) else data
            pos += len(block)
        return -1

    def close(self):
        if self._f is not None:
            try:
                self._f.close()
            except OSError:
                pass
            self._f = None


class _ImageWindow:
    """Read-only mapping; slices return bytes, so no views outlive the file."""
    def __init__(self, f, offset, length):
        self.start = offset % mmap.ALLOCATIONGRANULARITY
        self.length = length
        self.mapping = mmap.mmap(f.fileno(), self.start + length, access=mmap.ACCESS_READ,
                                 offset=offset - self.start)

    def __len__(self):
        return self.length

    def __getitem__(self, key):
        if isinstance(key, slice):
            start, stop, step = key.indices(self.length)
            return self.mapping[self.start + start:self.start + stop:step]
        if not 0 <= key < self.length:
            raise IndexError
        return self.mapping[self.start + key]

    def find(self, value, pos=0):
        result = self.mapping.find(value, self.start + pos)
        return result - self.start if result >= 0 else -1


def _fdt_header_ok(buf, off, read_abs=None):
    """Validate a 40-byte Devicetree (FDT) header to suppress 4-byte magic noise."""
    head = buf[off:off + 40]
    if len(head) < 40 and read_abs is not None:
        head = read_abs(off, 40)
    if len(head) < 40 or head[:4] != b"\xd0\x0d\xfe\xed":
        return False
    (_magic, totalsize, off_struct, off_strings, off_rsv,
     version, last_comp, _boot_cpu, size_strings, size_struct) = struct.unpack_from(">10I", head, 0)
    if not (40 <= totalsize <= 8 * 1024 * 1024):
        return False
    if not (16 <= version <= 17) or last_comp > version:
        return False
    if not (40 <= off_rsv < totalsize) or (off_rsv & 7):
        return False
    if not (40 <= off_struct < totalsize) or (off_struct & 3):
        return False
    if not (40 <= off_strings <= totalsize):
        return False
    if off_strings + size_strings > totalsize:
        return False
    if version >= 17 and (size_struct < 4 or off_struct + size_struct > totalsize):
        return False
    tok_off = off + off_struct
    tok = b""
    if tok_off + 4 <= len(buf):
        tok = buf[tok_off:tok_off + 4]
    elif read_abs is not None:
        tok = read_abs(tok_off, 4)
    if len(tok) == 4 and tok not in (b"\x00\x00\x00\x01", b"\x00\x00\x00\x04"):
        return False
    return True


def _candidate_ok(kind, buf, off, read_abs=None):
    """Validate short signatures before applying the per-format hit quota."""
    left = len(buf) - off
    if off < 0:
        return False
    if kind in ("dtb", "fit"):
        return _fdt_header_ok(buf, off, read_abs)
    if kind == "android_sparse":
        head = buf[off:off + 28]
        if len(head) < 28 and read_abs is not None:
            head = read_abs(off, 28)
        if len(head) < 28:
            return False
        magic, major, minor, fhdr, chdr, blksz, tblks, tchunks = struct.unpack_from("<I4H3I", head, 0)
        return (magic == 0xED26FF3A and major == 1 and minor <= 1
                and 28 <= fhdr <= 256 and 12 <= chdr <= 256
                and 512 <= blksz <= 16 * 1024 * 1024 and (blksz & 3) == 0
                and tblks > 0 and tchunks > 0)
    if kind == "zip":
        # Local records can occur inside other files. Reject reserved flags,
        # unknown compression methods, invalid version/name bounds, and NUL
        # bytes inside filenames without requiring the central directory here.
        h = buf[off:off + 94]
        if len(h) < 30 and read_abs:
            h = read_abs(off, 94)
        if len(h) < 30 or h[:4] != b"PK\x03\x04":
            return False
        ver_needed, flags, method = struct.unpack_from("<HHH", h, 4)
        name_len = struct.unpack_from("<H", h, 26)[0]
        if not (1 <= (ver_needed & 0xFF) <= 100):
            return False
        if flags & 0xC000:
            return False
        if method not in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 19, 20, 93, 95, 96, 97, 98, 99):
            return False
        if not (1 <= name_len <= 4096):
            return False
        name_sample = h[30:30 + min(name_len, 64)]
        if len(name_sample) < min(name_len, 64) and read_abs:
            name_sample = read_abs(off + 30, min(name_len, 64))
        if len(name_sample) < min(name_len, 64) or b"\x00" in name_sample:
            return False
        return True
    if kind == "android_boot":
        head = buf[off:off + 44]
        if len(head) < 44 and read_abs is not None:
            head = read_abs(off, 44)
        if len(head) < 44 or head[:8] != b"ANDROID!":
            return False
        vals = struct.unpack_from("<9I", head, 8)
        kernel_size, page_size, header_ver = vals[0], vals[7], vals[8]
        if kernel_size <= 0:
            return False
        if header_ver in (3, 4):
            return vals[3] == (1580 if header_ver == 3 else 1584)
        return (header_ver <= 2 and 512 <= page_size <= 65536
                and (page_size & (page_size - 1)) == 0)
    if kind == "trx":
        head = buf[off:off + 28]
        if len(head) < 28 and read_abs is not None:
            head = read_abs(off, 28)
        if len(head) < 28 or head[:4] != b"HDR0":
            return False
        length, _crc, _flags, version = struct.unpack_from("<IIHH", head, 4)
        return version in (1, 2) and 28 <= length <= MAX_UNPACK
    if kind == "ar":
        return fwmagic.ar_header_ok(buf, off, read_abs)
    if kind == "pdf":
        return bool(re.match(rb"[12]\.\d[\r\n]", buf[off+5:off+9]))
    if kind == "arcadyan":
        return left >= 108 and all(buf[off:off+4])
    if kind == "yaffs2":
        if left < 512:
            return False
        if (buf[off+1:off+4] == b"\0\0\0" and 1 <= buf[off] <= 5
                and buf[off+4:off+10] == b"\1\0\0\0\xff\xff"):
            order, typ = "<", buf[off]
        elif (buf[off:off+3] == b"\0\0\0" and 1 <= buf[off+3] <= 5
                and buf[off+4:off+10] == b"\0\0\0\1\xff\xff"):
            order, typ = ">", buf[off+3]
        else:
            return False
        name_raw = buf[off+10:off+266]
        nul = name_raw.find(b"\0")
        if nul < 0:
            return False
        name = name_raw[:nul]
        if not name:
            if typ != 3:
                return False
        else:
            if any(b < 0x20 or b in (0x2f, 0x5c, 0x7f, 0xff) for b in name):
                return False
            try:
                name.decode("utf-8")
            except UnicodeDecodeError:
                return False
        if any(b not in (0x00, 0xFF) for b in name_raw[nul:]):
            return False
        if buf[off+266:off+268] not in (b"\xff\xff", b"\x00\x00"):
            return False
        mode = struct.unpack_from(order + "I", buf, off + 268)[0]
        if mode > 0xFFFF:
            return False
        fmt = mode & 0xF000
        if typ == 1:
            return fmt == 0x8000
        if typ == 2:
            return fmt == 0xA000
        if typ == 3:
            return fmt == 0x4000 or (not name and mode == 0)
        if typ == 4:
            return fmt in (0, 0x8000)
        return fmt in (0x1000, 0x2000, 0x6000, 0xC000)
    if kind == "romfs":
        if left < 32:
            return False
        n = min(512, int.from_bytes(buf[off+8:off+12], "big"))
        return (32 <= n <= left and n % 4 == 0 and
                sum(struct.unpack_from(">%dI" % (n//4), buf, off)) % 2**32 == 0)
    if kind == "macho":
        return _macho_header_ok(buf, off, read_abs)
    if kind in ("kernel", "pe"):
        from .cfg_core import is_arm64_image
        zboot = buf[off:off+8] == b"MZ\x00\x00zimg"
        if kind == "kernel":
            return zboot or is_arm64_image(buf[off:off+64])
        return not zboot and is_arm64_image(buf[off:off+64]) is False and _pe_ok(buf, off, read_abs)
    if kind == "ext":
        sb = off + 1024
        if left < 2048 or buf[sb+56:sb+58] != b"\x53\xef":
            return False
        log = struct.unpack_from("<I", buf, sb+24)[0]
        inode = struct.unpack_from("<H", buf, sb+88)[0] if struct.unpack_from("<I", buf, sb+76)[0] else 128
        return (log <= 6 and 128 <= inode <= (1024 << log) and not inode & (inode-1)
                and all(struct.unpack_from("<I", buf, sb+n)[0] for n in (0, 4, 32, 40)))
    if kind == "squashfs":
        if left < 96 or buf[off:off+4] not in (b"hsqs", b"sqsh"):
            return False
        order = "<" if buf[off:off+4] == b"hsqs" else ">"
        count, _, block, _, codec, log, _, _, major, minor, _, used = struct.unpack_from(
            order + "IIIIHHHHHHQQ", buf, off+4)
        return (count > 0 and (major, minor) == (4, 0) and 12 <= log <= 20
                and block == 1 << log and 1 <= codec <= 6 and used >= 96
                and all(96 <= n < used for n in struct.unpack_from(order+"QQ", buf, off+64)))
    if kind == "ubi":
        from .ubi import crc_ok
        return left >= 64 and buf[off:off+5] == b"UBI#\x01" and crc_ok(buf[off:off+64])
    if kind == "jffs2":
        return (buf[off:off+2] in (b"\x85\x19", b"\x19\x85")
                and _jffs2_ok(buf, off, buf[off:off+2] == b"\x85\x19"))
    if kind == "fat":
        if left < 512 or buf[off+510:off+512] != b"\x55\xaa" or buf[off] not in (0xeb, 0xe9):
            return False
        sector, cluster, reserved, fats = struct.unpack_from("<HBHB", buf, off+11)
        return (sector in (512, 1024, 2048, 4096) and cluster in (1, 2, 4, 8, 16, 32, 64, 128)
                and reserved and fats in (1, 2) and (buf[off+54:off+59] in (b"FAT12", b"FAT16")
                                                    or buf[off+82:off+87] == b"FAT32"))
    if kind == "cramfs":
        return left >= 76 and buf[off+16:off+32] == b"Compressed ROMFS"
    if kind == "cpio":
        fields = buf[off+6:off+110]
        if len(fields) != 104 or any(c not in b"0123456789abcdefABCDEF" for c in fields):
            return False
        length = int(fields[88:96], 16)
        return 1 <= length <= 4096 and left >= 110+length and buf[off+109+length] == 0
    if kind == "xz":
        return (left >= 12 and buf[off:off+7] == b"\xfd7zXZ\x00\x00" and buf[off+7] in (0,1,4,10)
                and zlib.crc32(buf[off+6:off+8]) == struct.unpack_from("<I", buf, off+8)[0])
    if kind == "elf":
        return (left >= 52 and buf[off+4] in (1, 2) and buf[off+5] in (1, 2)
                and buf[off+6] == 1)
    if kind == "lz4":
        return (left >= 7 and buf[off+4] & 0xc2 == 0x40
                and buf[off+5] in (0x40, 0x50, 0x60, 0x70))
    if kind == "uimage":
        if left < 64:
            return False
        header = bytearray(buf[off:off+64])
        expected, = struct.unpack_from(">I", header, 4)
        header[4:8] = bytes(4)
        return zlib.crc32(header) == expected
    if kind == "bzip2":
        return (left >= 10 and 49 <= buf[off+3] <= 57
                and buf[off+4:off+10] in (b"1AY&SY", b"\x17\x72\x45\x38\x50\x90"))
    if kind == "gzip":
        if left < 18 or buf[off+3] & 0xe0:
            return False
        try:
            dec = zlib.decompressobj(31)
            size = 131072 if buf[off+3] & 0x1c else 4096
            sample = read_abs(off, size) if read_abs else buf[off:off+size]
            return bool(dec.decompress(sample, 4096) or dec.eof)
        except zlib.error:
            return False
    if kind == "tar":
        # ``ustar`` is a weak five-byte marker and appears frequently inside
        # model weights. Require the POSIX header checksum before exposing a
        # tar hit or invoking container de-duplication.
        return fwmagic._tar_header_ok(buf, off)
    return True


def _legacy_squashfs_version(buf, off=0):
    if off < 0 or off + 32 > len(buf):
        return None
    magic = buf[off:off + 4]
    if magic not in (b"sqsh", b"hsqs"):
        return None
    order = ">" if magic == b"sqsh" else "<"
    inodes = struct.unpack_from(order + "I", buf, off + 4)[0]
    major, minor = struct.unpack_from(order + "HH", buf, off + 28)
    if inodes > 0 and major in (1, 2, 3) and minor < 100:
        return (major, minor)
    return None


def _scan_notice(result, length, offset, prefix=b"", legacy_squashfs=None):
    ver = _legacy_squashfs_version(prefix, 0)
    if ver is not None:
        result["notice"] = f"检测到 SquashFS {ver[0]}.{ver[1]}，当前仅支持解包 4.0。"
        result["suspected_encrypted"] = False
        return
    if legacy_squashfs is not None:
        sq_off, major, minor = legacy_squashfs
        if sq_off == offset:
            result["notice"] = f"检测到 SquashFS {major}.{minor}，当前仅支持解包 4.0。"
            result["suspected_encrypted"] = False
            return
        if not result.get("hits"):
            result["notice"] = f"在 0x{sq_off:x} 检测到 SquashFS {major}.{minor}，当前仅支持解包 4.0。"
            result["suspected_encrypted"] = False
            return
    # An embedded stream or a magic-only match cannot explain the whole
    # window. Only trust a checked header/decoder at the window start.
    checked = {"fip", "mbr", "gpt", "gzip", "bzip2", "uimage", "elf", "ext", "lz4", "macho"}
    if "engine" in result:
        checked.update(("zlib", "xz", "lzma"))
    else:
        checked.update(("pe", "jffs2", "fit"))
    hits = result["hits"]
    suspect = (length >= 65536 and result["entropy"] >= 7.99
               and not any(h["offset"] == offset and h["kind"] in checked for h in hits))
    result["suspected_encrypted"] = suspect
    result["notice"] = ""
    if suspect:
        detail = ("扫描命中仅供参考，候选片段不能确认整个扫描范围的格式。"
                  if hits else "当前范围内未识别出可靠的固件结构。")
        result["notice"] = ("疑似加密或高度压缩。" + detail
                            + "如文件已加密，请先用原配工具解密，再扫描解密后的镜像。")


def _prioritize_hits(hits):
    """Keep structural firmware anchors visible when a large image is noisy.

    A full update image can contain thousands of valid ELF/DTB signatures in a
    rootfs.  The old first-300 truncation was offset-ordered and could hide a
    later ext4 or FIT partition.  Structural containers are selected first,
    while the remaining slots retain the earliest ordinary evidence.
    """
    if len(hits) <= MAX_HITS:
        return hits
    ranked = sorted(
        enumerate(hits),
        key=lambda item: (
            0 if item[1].get("kind") in _STRUCTURAL_KINDS else 1,
            _STRUCTURAL_PRIORITY.get(item[1].get("kind"), 99),
            int(item[1].get("offset") or 0),
            item[0],
        ),
    )
    chosen = [item[1] for item in ranked[:MAX_HITS]]
    chosen.sort(key=lambda h: (int(h.get("offset") or 0), str(h.get("kind") or "")))
    return chosen


def _offset(value):
    if type(value) is not int or value < 0 or value > (1 << 63)-1:
        raise ValueError("偏移必须为非负整数")
    return value


def _gzip_span(stream, base, length):
    """Exclude bytes inside a verified outer deflate stream, preserving any trailer."""
    stream.seek(base)
    if stream.read(3) != b"\x1f\x8b\x08":
        return 0
    stream.seek(base)
    decoder = zlib.decompressobj(31)
    consumed = produced = 0
    try:
        while produced <= MAX_UNPACK:
            chunk = decoder.unconsumed_tail or stream.read(min(65536, length-consumed))
            if not chunk:
                break
            produced += len(decoder.decompress(chunk, 1 << 20))
            consumed += len(chunk) - len(decoder.unconsumed_tail)
            if decoder.eof:
                return stream.tell()-base-len(decoder.unused_data)
    except zlib.error:
        pass
    return 0


def _table_hit(stream, base, length):
    view = fwcontainers.View(stream, base, length)
    kind = fwcontainers.table_kind(view.read(0, min(length, 520)))
    if not kind:
        return []
    try:
        parts = fwcontainers.table_parts(view, kind)
    except RuntimeError:
        return []
    return [dict(kind=kind, offset=base, size=length, label=f"{kind.upper()} ({len(parts)})",
                 partitions=parts)]


class _UbiRanges:
    """Find UBI containers before applying signature quotas to their contents."""

    def __init__(self, end):
        self.end = end
        self.starts, self.stops, self.hits = [], [], []
        self.remaining = 65536
        self.capped = False

    def contains(self, offset):
        i = bisect_right(self.starts, offset) - 1
        return i >= 0 and offset < self.stops[i]

    def collect(self, stream, buf, base, lo, hi):
        from . import ubi
        cursor = max(lo, self.stops[-1] - base if self.stops else 0)
        while cursor < hi:
            at = buf.find(b"UBI#\x01", cursor)
            if at < 0 or at >= hi:
                return
            if self.remaining <= 0 or len(self.hits) >= PER_SIGNATURE_HITS:
                self.capped = True
                return
            self.remaining -= 1
            cursor = at + 5
            pos = base + at
            if pos + 64 > self.end or not _candidate_ok("ubi", buf, at):
                continue
            view = fwcontainers.View(stream, pos, self.end - pos)
            vid, start, seq = struct.unpack_from(">III", buf, at + 16)
            if not 64 <= vid <= start - 64 or start >= 1 << 24 or start > view.length:
                continue
            if ubi.layout_index(view.read(vid, 64)) not in (0, 1):
                continue
            try:
                step, _, _, _ = ubi.geometry(view)
            except RuntimeError:
                continue
            paired = ubi.layout_pair(view, 0, step, vid, start, seq)
            span = step
            while span + 64 <= view.length and self.remaining:
                self.remaining -= 1
                ec = view.read(span, 64)
                if (ec[:5] != b"UBI#\x01" or not ubi.crc_ok(ec)
                        or struct.unpack_from(">III", ec, 16) != (vid, start, seq)):
                    break
                if (paired and span >= 3 * step and span + vid + 64 <= view.length
                        and ubi.layout_index(view.read(span + vid, 64)) == 0
                        and ubi.layout_pair(view, span, step, vid, start, seq)):
                    break
                span += step
            if not self.remaining:
                self.capped = True
            self.starts.append(pos)
            self.stops.append(pos + span)
            # Never use the end of a partial scan as a hard extraction limit.
            length = span if span + 64 <= view.length and self.remaining else 0
            self.hits.append(dict(kind="ubi", offset=pos, src="UBI", size=length,
                                  label="UBI 卷表（先重建逻辑卷）", erase_size=step,
                                  erase_blocks=span // step))
            cursor = at + span


def scan_firmware(path: str, offset: int = 0):
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"文件不存在: {p}")
    st = p.stat()
    size = st.st_size
    offset = _offset(offset)
    if size and offset >= size:
        raise RuntimeError("偏移超出文件范围")
    key = (str(p.resolve()), st.st_dev, st.st_ino, st.st_mtime_ns, size, offset)
    epoch, cached = _SCAN_CACHE.lookup(key)
    if cached is not None:
        return copy.deepcopy(cached)
    window = max(0, min(MAX_SCAN, size - offset)) if size else 0
    truncated = window < (size - offset)
    base = offset

    hits = []
    seen = set()
    found_counts = {}
    capped = False
    counts = Counter()
    prefix = b""
    legacy_squashfs = None
    ubi_ranges = _UbiRanges(offset + window)
    sample_step = max(1, window // (32 * 1024 * 1024))
    if window:
        with p.open("rb") as f:
            hits.extend(_table_hit(f, offset, size-offset))
            gzip_span = _gzip_span(f, offset, window)
            cstart = 0
            while cstart < window:
                cend = min(window, cstart + _SCAN_CHUNK)
                read_start = max(0, cstart - _SCAN_OVERLAP)
                read_end = min(window, cend + _SCAN_OVERLAP)
                f.seek(offset + read_start)
                buf = f.read(read_end - read_start)
                if not buf:
                    break
                if cstart == 0:
                    prefix = buf[:32]
                pos_lo = cstart - read_start
                pos_hi = cend - read_start
                counts.update(memoryview(buf)[pos_lo:pos_hi:sample_step])

                def read_abs(local_off, n, _b=buf, _rs=read_start):
                    # 跨块校验兜底：按 buf 坐标换算成文件绝对偏移读取
                    lo = local_off
                    if 0 <= lo and lo + n <= len(_b):
                        return _b[lo:lo + n]
                    try:
                        f.seek(offset + _rs + lo)
                        return f.read(n)
                    except OSError:
                        return b""

                ubi_ranges.collect(f, buf, offset + read_start,
                                   max(pos_lo, gzip_span - read_start), pos_hi)
                for idx, (kind, label, magic, anchor, _) in enumerate(SIGNATURES):
                    if kind == "ubi":
                        continue
                    got = found_counts.get(idx, 0)
                    if got >= PER_SIGNATURE_HITS:
                        capped = True
                        continue
                    search = pos_lo
                    while got < PER_SIGNATURE_HITS:
                        pos = buf.find(magic, search)
                        if pos < 0 or pos >= pos_hi:
                            break
                        search = pos + 1
                        gpos = read_start + pos
                        if 0 < gpos-anchor < gzip_span:
                            search = max(search, gzip_span-read_start)
                            continue
                        if ubi_ranges.starts and ubi_ranges.contains(offset + gpos - anchor):
                            continue
                        if kind == "jffs2":
                            if (offset + gpos) % 2:
                                continue
                            if not _jffs2_ok(buf, pos, magic == b"\x85\x19"):
                                continue
                        off = pos - anchor
                        if off < 0 or gpos - anchor >= window:
                            continue
                        if not _candidate_ok(kind, buf, off, read_abs):
                            if kind == "squashfs" and legacy_squashfs is None:
                                ver = _legacy_squashfs_version(buf, off)
                                if ver is not None:
                                    legacy_squashfs = (offset + gpos - anchor, ver[0], ver[1])
                            continue
                        if kind == "pe" and not _pe_ok(buf, pos, read_abs=read_abs):
                            continue
                        if kind == "tar" and off + 0x120 > len(buf):
                            continue
                        if kind == "elf":
                            label = _elf_label(buf, pos)
                        elif kind == "macho":
                            label = _macho_label(buf, pos, read_abs)
                        elif kind == "kernel" and buf[pos:pos + 8] == b"MZ\x00\x00zimg":
                            label = "Linux EFI zImage (LoongArch)"
                        actual, title = kind, label
                        if kind == "dtb" and _fit_header(buf[pos:pos + 4096]):
                            actual, title = "fit", "U-Boot FIT (.itb)"
                        if kind == "ubifs":
                            if buf[pos + 20:pos + 21] != b"\x06":
                                continue
                            title = "UBIFS (裸卷)"
                        hit_key = (offset + gpos - anchor, actual)
                        if hit_key in seen:
                            continue
                        seen.add(hit_key)
                        hits.append({
                            "offset": offset + gpos - anchor,
                            "kind": actual,
                            "label": title,
                            "size": min(size - hit_key[0], _declared_size(buf, actual, off)),
                        })
                        got += 1
                        found_counts[idx] = got
                        if got >= PER_SIGNATURE_HITS:
                            capped = True
                            break
                cstart = cend
    hits.extend(ubi_ranges.hits)
    capped |= ubi_ranges.capped
    hits.sort(key=lambda h: (h["offset"], h["kind"]))
    if any(h["kind"] in ("tar", "zip", "cpio", "ar") for h in hits):
        from . import fwmagic
        view = _FileWindow(p, offset, window)
        try:
            hits = fwmagic.dedupe_containers(hits, view, base)
        finally:
            view.close()

    raw_hit_count = len(hits)
    result = {
        "path": str(p),
        "file_size": size,
        "scanned": base + window,
        "truncated": truncated,
        "entropy": _entropy_counts(counts),
        "hits": _prioritize_hits(hits),
        "hit_count": raw_hit_count,
        "hit_truncated": capped or raw_hit_count > MAX_HITS,
    }
    _scan_notice(result, window, offset, prefix, legacy_squashfs=legacy_squashfs)
    if legacy_squashfs is not None and not result.get("notice"):
        sq_off, major, minor = legacy_squashfs
        result["notice"] = f"在 0x{sq_off:x} 检测到 SquashFS {major}.{minor}，当前仅支持解包 4.0。"
    _SCAN_CACHE.store(epoch, key, copy.deepcopy(result))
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
    offset = _offset(offset)
    if offset >= total:
        raise RuntimeError("偏移超出文件范围")
    try:
        want = int(size or DEFAULT_DEEP)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("深度扫描范围必须为非负整数") from exc
    if want < 0:
        raise ValueError("深度扫描范围必须为非负整数")
    want = max(1, min(want, MAX_DEEP, total - offset))
    try:
        max_hits = int(max_hits or 400)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("深度扫描命中数必须为非负整数") from exc
    if max_hits < 0:
        raise ValueError("深度扫描命中数必须为非负整数")
    max_hits = max(1, min(max_hits, 1000))
    key = (str(p.resolve()), st.st_dev, st.st_ino, st.st_mtime_ns, total, offset, want, max_hits)
    epoch, cached = _DEEP_CACHE.lookup(key)
    if cached is not None:
        out = copy.deepcopy(cached)
        out["cached"] = True
        return out

    with p.open("rb") as f:
        f.seek(offset)
        data = f.read(want)
    if not data:
        raise RuntimeError("偏移超出文件范围")
    started = time.monotonic()
    with p.open("rb") as stream:
        tables = _table_hit(stream, offset, total-offset)
        gzip_span = _gzip_span(stream, offset, min(total-offset, MAX_SCAN))
        ubi_ranges = _UbiRanges(offset + len(data))
        ubi_ranges.collect(stream, data, offset, gzip_span, len(data))
    kwargs = {"exclude": ubi_ranges.contains} if ubi_ranges.hits else {}
    candidates = fwmagic.scan(data, base_offset=offset, max_hits=max_hits, **kwargs)
    hits = tables + ubi_ranges.hits + [
        h for h in candidates if h["kind"] != "ubi" and not 0 < h["offset"]-offset < gzip_span
        # Only the quick scanner's kernel signature is ARM64-specific.
        and ((h["kind"] == "kernel" and "arm64" not in h["label"].lower())
             or _candidate_ok(h["kind"], data, h["offset"] - offset))]
    capped = ubi_ranges.capped or len(candidates) >= max_hits or len(hits) > max_hits
    hits = sorted(hits, key=lambda h: h["offset"])[:max_hits]
    elapsed = round(time.monotonic() - started, 2)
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
        "hit_truncated": capped,
        "engine": "binwalk 2.4.3 (Kali 魔数库)",
        "signatures": fwmagic.signature_count(),
        "elapsed": elapsed,
        "cached": False,
    }
    legacy_squashfs = None
    for magic in (b"sqsh", b"hsqs"):
        pos = data.find(magic)
        while pos >= 0:
            ver = _legacy_squashfs_version(data, pos)
            if ver is not None:
                legacy_squashfs = (offset + pos, ver[0], ver[1])
                break
            pos = data.find(magic, pos + 1)
        if legacy_squashfs is not None:
            break
    _scan_notice(result, len(data), offset, data[:32], legacy_squashfs=legacy_squashfs)
    if legacy_squashfs is not None and not result.get("notice"):
        sq_off, major, minor = legacy_squashfs
        result["notice"] = f"在 0x{sq_off:x} 检测到 SquashFS {major}.{minor}，当前仅支持解包 4.0。"
    _DEEP_CACHE.store(epoch, key, copy.deepcopy(result))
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
    # Archive names are untrusted bytes. A NUL cannot be represented by a
    # native path and must never reach pathlib or os.replace. Reject it here
    # so one malformed member is skipped instead of aborting the whole archive.
    if "\x00" in str(name or ""):
        return None
    parts = _safe_parts(name)
    if not parts:
        return None
    return base.joinpath(*parts)


def _safe_archive_dst(base, name):
    """Resolve an archive member and reject symlink/reparse escapes."""
    dst = _dst_for(base, name)
    if dst is None:
        return None
    try:
        base_real = base.resolve()
        dst_real = dst.resolve(strict=False)
        if dst_real != base_real and base_real not in dst_real.parents:
            return None
        # Check the destination itself as well as every existing parent. A
        # symlink that points back inside the root can still redirect a later
        # archive member into an unintended tree.
        cur = dst
        while cur != base_real and base_real in cur.parents:
            if cur.is_symlink() or bool(getattr(cur, "is_junction", lambda: False)()):
                return None
            cur = cur.parent
    except (OSError, ValueError, TypeError, UnicodeError):
        return None
    return dst


def _copy_limited(src, dst, remain, deadline=None):
    dst.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    temp = dst.with_name(dst.name + ".part")
    try:
        # Exclusive creation refuses an existing file or symlink at the
        # temporary path. The final destination is still resolved by the
        # caller immediately before this write.
        with open(temp, "xb") as f:
            while total < remain:
                if deadline is not None and time.monotonic() > deadline:
                    raise TimeoutError("归档解包超过时间上限")
                chunk = src.read(min(1 << 20, remain - total))
                if not chunk:
                    break
                f.write(chunk)
                total += len(chunk)
        os.replace(temp, dst)
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    return total


def _copy_blob_limited(blob, start, length, dst, deadline=None):
    """Copy a bounded cpio member without creating another full bytes slice."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    temp = dst.with_name(dst.name + ".part")
    end = min(len(blob), max(0, int(start)) + max(0, int(length)))
    pos = max(0, int(start))
    total = 0
    try:
        with open(temp, "xb") as f:
            while pos < end:
                if deadline is not None and time.monotonic() > deadline:
                    raise TimeoutError("归档解包超过时间上限")
                nxt = min(end, pos + (1 << 20))
                f.write(blob[pos:nxt])
                total += nxt - pos
                pos = nxt
        os.replace(temp, dst)
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    return total


class _WindowFile:
    """Seekable bounded view over a firmware file for archive readers."""
    def __init__(self, raw, start, size):
        self.raw = raw
        self.start = max(0, int(start))
        self.size = max(0, int(size))
        self.pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def writable(self):
        return False

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        if whence == 0:
            pos = int(offset)
        elif whence == 1:
            pos = self.pos + int(offset)
        elif whence == 2:
            pos = self.size + int(offset)
        else:
            raise ValueError("invalid whence")
        self.pos = max(0, min(self.size, pos))
        self.raw.seek(self.start + self.pos)
        return self.pos

    def read(self, count=-1):
        if self.pos >= self.size:
            return b""
        remain = self.size - self.pos
        count = remain if count is None or count < 0 else min(int(count), remain)
        self.raw.seek(self.start + self.pos)
        out = self.raw.read(count)
        self.pos += len(out)
        return out

    def close(self):
        try:
            self.raw.close()
        except Exception:
            pass

    @property
    def closed(self):
        return bool(getattr(self.raw, "closed", False))


def _unique_dir(out_dir, stem, offset, kind):
    base = out_dir / f"{stem}_{offset:08x}_{kind}"
    n = 1
    while base.exists():
        base = out_dir / f"{stem}_{offset:08x}_{kind}_{n}"
        n += 1
    base.mkdir(parents=True)
    return base


def _unique_file(out_dir, stem, offset, kind):
    """Choose a new output name without following a pre-existing symlink."""
    base = out_dir / f"{stem}_{offset:08x}.{_carve_ext(kind)}"
    n = 1
    while os.path.lexists(base):
        base = out_dir / f"{stem}_{offset:08x}_{n}.{_carve_ext(kind)}"
        n += 1
    return base


def _atomic_temp_path(dst):
    """Create a same-directory temporary file for an atomic final replace."""
    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=dst.name + ".", suffix=".part", dir=str(dst.parent))
    os.close(fd)
    return Path(name)


def _ensure_fw_output_budget(out_dir):
    """Reject repeated extraction when data/fw already consumes the local budget."""
    total = 0
    entries = 0
    stack = [Path(out_dir)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    entries += 1
                    if entries > MAX_FW_OUTPUT_ENTRIES:
                        raise RuntimeError("固件提取目录条目超过全局安全上限，请先清理旧结果")
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total += int(entry.stat(follow_symlinks=False).st_size)
                    except OSError:
                        continue
                    if total > MAX_FW_OUTPUT_TOTAL:
                        raise RuntimeError("固件提取目录已超过 8 GiB 全局预算，请先清理旧结果")
        except FileNotFoundError:
            continue
    return total


def _archive_view(source, offset=0, size=0):
    # Every archive reader must receive the selected window. The old bytes
    # branch returned the complete buffer and silently ignored offset/size, so
    # a caller could extract members from outside the requested partition.
    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source)
        start = max(0, min(int(offset or 0), len(raw)))
        length = int(size or 0)
        if length <= 0:
            length = len(raw) - start
        length = max(0, min(length, len(raw) - start))
        return _WindowFile(io.BytesIO(raw), start, length)
    if hasattr(source, "read") and hasattr(source, "seek"):
        if int(size or 0) <= 0:
            try:
                old = source.tell()
                source.seek(0, 2)
                size = max(0, source.tell() - int(offset or 0))
                source.seek(old)
            except (OSError, ValueError, TypeError):
                size = 0
        return _WindowFile(source, offset, size)
    raw = Path(source).open("rb")
    if int(size or 0) <= 0:
        try:
            size = max(0, raw.seek(0, 2) - int(offset or 0))
            raw.seek(0)
        except (OSError, ValueError, TypeError):
            size = 0
    return _WindowFile(raw, offset, size)


def _zip_entry_count(view):
    """Read the EOCD count before ZipFile builds a central-directory list."""
    try:
        end = view.seek(0, 2)
        view.seek(max(0, end - 65557), 0)
        tail = view.read()
        pos = tail.rfind(b"PK\x05\x06")
        if pos < 0 or pos + 22 > len(tail):
            return None
        count = struct.unpack_from("<H", tail, pos + 10)[0]
        if count != 0xFFFF:
            return count
        # ZIP64 EOCD record. The total-entry field is 32 bytes after its sig.
        z64 = tail.rfind(b"PK\x06\x06", 0, pos)
        if z64 >= 0 and z64 + 40 <= len(tail):
            return int(struct.unpack_from("<Q", tail, z64 + 32)[0])
    except (OSError, struct.error, ValueError):
        pass
    finally:
        try:
            view.seek(0)
        except Exception:
            pass
    return None


def _unpack_tar(blob, base, offset=0, size=0):
    files = total = entries = 0
    skipped = 0
    note = ""
    truncated = False
    stop_reason = ""
    deadline = time.monotonic() + MAX_ARCHIVE_SECONDS
    view = _archive_view(blob, offset, size)
    try:
        with tarfile.open(fileobj=view, mode="r:*") as tf:
            try:
                for m in tf:
                    entries += 1
                    if entries > MAX_FILES:
                        note = "归档条目超过上限"
                        truncated, stop_reason = True, "entry_budget"
                        break
                    if time.monotonic() > deadline:
                        raise TimeoutError("归档解包超过时间上限")
                    if files >= MAX_FILES or total >= MAX_UNPACK:
                        note = "达到解包上限"
                        truncated, stop_reason = True, "output_budget"
                        break
                    if m.isdir():
                        dst = _safe_archive_dst(base, m.name)
                        if dst:
                            dst.mkdir(parents=True, exist_ok=True)
                        continue
                    if not m.isfile():
                        continue
                    dst = _safe_archive_dst(base, m.name)
                    if not dst:
                        skipped += 1
                        continue
                    remain = MAX_UNPACK - total
                    if m.size > remain:
                        note = "达到解包上限"
                        truncated, stop_reason = True, "output_budget"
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
                            total += _copy_limited(src, dst, remain, deadline)
                    except TimeoutError:
                        raise
                    except (tarfile.TarError, OSError):
                        skipped += 1
                        continue
                    files += 1
            except TimeoutError as e:
                note = _note_add(note, str(e))
                truncated, stop_reason = True, "deadline"
            except (tarfile.TarError, OSError) as e:
                note = _note_add(note, f"解包中断: {e}")
                truncated, stop_reason = True, "archive_error"
    finally:
        view.close()
    if skipped:
        note = _note_add(note, f"跳过 {skipped} 个无法读取的条目")
        truncated = True
        stop_reason = stop_reason or "skipped_entries"
    return files, total, note, truncated, stop_reason


def _unpack_zip(blob, base, offset=0, size=0):
    files = total = 0
    skipped = 0
    note = ""
    truncated = False
    stop_reason = ""
    deadline = time.monotonic() + MAX_ARCHIVE_SECONDS
    view = _archive_view(blob, offset, size)
    try:
        count = _zip_entry_count(view)
        if count is None:
            raise RuntimeError("无法验证 ZIP 中央目录条目数，已拒绝该归档")
        if count is not None and count > MAX_FILES:
            raise RuntimeError(f"ZIP 条目超过 {MAX_FILES} 个，已拒绝")
        with zipfile.ZipFile(view) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_FILES:
                note = f"条目超过 {MAX_FILES} 个，已截断"
                infos = infos[:MAX_FILES]
            for info in infos:
                if time.monotonic() > deadline:
                    raise TimeoutError("归档解包超过时间上限")
                if files >= MAX_FILES or total >= MAX_UNPACK:
                    note = "达到解包上限"
                    truncated, stop_reason = True, "output_budget"
                    break
                if info.is_dir():
                    dst = _safe_archive_dst(base, info.filename)
                    if dst:
                        dst.mkdir(parents=True, exist_ok=True)
                    continue
                dst = _safe_archive_dst(base, info.filename)
                if not dst:
                    skipped += 1
                    continue
                remain = MAX_UNPACK - total
                if info.file_size > remain:
                    note = "达到解包上限"
                    truncated, stop_reason = True, "output_budget"
                    break
                if info.file_size > max(1, info.compress_size) * MAX_ARCHIVE_RATIO:
                    skipped += 1
                    note = _note_add(note, "跳过异常压缩比条目")
                    continue
                try:
                    with zf.open(info) as src:
                        total += _copy_limited(src, dst, remain, deadline)
                except TimeoutError:
                    raise
                except (RuntimeError, NotImplementedError, zipfile.BadZipFile, OSError):
                    skipped += 1
                    continue
                files += 1
    except TimeoutError as e:
        note = _note_add(note, str(e))
        truncated, stop_reason = True, "deadline"
    finally:
        view.close()
    if skipped:
        note = _note_add(note, f"跳过 {skipped} 个无法读取的条目")
        truncated = True
        stop_reason = stop_reason or "skipped_entries"
    return files, total, note, truncated, stop_reason


def _unpack_cpio(blob, base):
    files = total = entries = 0
    skipped = 0
    note = ""
    truncated = False
    stop_reason = ""
    dirs = 0
    special = 0
    saw_trailer = False
    deadline = time.monotonic() + MAX_ARCHIVE_SECONDS
    pos = 0
    while pos + 110 <= len(blob):
        entries += 1
        if entries > MAX_FILES:
            note = "归档条目超过上限"
            truncated, stop_reason = True, "entry_budget"
            break
        if time.monotonic() > deadline:
            note = _note_add(note, "归档解包超过时间上限")
            truncated, stop_reason = True, "deadline"
            break
        hdr = blob[pos:pos + 110]
        if hdr[:6] not in (b"070701", b"070702"):
            note = "cpio 头结束" if pos else "不是 newc/crc cpio"
            truncated, stop_reason = True, "archive_header"
            break
        try:
            vals = [int(hdr[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        except ValueError:
            note = "cpio 头损坏"
            truncated, stop_reason = True, "archive_header"
            break
        mode, fsize, namesize = vals[1], vals[6], vals[11]
        if namesize < 1 or namesize > 4096:
            note = "cpio 文件名长度异常"
            truncated, stop_reason = True, "archive_header"
            break
        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > len(blob):
            note = "cpio 文件名越界"
            truncated, stop_reason = True, "archive_eof"
            break
        name = blob[name_start:name_end - 1].decode("utf-8", "replace")
        data_start = pos + ((110 + namesize + 3) & ~3)
        if fsize > len(blob) - data_start:
            note = "cpio 数据截断"
            truncated, stop_reason = True, "archive_eof"
            break
        if name == "TRAILER!!!":
            saw_trailer = True
            break
        dst = _safe_archive_dst(base, name)
        if dst is None:
            skipped += 1
            pos = data_start + ((fsize + 3) & ~3)
            continue
        ftype = mode & 0o170000
        if ftype == 0o040000 and dst:
            dst.mkdir(parents=True, exist_ok=True)
            dirs += 1
        elif ftype == 0o100000 and dst:
            if files >= MAX_FILES or total >= MAX_UNPACK:
                note = "达到解包上限"
                truncated, stop_reason = True, "output_budget"
                break
            remain = MAX_UNPACK - total
            if fsize > remain:
                note = "达到解包上限"
                truncated, stop_reason = True, "output_budget"
                break
            try:
                total += _copy_blob_limited(blob, data_start, fsize, dst, deadline)
            except TimeoutError:
                note = _note_add(note, "归档解包超过时间上限")
                truncated, stop_reason = True, "deadline"
                break
            files += 1
        elif ftype:
            special += 1
        pos = data_start + ((fsize + 3) & ~3)
    if not saw_trailer and not truncated:
        truncated, stop_reason = True, "archive_eof"
        note = _note_add(note, "cpio 未发现 TRAILER!!! 结束记录")
    if skipped:
        truncated = True
        stop_reason = stop_reason or "skipped_entries"
        note = _note_add(note, f"跳过 {skipped} 个不安全条目")
    if files == 0 and (dirs or special):
        parts = []
        if dirs:
            parts.append(f"{dirs} 个目录")
        if special:
            parts.append(f"跳过 {special} 个设备/特殊节点")
        note = _note_add(note, "仅包含 " + "、".join(parts))
    return files, total, note, truncated, stop_reason


def _unpack_ar(blob, base, offset=0, size=0):
    """Read-only Unix ar (including .deb / .a) unpacker with bounded output."""
    files = total = entries = 0
    skipped = 0
    note = ""
    truncated = False
    stop_reason = ""
    deadline = time.monotonic() + MAX_ARCHIVE_SECONDS
    view = _archive_view(blob, offset, size)
    long_names = b""
    try:
        if view.read(8) != b"!<arch>\n":
            raise RuntimeError("不是有效的 Unix ar 归档")
        while view.tell() + 60 <= view.size:
            entries += 1
            if entries > MAX_FILES:
                note = "归档条目超过上限"
                truncated, stop_reason = True, "entry_budget"
                break
            if time.monotonic() > deadline:
                raise TimeoutError("归档解包超过时间上限")
            hdr = view.read(60)
            if len(hdr) < 60:
                break
            if hdr[58:60] != b"\x60\n":
                note = "ar 条目头结束" if entries > 1 else "ar 条目头损坏"
                truncated, stop_reason = True, "archive_header"
                break
            raw_size = hdr[48:58].strip()
            if not raw_size.isdigit():
                note = "ar 条目长度无效"
                truncated, stop_reason = True, "archive_header"
                break
            msize = int(raw_size)
            data_pos = view.tell()
            if msize < 0 or data_pos + msize > view.size:
                note = "ar 条目数据截断"
                truncated, stop_reason = True, "archive_eof"
                break
            raw_name = hdr[:16].decode("utf-8", "replace").rstrip(" ")
            member_name = ""
            payload_pos = data_pos
            payload_size = msize
            if raw_name in ("/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED"):
                view.seek(data_pos + msize + (msize & 1))
                continue
            if raw_name == "//":
                if msize <= 1 << 20:
                    long_names = view.read(msize)
                view.seek(data_pos + msize + (msize & 1))
                continue
            if raw_name.startswith("/") and raw_name[1:].isdigit():
                idx = int(raw_name[1:])
                if 0 <= idx < len(long_names):
                    end_nl = long_names.find(b"\n", idx)
                    frag = long_names[idx:end_nl if end_nl >= 0 else len(long_names)]
                    member_name = frag.rstrip(b"/\r\n").decode("utf-8", "replace")
            elif raw_name.startswith("#1/") and raw_name[3:].isdigit():
                nlen = int(raw_name[3:])
                if 0 < nlen <= min(msize, 4096):
                    member_name = view.read(nlen).split(b"\0", 1)[0].decode("utf-8", "replace")
                    payload_pos = data_pos + nlen
                    payload_size = msize - nlen
            else:
                member_name = raw_name.rstrip("/")
            dst = _safe_archive_dst(base, member_name)
            if not dst:
                skipped += 1
                view.seek(data_pos + msize + (msize & 1))
                continue
            if files >= MAX_FILES or total >= MAX_UNPACK:
                note = "达到解包上限"
                truncated, stop_reason = True, "output_budget"
                break
            remain = MAX_UNPACK - total
            if payload_size > remain:
                note = "达到解包上限"
                truncated, stop_reason = True, "output_budget"
                break
            view.seek(payload_pos)
            total += _copy_limited(view, dst, payload_size, deadline)
            files += 1
            view.seek(data_pos + msize + (msize & 1))
    except TimeoutError as e:
        note = _note_add(note, str(e))
        truncated, stop_reason = True, "deadline"
    finally:
        view.close()
    if skipped:
        truncated = True
        stop_reason = stop_reason or "skipped_entries"
        note = _note_add(note, f"跳过 {skipped} 个不安全或无效条目")
    return files, total, note, truncated, stop_reason


def _unpack_firmware(path, source, kind, offset, size=0):
    out_dir = firmware_output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    _ensure_fw_output_budget(out_dir)
    stem = Path(path).stem.replace(" ", "_")[:40] or "firmware"
    base = _unique_dir(out_dir, stem, offset, kind)
    try:
        if kind == "tar":
            files, total, note, truncated, stop_reason = _unpack_tar(source, base, offset, size)
        elif kind == "zip":
            files, total, note, truncated, stop_reason = _unpack_zip(source, base, offset, size)
        elif kind == "ar":
            files, total, note, truncated, stop_reason = _unpack_ar(source, base, offset, size)
        else:
            files, total, note, truncated, stop_reason = _unpack_cpio(source, base)
        return {"path": str(base), "size": total, "files": files, "kind": kind,
                "source": str(path), "offset": offset, "note": note, "dir": True,
                "truncated": bool(truncated), "stop_reason": stop_reason}
    except Exception:
        # Archive parsing can fail after creating a partial output tree. Remove
        # only the freshly allocated directory so fuzzed failures cannot fill
        # data/fw with unusable remnants.
        shutil.rmtree(base, ignore_errors=True)
        raise


def _cap_decompressed(out, note):
    if len(out) > MAX_UNPACK:
        limit = MAX_UNPACK // (1024 * 1024)
        return out[:MAX_UNPACK], _note_add(note, f"解压结果超过 {limit} MB，已截断")
    return out, note


def _declared_size(head, kind, off=0):
    """从头字段推算镜像声明大小（不按当前读取长度截断）；未知返回 0。"""
    try:
        if kind == "uimage" and off + 64 <= len(head):
            body, = struct.unpack_from(">I", head, off + 12)
            return 64 + int(body)
        if kind == "squashfs" and off + 0x30 <= len(head):
            le = head[off:off + 4] == b"hsqs"
            used, = struct.unpack_from(("<" if le else ">") + "Q", head, off + 0x28)
            return int(used)
        if kind == "ext" and off + 0x400 + 0x1C <= len(head):
            blocks, = struct.unpack_from("<I", head, off + 0x400 + 0x4)
            log_bs, = struct.unpack_from("<I", head, off + 0x400 + 0x18)
            return int(blocks) * (1024 << min(int(log_bs), 6))
        if kind == "romfs" and off + 16 <= len(head) and head[off:off + 8] == b"-rom1fs-":
            return int(struct.unpack_from(">I", head, off + 8)[0])
        if kind == "dtb" and _fdt_header_ok(head, off):
            return int(struct.unpack_from(">I", head, off + 4)[0])
        if kind == "cramfs" and off + 76 <= len(head) and head[off:off + 4] == b"\x45\x3d\xcd\x28" and head[off + 16:off + 32] == b"Compressed ROMFS":
            sz = int(struct.unpack_from("<I", head, off + 4)[0])
            return sz if sz >= 76 else 0
        if kind == "trx" and off + 28 <= len(head) and head[off:off + 4] == b"HDR0":
            sz = int(struct.unpack_from("<I", head, off + 4)[0])
            return sz if sz >= 28 else 0
    except Exception:
        pass
    return 0


def _stream_copy(f, dst, limit, deadline=None):
    total = 0
    left = max(0, int(limit))
    temp = _atomic_temp_path(dst)
    try:
        with open(temp, "wb") as out:
            while left > 0:
                if deadline is not None and time.monotonic() > deadline:
                    raise TimeoutError("固件提取超过时间上限")
                chunk = f.read(min(1 << 20, left))
                if not chunk:
                    break
                out.write(chunk)
                total += len(chunk)
                left -= len(chunk)
        os.replace(temp, dst)
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    return total


def _stream_decompress(kind, f, dst, note, deadline=None, budget=MAX_FW_OUTPUT_TOTAL):
    """流式解压到文件，避免把整个固件窗口（最大 512 MB）读进内存。"""
    if kind in ("gzip", "zlib"):
        d = (zlib.decompressobj(16 + zlib.MAX_WBITS) if kind == "gzip"
             else zlib.decompressobj())
    elif kind == "bzip2":
        d = bz2.BZ2Decompressor()
    elif kind == "xz":
        d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128 << 20)
    else:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128 << 20)
    total = 0
    truncated = False
    leftover = 0
    consumed = 0
    temp = _atomic_temp_path(dst)
    try:
        with open(temp, "wb") as out:
            while True:
                if deadline is not None and time.monotonic() > deadline:
                    raise TimeoutError("固件解压超过时间上限")
                if getattr(d, "unconsumed_tail", None):
                    chunk = d.unconsumed_tail
                elif not getattr(d, "needs_input", True):
                    chunk = b""
                else:
                    # Limit read-ahead. Count only fresh bytes, never recycled tails.
                    chunk = f.read(16 << 10)
                    consumed += len(chunk)
                    if not chunk:
                        break
                room = min(1 << 20, MAX_UNPACK + 1 - total)
                try:
                    data = d.decompress(chunk, room)
                except Exception as e:
                    raise RuntimeError(f"{kind} 解压失败: {e}")
                buffered = len(d.unused_data if d.eof else getattr(d, "unconsumed_tail", b""))
                effective_in = max(0, consumed - buffered)
                if total + len(data) > max(STREAM_RATIO_GRACE, effective_in * MAX_ARCHIVE_RATIO):
                    raise RuntimeError("压缩流膨胀比超过安全上限")
                if data:
                    if total + len(data) > budget:
                        raise RuntimeError("固件提取目录超过全局预算")
                    if total + len(data) > MAX_UNPACK:
                        out.write(data[:MAX_UNPACK - total])
                        total = MAX_UNPACK
                        truncated = True
                        break
                    out.write(data)
                    total += len(data)
                if getattr(d, "eof", False):
                    leftover = len(getattr(d, "unused_data", b"") or b"")
                    break
        os.replace(temp, dst)
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    if truncated:
        note = _note_add(note, f"解压结果超过 {MAX_UNPACK // (1024 * 1024)} MB，已截断")
    if leftover:
        note = _note_add(note, f"压缩流后还有 {leftover} 字节")
    if not truncated and not d.eof:
        truncated = True
        note = _note_add(note, "压缩流提前结束")
    return total, note, truncated


def _tree_digest(base, output):
    """Fingerprint names and contents without following symlinks or junctions."""
    if base.parent != output:
        return None
    digest = hashlib.sha256()
    pending = [base]
    count = total = 0
    try:
        while pending:
            item = pending.pop()
            info = item.lstat()
            if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0)
                    or count >= MAX_FW_OUTPUT_ENTRIES):
                return None
            count += 1
            name = os.fsencode(item.relative_to(base))
            digest.update(len(name).to_bytes(4, "big") + name)
            if stat.S_ISDIR(info.st_mode):
                digest.update(b"D")
                children = []
                for child in item.iterdir():
                    if len(children) + len(pending) + count >= MAX_FW_OUTPUT_ENTRIES:
                        return None
                    children.append(child)
                pending.extend(sorted(children, key=lambda p: p.name))
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                total += info.st_size
                if total > MAX_FW_OUTPUT_TOTAL:
                    return None
                digest.update(b"F" + _digest_window(item, 0, info.st_size))
            else:
                return None
    except (OSError, RuntimeError):
        return None
    return digest.digest()



def _digest_window(path, start, length):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        stream.seek(start)
        while length:
            data = stream.read(min(length, 1 << 20))
            if not data:
                raise RuntimeError("文件在校验时发生变化")
            digest.update(data)
            length -= len(data)
    return digest.digest()


_EXTRACT_KINDS = (frozenset(k for k, *_ in SIGNATURES) | fwcontainers.KINDS
                  | {k for _, k in fwmagic.DESC_KIND}
                  | {"", "raw", "sparse", "ext4", "zlib", "lzma"})


def extract_firmware(path: str, offset: int, kind: str = "", size: int = 0, *, fscrypt_key=None):
    offset = _offset(offset)
    size = _offset(size)
    # Writers share the same output budget and naming namespace, including keyed imports.
    with _EXTRACT_LOCK:
        result = _extract(path, offset, kind, size, fscrypt_key=fscrypt_key)
        if result.get("kind") == "rar":
            result.update(validation_status="unchecked", extraction_mode="carve")
        if result.get("kind") == "png" and not result.get("truncated"):
            result.update(validation_status="structural", extraction_mode="carve")
        if result.get("kind") == "gzip" and not result.get("truncated"):
            with open(result["path"], "rb") as stream:
                header = stream.read(512)
            if header[257:262] == b"ustar" and fwmagic._tar_header_ok(header, 0):
                result["inner_kind"] = "tar"
        return result


def _extract(path, offset, kind, size, *, fscrypt_key=None):
    if not isinstance(kind, str) or kind not in _EXTRACT_KINDS:
        raise ValueError("暂不支持该提取格式")
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"文件不存在: {p}")
    offset = _offset(offset)
    total_size = p.stat().st_size
    available = max(0, total_size - offset)
    declared = _offset(size)
    limit = min(declared, MAX_SCAN) if declared > 0 else MAX_SCAN
    with p.open("rb") as f:
        f.seek(offset)
        head = f.read(min(4096, limit, available) if available else 0)
    if not head:
        raise RuntimeError("偏移超出文件范围")
    if not kind:
        kind = fwcontainers.table_kind(head)
        if kind:
            with p.open("rb") as stream:
                if not _table_hit(stream, offset, min(declared or available, available)):
                    kind = ""
    if not kind:
        for k, _label, magic, anchor, _ in SIGNATURES:
            if k == "gzip" and head.startswith(magic) and len(head) >= 4 and head[3] & 0x1c:
                with p.open("rb") as f:
                    f.seek(offset)
                    head = f.read(min(131072, limit))
            if head.startswith(magic, anchor) and _candidate_ok(k, head, 0):
                kind = k
                break
        if not kind and head[257:262] == b"ustar":
            kind = "tar"
    if not kind and not declared and available >= 65536:
        with p.open("rb") as f:
            f.seek(offset)
            sample = f.read(min(available, 262144))
        if _entropy(sample) >= 7.99:
            raise RuntimeError("疑似加密或高度压缩，未识别出可解包格式。请先解密或明确选择原始数据范围。")
    if kind == "sparse":
        kind = "android_sparse"
    if kind == "ext4":
        kind = "ext"
    if kind in ("ext", "squashfs", "fat", "cramfs", "romfs", "ubi") and not _candidate_ok(kind, head, 0):
        raise RuntimeError(f"{kind} 文件头校验失败，请检查偏移和格式")
    if kind == "dtb" and _fit_header(head):
        kind = "fit"
    args = (path, p, offset, kind, declared, available, limit, head, fscrypt_key)
    length = min(declared or available, available)
    if (fscrypt_key is not None or length > MAX_SCAN or
            not (kind in fwcontainers.KINDS or rootfs.can_unpack(kind) or kind in ("tar", "zip", "cpio", "ar"))):
        return _extract_selected(*args)
    output = firmware_output_dir()
    key = (output, p.resolve(), offset, kind, declared, available, _digest_window(p, offset, length))
    epoch, cached = _TREE_CACHE.lookup(key)
    if cached:
        prior, digest = cached
        if _tree_digest(Path(prior["path"]), output) == digest:
            return dict(copy.deepcopy(prior), source=str(path), reused=True)
    result = _extract_selected(*args)
    if result.get("dir") and not result.get("truncated"):
        digest = _tree_digest(Path(result["path"]), output)
        if digest is not None and _digest_window(p, offset, length) == key[-1]:
            _TREE_CACHE.store(epoch, key, (copy.deepcopy(result), digest))
    return result


def _android_align(value, page_size):
    return (int(value) + page_size - 1) // page_size * page_size


def _android_boot_layout(head, available):
    """Return bounded AOSP boot image payload ranges for header v0-v4."""
    if len(head) < 44 or head[:8] != b"ANDROID!":
        raise RuntimeError("Android boot.img 头部无效")
    fields = struct.unpack_from("<9I", head, 8)
    kernel_size, header_version = fields[0], fields[8]
    modern = header_version in (3, 4)
    signature_size = 0
    if modern:
        header_size = 1580 if header_version == 3 else 1584
        if fields[3] != header_size or len(head) < header_size:
            raise RuntimeError("Android boot.img v3/v4 header_size 无效或头部截断")
        page_size, ramdisk_size, second_size = 4096, fields[1], 0
        if header_version == 4:
            signature_size = struct.unpack_from("<I", head, 1580)[0]
    else:
        page_size, ramdisk_size, second_size = fields[7], fields[2], fields[4]
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        raise RuntimeError("Android boot.img page_size 无效")
    if kernel_size <= 0:
        raise RuntimeError("Android boot.img kernel_size 为空")
    version = header_version if modern else 0
    recovery_size = recovery_offset = dtb_size = 0
    # v1/v2 append fields after the 1632-byte v0 header. A v0 kernel starts
    # at page_size, so random payload bytes at these offsets must not be
    # accepted unless header_size is a plausible structural value.
    if not modern and len(head) >= 1648:
        header_size = struct.unpack_from("<I", head, 1644)[0]
        if 1632 <= header_size <= 4096:
            version = 1
            recovery_size = struct.unpack_from("<I", head, 1632)[0]
            recovery_offset = struct.unpack_from("<Q", head, 1636)[0]
            if header_size >= 1660 and len(head) >= 1660:
                version = 2
                dtb_size = struct.unpack_from("<I", head, 1648)[0]
    parts = []

    def add(name, start, size):
        start, size = int(start), int(size)
        if size <= 0:
            return
        if size > MAX_UNPACK or start < 0 or start > available or size > available - start:
            raise RuntimeError(f"Android boot.img {name} 分区越界或超过大小上限")
        parts.append((name, start, size))

    kernel_start = page_size
    add("kernel", kernel_start, kernel_size)
    ramdisk_start = _android_align(kernel_start + kernel_size, page_size)
    add("ramdisk", ramdisk_start, ramdisk_size)
    second_start = _android_align(ramdisk_start + ramdisk_size, page_size)
    add("second", second_start, second_size)
    add("boot_signature", second_start, signature_size)
    if version >= 2 and dtb_size:
        dtb_start = _android_align(second_start + second_size, page_size)
        add("dtb", dtb_start, dtb_size)
    if version >= 1 and recovery_size and recovery_offset:
        add("recovery_dtbo", recovery_offset, recovery_size)
    if not parts:
        raise RuntimeError("Android boot.img 未找到有效分区")
    return version, page_size, parts


def _unpack_android_boot(path, p, offset, available, head, base):
    version, page_size, parts = _android_boot_layout(head, available)
    writer = rootfs._SafeWriter.image(base)

    def chunks(start, size):
        with p.open("rb") as stream:
            stream.seek(offset + start)
            remaining = size
            while remaining:
                data = stream.read(min(1024 * 1024, remaining))
                if not data:
                    raise RuntimeError("Android boot.img 分区读取提前结束")
                remaining -= len(data)
                yield data

    for name, start, size in parts:
        writer.stream_file("", name, chunks(start, size), size,
                           {"format": "android_boot", "offset": start})
    result = writer.finish("android_boot")
    result.update({"path": str(base), "dir": True, "kind": "android_boot", "header_version": version,
                   "page_size": page_size,
                   "parts": [{"name": n, "offset": s, "size": z}
                             for n, s, z in parts]})
    return result


def _png_span(path, offset, limit, deadline):
    """Validate framing and CRC without expanding pixel data or reading beyond the selection."""
    with path.open("rb") as stream:
        stream.seek(offset)
        if limit < 8 or stream.read(8) != b"\x89PNG\r\n\x1a\n":
            raise RuntimeError("PNG 签名无效")
        pos, has_data = 8, False
        for index in range(65536):
            if pos + 12 > limit:
                raise RuntimeError("PNG 数据截断或缺少 IEND")
            header = stream.read(8)
            if len(header) != 8:
                raise RuntimeError("PNG 块头截断")
            size, tag = struct.unpack(">I4s", header)
            if size > limit - pos - 12 or not tag.isalpha():
                raise RuntimeError("PNG 块长度或类型无效")
            if (index == 0) != (tag == b"IHDR") or (index == 0 and size != 13):
                raise RuntimeError("PNG IHDR 无效")
            crc, remaining = zlib.crc32(tag), size
            while remaining:
                if time.monotonic() > deadline:
                    raise RuntimeError("PNG 校验超时")
                chunk = stream.read(min(remaining, 65536))
                if not chunk:
                    raise RuntimeError("PNG 块数据截断")
                crc = zlib.crc32(chunk, crc)
                remaining -= len(chunk)
            if stream.read(4) != struct.pack(">I", crc):
                raise RuntimeError("PNG 块 CRC 校验失败")
            pos += 12 + size
            has_data |= tag == b"IDAT" and size > 0
            if tag == b"IEND":
                if size or not has_data:
                    raise RuntimeError("PNG 缺少 IDAT 或 IEND 无效")
                return pos
    raise RuntimeError("PNG 块数量超过上限")


def _extract_selected(path, p, offset, kind, declared, available, limit, head, fscrypt_key):
    if kind in ("tar", "zip", "cpio", "ar"):
        want = min(limit, available)
        try:
            if kind == "cpio":
                # cpio parsing is slice-based, so keep its strict bounded buffer.
                with p.open("rb") as f:
                    f.seek(offset)
                    blob = f.read(want)
                return _unpack_firmware(p, blob, kind, offset, want)
            # tar/zip/ar receive a seekable bounded file view and never duplicate
            # the whole archive window in Python heap memory.
            return _unpack_firmware(p, p, kind, offset, want)
        except Exception as e:
            raise RuntimeError(f"{kind} 解包失败: {e}")

    out_dir = firmware_output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    used_bytes = _ensure_fw_output_budget(out_dir)
    stem = p.stem.replace(" ", "_")[:40] or "firmware"
    note = ""
    image_need = _declared_size(head, kind, 0)
    if kind == "android_boot":
        base = _unique_dir(out_dir, stem, offset, kind)
        try:
            result = _unpack_android_boot(path, p, offset, min(available, declared or available), head, base)
            result["source"] = str(path)
            result["offset"] = offset
            return result
        except Exception:
            shutil.rmtree(base, ignore_errors=True)
            raise
    if kind in fwcontainers.KINDS:
        base = _unique_dir(out_dir, stem, offset, kind)
        try:
            with p.open("rb") as f:
                view = fwcontainers.View(f, offset, min(declared, available) if declared > 0 else available)
                result = fwcontainers.unpack(view, kind, base)
                result["source"] = str(p)
                return result
        except Exception:
            shutil.rmtree(base, ignore_errors=True)
            raise
    mapped = kind in ("ext", "squashfs", "ubifs", "jffs2")
    if mapped:
        limit = min(available, declared if declared > 0 else available)
        if min(limit, image_need or limit) > rootfs.MAX_IMAGE:
            raise RuntimeError("文件系统超过 16 GiB 上限")
    if rootfs.can_unpack(kind):
        need = min(limit, image_need or limit, available)
        base = _unique_dir(out_dir, stem, offset, kind)
        try:
            with p.open("rb") as f:
                if mapped:
                    # Ext/SquashFS/flashfs readers use bounded slicing/indexing,
                    # so a large image stays a read-only mapping instead of a
                    # giant Python bytes allocation.
                    view = _ImageWindow(f, offset, need)
                    try:
                        stats = rootfs.unpack(view, kind, base, fscrypt_key=fscrypt_key)
                    finally:
                        view.mapping.close()
                else:
                    # CramFS/FAT rely on the Python buffer protocol and cannot
                    # consume _ImageWindow.  Keep a strict cap before reading
                    # these legacy formats so an untrusted image cannot request
                    # an unbounded heap allocation.
                    if need > MAX_BUFFERED_ROOTFS:
                        raise RuntimeError("该根文件系统超过 512 MiB 缓冲上限，请先切出较小镜像")
                    f.seek(offset)
                    stats = rootfs.unpack(f.read(need), kind, base)
        except rootfs.UnsupportedRootfs as e:
            shutil.rmtree(base, ignore_errors=True)
            if fscrypt_key is not None or (mapped and need > rootfs.image_budget(out_dir)):
                raise
            note = _note_add(note, f"根文件系统解包暂不支持：{e}；已切出镜像文件")
        except rootfs.RootfsError as e:
            shutil.rmtree(base, ignore_errors=True)
            if kind in ("ext", "squashfs", "fat", "cramfs", "romfs"):
                raise
            if fscrypt_key is not None or (mapped and need > rootfs.image_budget(out_dir)):
                raise
            note = _note_add(note, f"根文件系统解包失败：{e}；已切出镜像文件")
        except Exception:
            shutil.rmtree(base, ignore_errors=True)
            raise
        else:
            return {"path": str(base), "size": stats.get("size", 0),
                    "files": stats.get("files", 0), "kind": kind,
                    "source": str(path), "offset": offset,
                    "note": stats.get("note", ""), "dir": True,
                    "dirs": stats.get("dirs", 0), "links": stats.get("links", 0),
                    "skipped": stats.get("skipped", 0),
                    "compression": stats.get("compression", "")}

    if declared > 0 and available < min(declared, MAX_SCAN):
        note = _note_add(note, "文件在声明大小前结束")
    dst = _unique_file(out_dir, stem, offset, kind)
    deadline = time.monotonic() + MAX_ARCHIVE_SECONDS
    out_len = 0
    truncated = declared > available
    try:
        if kind in ("gzip", "zlib", "bzip2", "xz", "lzma"):
            length = min(limit, available)
            key = (out_dir, p.resolve(), offset, length, kind, _digest_window(p, offset, length))
            epoch, cached = _STREAM_CACHE.lookup(key)
            if cached:
                old, digest, old_note = cached
                if (not old.is_symlink() and old.is_file() and old.stat().st_size <= MAX_UNPACK
                        and old.resolve().parent == out_dir.resolve()
                        and _digest_window(old, 0, old.stat().st_size) == digest):
                    # The bytes may match even if this request extends past EOF.
                    if truncated:
                        old_note = _note_add(old_note, "请求范围超出文件末尾，输入已截断")
                    return dict(path=str(old), size=old.stat().st_size, files=1, kind=kind,
                                truncated=truncated, source=str(p), offset=offset, note=old_note,
                                dir=False, reused=True)
            # Respect the selected input window. Passing the raw file handle
            # here let a short partition read bytes past its declared size and
            # could turn a truncated stream into a seemingly valid extraction.
            with p.open("rb") as f:
                view = _WindowFile(f, offset, min(limit, available))
                out_len, note, incomplete = _stream_decompress(
                    kind, view, dst, note, deadline, MAX_FW_OUTPUT_TOTAL-used_bytes)
                truncated |= incomplete
            if not truncated and _digest_window(p, offset, length) == key[-1]:
                _STREAM_CACHE.store(epoch, key, (dst, _digest_window(dst, 0, out_len), note))
        else:
            start = offset
            if kind == "png":
                need = _png_span(p, offset, min(limit, available), deadline)
                # _png_span validated the full IHDR..IEND frame and all CRCs, so
                # an oversized declared selection range does not mean truncation.
                truncated = False
            elif kind == "uimage":
                if len(head) < 64 or head[:4] != b"\x27\x05\x19\x56":
                    raise RuntimeError("uImage 文件头无效，请检查偏移")
                if not _candidate_ok(kind, head, 0):
                    raise RuntimeError("uImage 文件头 CRC 校验失败")
                start += 64
                body, = struct.unpack_from(">I", head, 12)
                need = min(body, limit - 64, available - 64)
                if need < body:
                    truncated = True
                    note = _note_add(note, f"头部声明 {body} 字节，实际截断")
            else:
                if kind == "ubi":
                    note = _note_add(note, "根文件系统解包暂不支持该格式，已切出镜像文件")
                need = min(image_need or limit, limit, available)
                truncated |= need < (image_need or declared or available)
                if kind == "rar":
                    if not head.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
                        raise RuntimeError("RAR 签名无效")
                    note = _note_add(note, "仅切出 RAR 原始范围，未解码成员或校验压缩表，可能包含尾随数据")
                if not kind or kind == "raw":
                    note = _note_add(note, "仅复制原始字节，未解包或解密")
            if need > MAX_FW_OUTPUT_TOTAL - used_bytes:
                raise RuntimeError("固件提取目录超过全局预算")
            with p.open("rb") as f:
                f.seek(start)
                out_len = _stream_copy(f, dst, need, deadline)
            truncated |= out_len < need
    except Exception as e:
        try:
            dst.unlink()
        except OSError:
            pass
        raise RuntimeError(f"{kind} 解压失败: {e}")

    if truncated:
        note = _note_add(note, f"输出已截断，仅写入 {out_len} 字节，请缩小提取范围或分段提取")
    return {"path": str(dst), "size": out_len, "files": 1, "kind": kind, "truncated": truncated,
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
    6: "MIPS64", 7: "PowerPC", 8: "IBM S390", 9: "SuperH", 10: "SPARC",
    11: "SPARC64", 12: "M68K", 13: "Nios-32", 14: "MicroBlaze", 15: "Nios-II",
    16: "Blackfin", 17: "AVR32", 18: "ST200", 19: "Sandbox", 20: "NDS32",
    21: "OpenRISC", 22: "ARM64", 23: "ARC", 24: "x86_64", 25: "Xtensa",
    26: "RISC-V", 27: "LoongArch",
}
_UIMAGE_TYPE = {
    0: "Invalid", 1: "独立程序", 2: "内核镜像", 3: "内存盘", 4: "多文件镜像",
    5: "固件镜像", 6: "脚本", 7: "文件系统镜像", 8: "设备树", 9: "Kirkwood",
    10: "i.MX 启动镜像", 11: "DaVinci UBL", 12: "OMAP 配置", 13: "TF-A",
    14: "VxWorks 镜像", 15: "PBL 镜像",
}
_UIMAGE_COMP = {0: "不压缩", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}


def uimage_info(path: str, offset: int = 0):
    offset = _offset(offset)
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
    offset = _offset(offset)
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
        from .svd_dtb import MAX_FDT_BLOB_BYTES
        if totalsize > MAX_FDT_BLOB_BYTES:
            raise RuntimeError("设备树超过 8 MiB 上限")
        if totalsize < 40 or totalsize > fsize - offset:
            raise RuntimeError("设备树 totalsize 越界")
        f.seek(offset)
        blob = f.read(totalsize)
    version, _, _, strings_size, struct_size = struct.unpack_from(">5I", head, 20)
    if version >= 17:
        n = off_struct + struct_size
        str_end = off_strings + strings_size
        non_overlapping = (n <= off_strings) or (str_end <= off_struct)
        if (len(blob) != totalsize or off_struct % 4
                or not (40 <= off_struct < n <= totalsize)
                or not (40 <= off_strings <= str_end <= totalsize)
                or not non_overlapping):
            raise RuntimeError("设备树结构区偏移越界")
    else:
        n = off_strings if off_struct < off_strings else totalsize
        str_end = min(totalsize, off_strings + strings_size) if version >= 3 else totalsize
        if (len(blob) != totalsize or off_struct % 4
                or not (40 <= off_struct < n <= totalsize)
                or not (40 <= off_strings <= str_end <= totalsize)):
            raise RuntimeError("设备树结构区偏移越界")

    def cstr(start, end):
        stop = blob.find(b"\0", start, min(end, start + 1025))
        if stop < 0:
            raise RuntimeError("设备树名称未终止或超过长度上限")
        return blob[start:stop].decode("utf-8", errors="replace"), stop + 1

    lines = []
    depth = 0
    pos = off_struct
    remaining = (2 << 20) - 64
    max_lines = min(20000, max(1, int(max_lines)))
    truncated = False
    ended = False

    def emit(text):
        nonlocal remaining, truncated
        remaining -= 4 * depth + len(text) + 1
        if remaining < 0:
            truncated = True
            return
        lines.append("    " * depth + text)

    while pos + 4 <= n and not truncated:
        if len(lines) >= max_lines:
            truncated = True
            break
        tok = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        if tok == 1:  # FDT_BEGIN_NODE
            if depth >= 64:
                raise RuntimeError("设备树嵌套深度超过 64 层上限")
            name, after = cstr(pos, n)
            pos = (after + 3) & ~3
            if depth == 0 and not name:
                name = "/"
            emit(f"{name} {{")
            depth += 1
        elif tok == 2:  # FDT_END_NODE
            if not depth:
                raise RuntimeError("设备树节点闭合错误")
            depth -= 1
            emit("};")
        elif tok == 3:  # FDT_PROP
            if not depth or pos + 8 > n:
                raise RuntimeError("设备树属性头损坏")
            plen, nameoff = struct.unpack_from(">II", blob, pos)
            pos += 8
            if plen > n - pos or nameoff >= str_end - off_strings:
                raise RuntimeError("设备树属性越界")
            raw = blob[pos:pos + min(plen, 256)]
            pos = (pos + plen + 3) & ~3
            name, _ = cstr(off_strings + nameoff, str_end)
            if plen > len(raw):
                preview_text = None
                try:
                    cand = raw.rstrip(b"\x00").decode("utf-8")
                    if cand and all(32 <= ord(ch) < 127 or ch in "\t\r\n" for ch in cand):
                        preview_text = cand.replace("\\", "\\\\").replace('"', '\\"')
                except UnicodeDecodeError:
                    preview_text = None
                if preview_text is not None:
                    emit(f'{name} = "{preview_text}..."; /* 预览前 256 字节，共 {plen} 字节 */')
                else:
                    emit(f"{name} = [{raw.hex()}]; /* 预览前 256 字节，共 {plen} 字节 */")
                continue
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
                            value = "= " + ", ".join(f'"{x.decode("utf-8", "replace")}"' for x in parts if x)
                        else:
                            value = f'= "{text}"'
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
            ended = True
            break
        else:
            raise RuntimeError(f"设备树结构损坏：未知 token 0x{tok:x} @ {pos - 4:#x}")
    if truncated:
        lines.append("... （输出已截断）")
    elif depth or not ended:
        raise RuntimeError("设备树结构未完整结束")
    return {"offset": offset, "size": totalsize, "lines": len(lines), "text": "\n".join(lines)}


def parse_dtb_summary(blob: bytes, max_nodes: int = 4000):
    """直接从二进制 FDT（.dtb 或固件内嵌 DTB）提取结构化硬件拓扑：
    model / compatible / chosen(bootargs, stdout-path) / aliases / 启用的外设节点
    （UART、看门狗、SPI/MTD 分区表、I2C 从设备地址、网卡 PHY、GPIO 按键/LED）。"""
    if len(blob) < 40 or blob[:4] != b"\xd0\x0d\xfe\xed":
        return None
    totalsize, off_struct, off_strings = struct.unpack_from(">III", blob, 4)
    if totalsize < 40 or totalsize > len(blob) or off_struct >= totalsize or off_strings >= totalsize:
        return None
    blob = blob[:totalsize]
    str_block = blob[off_strings:]

    def cstr(buf, start):
        end = buf.find(b"\x00", start)
        if end < 0:
            end = len(buf)
        return buf[start:end].decode("utf-8", errors="replace")

    def strlist(raw):
        parts = [p.decode("utf-8", "ignore").strip() for p in raw.rstrip(b"\x00").split(b"\x00")]
        return [p for p in parts if p and all(32 <= ord(c) < 127 for c in p)]

    stack = []
    nodes = []
    pos = off_struct
    n = len(blob)
    while pos + 4 <= n and len(nodes) < max_nodes:
        tok = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        if tok == 1:
            name = cstr(blob, pos)
            pos = (pos + len(name.encode("utf-8", "replace")) + 1 + 3) & ~3
            path = "/" if not stack else (("/".join(stack) + "/" + name).replace("//", "/"))
            node = {"name": name or "/", "path": path, "props": {}, "parent": stack[-1] if stack else ""}
            stack.append(path if path != "/" else "")
            nodes.append(node)
        elif tok == 2:
            if stack:
                stack.pop()
        elif tok == 3:
            if pos + 8 > n:
                break
            plen, nameoff = struct.unpack_from(">II", blob, pos)
            pos += 8
            raw = blob[pos:pos + plen]
            pos = (pos + plen + 3) & ~3
            if stack is not None and nodes:
                pname = cstr(str_block, nameoff)
                # 仅保留关键软硬联动属性，防止超大 DTB 占用过多内存
                if pname in ("compatible", "model", "status", "bootargs", "stdout-path",
                             "linux,stdout-path", "reg", "label", "phy-mode",
                             "timeout-sec", "read-only") or (len(stack) <= 2 and plen <= 256):
                    cur = nodes[-1] if stack else None
                    # 找当前栈顶对应节点
                    cur_path = ("/" + "/".join(x.lstrip("/") for x in stack if x)) if any(stack) else "/"
                    for nd in reversed(nodes):
                        if nd["path"] == cur_path:
                            nd["props"][pname] = raw
                            break
        elif tok == 4:
            continue
        elif tok == 9:
            break
        else:
            break

    by_path = {nd["path"]: nd for nd in nodes}
    root_p = (by_path.get("/") or {}).get("props") or {}
    aliases = {}
    if "/aliases" in by_path:
        for k, raw in by_path["/aliases"]["props"].items():
            sl = strlist(raw)
            if sl:
                aliases[k] = sl[0]
    chosen_p = (by_path.get("/chosen") or {}).get("props") or {}
    bootargs = (strlist(chosen_p.get("bootargs", b"")) or [""])[0]
    stdout_path = (strlist(chosen_p.get("stdout-path", b"") or chosen_p.get("linux,stdout-path", b"")) or [""])[0]
    stdout_resolved = ""
    if stdout_path:
        alias_key = stdout_path.split(":", 1)[0].strip()
        stdout_resolved = aliases.get(alias_key, alias_key)

    def reg_first_hex(raw):
        if not raw or len(raw) < 4:
            return ""
        if len(raw) >= 8 and struct.unpack_from(">I", raw, 0)[0] == 0:
            v = struct.unpack_from(">Q", raw, 0)[0]
            return "0x%x" % v if v else "0x0"
        return "0x%x" % struct.unpack_from(">I", raw, 0)[0]

    peripherals = []
    i2c_devices = []
    partitions = []
    for nd in nodes:
        p = nd["props"]
        st = (strlist(p.get("status", b"")) or ["okay"])[0].lower()
        if st == "disabled":
            continue
        nm = nd["name"].lower()
        compat = strlist(p.get("compatible", b""))
        cblob = " ".join(compat).lower()
        reg_hex = reg_first_hex(p.get("reg", b""))
        parent_path = nd["path"].rsplit("/", 1)[0] or "/"
        # MTD 分区节点
        if "partitions" in parent_path.lower() and p.get("reg"):
            lbl = (strlist(p.get("label", b"")) or [nd["name"].split("@")[0]])[0]
            raw_r = p["reg"]
            off_v = struct.unpack_from(">I", raw_r, 0)[0] if len(raw_r) >= 4 else 0
            sz_v = struct.unpack_from(">I", raw_r, 4)[0] if len(raw_r) >= 8 else 0
            partitions.append({
                "label": lbl, "offset": "0x%x" % off_v, "size": "0x%x" % sz_v,
                "read_only": "read-only" in p,
            })
            continue
        # I2C 总线下的子从设备（如 hym8563@51, fusb302@22, aw9523@5b, at24@50）
        parent_nd = by_path.get(parent_path)
        if parent_nd and ("i2c" in parent_nd["name"].lower()) and "@" in nm and compat:
            i2c_devices.append({
                "bus": parent_nd["name"], "node": nd["name"], "addr": reg_hex or ("0x" + nm.split("@", 1)[1]),
                "compatible": compat[0],
            })
            continue
        kind = ""
        if any(k in nm or k in cblob for k in ("watchdog", "wdt")):
            kind = "watchdog"
        elif nm.startswith(("serial@", "uart@")) or "uart" in cblob or "serial" in cblob:
            kind = "uart"
        elif nm.startswith(("ethernet@", "gmac@")) or "gmac" in cblob or "dwmac" in cblob:
            kind = "ethernet"
        elif nm.startswith(("spi@", "sfc@", "fspi@", "qspi@")):
            kind = "spi"
        elif "gpio-keys" in cblob:
            kind = "keys"
        if kind and len(peripherals) < 32:
            extra = ""
            if kind == "watchdog" and p.get("timeout-sec") and len(p["timeout-sec"]) >= 4:
                extra = "timeout=%ds" % struct.unpack_from(">I", p["timeout-sec"], 0)[0]
            elif kind == "ethernet" and p.get("phy-mode"):
                extra = (strlist(p["phy-mode"]) or [""])[0]
            peripherals.append({
                "kind": kind, "node": nd["name"], "path": nd["path"],
                "reg": reg_hex, "compatible": compat[0] if compat else "", "extra": extra,
            })
    return {
        "model": (strlist(root_p.get("model", b"")) or [""])[0],
        "compatible": strlist(root_p.get("compatible", b""))[:6],
        "bootargs": bootargs,
        "stdout_path": stdout_path,
        "stdout_node": stdout_resolved,
        "peripherals": peripherals,
        "i2c_devices": i2c_devices[:24],
        "partitions": partitions[:24],
    }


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
MAX_DIFF_META_BYTES = 32 * 1024 * 1024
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
        meta_path = root / "_takeapart_meta.json"
        if meta_path.stat().st_size > MAX_DIFF_META_BYTES:
            return {}
        doc = json.loads(meta_path.read_bytes().decode("utf-8", "replace"))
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
        if depth > 48:
            return
        try:
            iterator = os.scandir(base)
        except OSError:
            return
        try:
            for ent in iterator:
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
        finally:
            iterator.close()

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
    a_root, b_root = rootfs_path(path_a), rootfs_path(path_b)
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
