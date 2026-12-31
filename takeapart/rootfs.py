"""只读根文件系统解包（SquashFS 4.0）。

这是按公开的 SquashFS 磁盘格式写的独立实现，不包含 squashfs-tools 的代码，
因此可以随 MIT 项目分发。当前支持：
  - SquashFS 4.0（LE/BE）
  - gzip / lzma / xz / lz4 / zstd 压缩
  - 普通文件、稀疏块、fragment、目录、符号链接
  - 不安全文件名、大小写冲突、路径穿越、文件数/总大小上限

SquashFS LZO 压缩未内置（需要额外解码器），遇到时会抛出 UnsupportedRootfs，
由 firmware.extract_firmware 回退成“只切出镜像文件”。
"""

import bisect
import ctypes
import functools
import hashlib
import json
import lzma
import os
import shutil
import stat
import struct
import threading
import time
import zlib

from pathlib import Path

META_SIZE = 8192
MAX_FILES = 10000
MAX_BYTES = 512 * 1024 * 1024
MAX_FILE = 256 * 1024 * 1024
MAX_DIR_BYTES = 16 * 1024 * 1024
MAX_IMAGE = 16 * 1024**3
MAX_IMAGE_FILES = 100000
MAX_ROOTFS_SECONDS = 60

_RESERVATION_LOCK = threading.RLock()
_INFLIGHT_RESERVATIONS = {}


def _reservation_key(folder):
    try:
        return str(Path(folder).resolve()).casefold()
    except (OSError, TypeError, ValueError):
        return str(folder or "").casefold()


def _reserve_disk(folder, amount):
    """Atomically reserve an in-flight extraction write against free space."""
    try:
        amount = max(0, int(amount))
    except (TypeError, ValueError, OverflowError):
        return False
    if not amount:
        return True
    try:
        free = max(0, int(shutil.disk_usage(folder).free) - 1024**3)
    except (OSError, ValueError, TypeError):
        return False
    key = _reservation_key(folder)
    with _RESERVATION_LOCK:
        current = _INFLIGHT_RESERVATIONS.get(key, 0)
        available = max(0, min(MAX_IMAGE, free) - current)
        if amount > available:
            return False
        _INFLIGHT_RESERVATIONS[key] = current + amount
    return True


def _release_disk(folder, amount):
    try:
        amount = max(0, int(amount))
    except (TypeError, ValueError, OverflowError):
        return
    if not amount:
        return
    key = _reservation_key(folder)
    with _RESERVATION_LOCK:
        current = _INFLIGHT_RESERVATIONS.get(key, 0) - amount
        if current > 0:
            _INFLIGHT_RESERVATIONS[key] = current
        else:
            _INFLIGHT_RESERVATIONS.pop(key, None)


def image_budget(folder):
    # Keep 1 GiB available for the OS and file system overhead.
    try:
        free = max(0, int(shutil.disk_usage(folder).free) - 1024**3)
    except (OSError, ValueError, TypeError):
        return 0
    with _RESERVATION_LOCK:
        reserved = _INFLIGHT_RESERVATIONS.get(_reservation_key(folder), 0)
    return max(0, min(MAX_IMAGE, free) - reserved)


MAX_DEPTH = 40
MAX_NOTES = 8

_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL",
                 "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
                 "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"}

COMPRESSION = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}


class RootfsError(RuntimeError):
    pass


class UnsupportedRootfs(RootfsError):
    pass


@functools.lru_cache(maxsize=1)
def _zstd_decoder():
    # Load only the bundled DLL on Windows. One-shot decoding uses the caller's buffer.
    path = Path(__file__).resolve().parents[1] / "vendor/gdb/libzstd.dll"
    try:
        lib = ctypes.CDLL(str(path) if os.name == "nt" else "libzstd.so.1")
        decode = lib.ZSTD_decompress
        decode.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
        decode.restype = ctypes.c_size_t
        return decode
    except (OSError, AttributeError):
        return None


def _zstd_block(raw, want):
    if not 0 < want <= 1024 * 1024 or len(raw) > 2 * 1024 * 1024:
        raise RootfsError("Zstd 块过大")
    decode = _zstd_decoder()
    if decode is None:
        try:
            import zstandard
        except ImportError as exc:
            raise UnsupportedRootfs("缺少 libzstd 或 zstandard 解码器") from exc
        try:
            if zstandard.frame_content_size(raw) > want:
                raise RootfsError("Zstd 声明大小超限")
            return zstandard.ZstdDecompressor(max_window_size=4096).decompress(
                raw, max_output_size=want, allow_extra_data=False)
        except zstandard.ZstdError as exc:
            raise RootfsError("Zstd 数据无效") from exc
    dest = ctypes.create_string_buffer(want)
    size = decode(dest, want, bytes(raw), len(raw))
    if size > want:
        raise RootfsError("Zstd 数据损坏或超出块上限")
    return dest[:size]


def _zlib_bounded(raw, want):
    """有输出上限的 zlib/gzip 解压，避免解压炸弹。"""
    try:
        d = zlib.decompressobj()
        return d.decompress(raw, want)
    except zlib.error:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        return d.decompress(raw, want)


def _read_vli(buf, pos, end):
    value = 0
    shift = 0
    for _ in range(9):
        if pos >= end:
            raise RootfsError("XZ 长度字段截断")
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, pos
        shift += 7
    raise RootfsError("XZ 长度字段过长")


def _xz_guard(raw, want):
    """检查 XZ 块头的声明输出与 LZMA2 字典大小，挡住解压炸弹。

    SquashFS 每个压缩块是一个独立 XZ 流，块头会声明 uncompressed size
    和 LZMA2 dict_size；两者都必须落在当前块的上限内。
    """
    if raw[:6] != b"\xfd7zXZ\x00":
        return
    if len(raw) < 16:
        raise RootfsError("XZ 流头不完整")
    pos = 12
    hdr_size = (raw[pos] + 1) * 4
    if hdr_size < 8 or pos + hdr_size > len(raw):
        raise RootfsError("XZ 块头尺寸异常")
    flags = raw[pos + 1]
    p = pos + 2
    end = pos + hdr_size - 4  # 去掉块头 CRC32
    if flags & 0x40:
        _comp, p = _read_vli(raw, p, end)
    if flags & 0x80:
        usize, p = _read_vli(raw, p, end)
        if usize > want:
            raise RootfsError("XZ 声明输出 %d 超过上限 %d" % (usize, want))
    limit = max(4 * 1024 * 1024, want)
    for _ in range((flags & 0x03) + 1):
        fid, p = _read_vli(raw, p, end)
        psize, p = _read_vli(raw, p, end)
        if psize > 64 or p + psize > end:
            raise RootfsError("XZ 过滤器属性越界")
        props = raw[p:p + psize]
        p += psize
        if fid == 0x21 and psize == 1:
            prop = props[0]
            dict_size = (0xFFFFFFFF if prop == 40
                         else (2 | (prop & 1)) << (prop // 2 + 11))
            if dict_size > limit:
                raise RootfsError("XZ 字典 %d 超过上限 %d" % (dict_size, limit))


def _lzma_guard(raw, want):
    """检查 .lzma (LZMA alone) 头里的字典与声明输出大小。"""
    if len(raw) < 13:
        raise RootfsError("LZMA 头不完整")
    dict_size = struct.unpack_from("<I", raw, 1)[0]
    usize = struct.unpack_from("<Q", raw, 5)[0]
    limit = max(4 * 1024 * 1024, want)
    if dict_size > limit:
        raise RootfsError("LZMA 字典 %d 超过上限 %d" % (dict_size, limit))
    if usize != 0xFFFFFFFFFFFFFFFF and usize > want:
        raise RootfsError("LZMA 声明输出 %d 超过上限 %d" % (usize, want))


def _lz4_block(src, out_len):
    """解压 SquashFS 使用的原始 LZ4 block（无帧头，输出长度已知）。

    所有长度字段在复制前先与 out_len 比较；扩展长度字节也有上限，
    避免构造块让循环跑几十亿次或把内存撑爆。
    """
    if out_len < 0 or out_len > 64 * 1024 * 1024:
        raise RootfsError("LZ4 输出长度异常")
    dst = bytearray()
    i = 0
    n = len(src)
    ext_limit = out_len // 255 + 2

    def read_ext(base):
        nonlocal i
        value = base
        count = 0
        while True:
            if i >= n:
                raise RootfsError("LZ4 长度字节截断")
            b = src[i]
            i += 1
            value += b
            if b != 255:
                return value
            count += 1
            if count > ext_limit:
                raise RootfsError("LZ4 长度字段异常")

    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            lit = read_ext(15)
        if lit:
            if lit > out_len - len(dst) or i + lit > n:
                raise RootfsError("LZ4 字面量越界")
            dst += src[i:i + lit]
            i += lit
        if i >= n:
            break
        if i + 2 > n:
            raise RootfsError("LZ4 偏移截断")
        off = src[i] | (src[i + 1] << 8)
        i += 2
        if off == 0 or off > len(dst):
            raise RootfsError("LZ4 回溯偏移非法")
        mlen = token & 0x0F
        if mlen == 15:
            mlen = read_ext(15)
        mlen += 4
        if mlen > out_len - len(dst):
            raise RootfsError("LZ4 匹配长度越界")
        start = len(dst) - off
        for k in range(mlen):
            dst.append(dst[start + k])
    if len(dst) != out_len:
        raise RootfsError("LZ4 长度不符：%d != %d" % (len(dst), out_len))
    return bytes(dst)


class SquashFS:
    """SquashFS 4.0 只读解析器。data 从镜像的 magic 开始。"""

    def __init__(self, data, base=0):
        self.d = data
        self.base = int(base)
        sb = data[self.base:self.base + 96]
        if len(sb) < 96 or sb[:4] not in (b"hsqs", b"sqsh"):
            raise RootfsError("不是 SquashFS 镜像（magic 不匹配）")
        self.be = sb[:4] == b"sqsh"
        e = ">" if self.be else "<"
        try:
            (magic, self.inode_count, self.mtime, self.block_size, self.frag_count,
             self.compression, self.block_log, self.flags, self.no_ids,
             self.major, self.minor, self.root_ref, self.bytes_used,
             self.id_table, self.xattr_table, self.inode_table,
             self.dir_table, self.frag_table, self.lookup_table) = struct.unpack(
                e + "4sIIIIHHHHHHQQQQQQQQ", sb)
        except struct.error as exc:
            raise RootfsError("SquashFS 超级块不完整：%s" % exc) from exc
        if (self.major, self.minor) != (4, 0):
            raise RootfsError("只支持 SquashFS 4.0，当前 %d.%d" % (self.major, self.minor))
        if self.block_size <= 0 or self.block_size > 1024 * 1024:
            raise RootfsError("SquashFS block size 异常：%d" % self.block_size)
        self.e = e
        self.compression_name = COMPRESSION.get(self.compression, "unknown")
        self._meta_cache = {}
        self._frag_cache = None

    @property
    def uncompressed_fragments(self):
        return bool(self.flags & 0x0008)

    def _u16(self, b, o):
        return struct.unpack_from(self.e + "H", b, o)[0]

    def _u32(self, b, o):
        return struct.unpack_from(self.e + "I", b, o)[0]

    def _u64(self, b, o):
        return struct.unpack_from(self.e + "Q", b, o)[0]

    def _decompress(self, raw, want, what="块"):
        # 所有解压器都必须带上限：压缩块可以很小，但展开后可能是数 GB
        if want <= 0:
            return b""
        c = self.compression
        try:
            if c == 1:
                out = _zlib_bounded(raw, want)
            elif c == 2:
                if raw[:6] == b"\xfd7zXZ\x00":
                    _xz_guard(raw, want)
                    out = lzma.LZMADecompressor(
                        format=lzma.FORMAT_XZ).decompress(raw, max_length=want)
                else:
                    _lzma_guard(raw, want)
                    out = lzma.LZMADecompressor(
                        format=lzma.FORMAT_ALONE).decompress(raw, max_length=want)
            elif c == 4:
                _xz_guard(raw, want)
                out = lzma.LZMADecompressor(
                    format=lzma.FORMAT_XZ).decompress(raw, max_length=want)
            elif c == 5:
                out = _lz4_block(raw, want)
            elif c == 3:
                raise UnsupportedRootfs("SquashFS 使用 LZO 压缩，当前未内置 LZO 解码器")
            elif c == 6:
                out = _zstd_block(raw, want)
            else:
                raise UnsupportedRootfs("未知 SquashFS 压缩类型 %d" % c)
        except UnsupportedRootfs:
            raise
        except Exception as exc:
            raise RootfsError("%s解压失败：%s" % (what, exc)) from exc
        if len(out) > want:
            out = out[:want]
        return out

    def meta_block(self, abs_off):
        if abs_off in self._meta_cache:
            return self._meta_cache[abs_off]
        if abs_off < 0 or abs_off + 2 > len(self.d):
            raise RootfsError("元数据块越界 @0x%x" % abs_off)
        hdr = self._u16(self.d[abs_off:abs_off + 2], 0)
        size = hdr & 0x7FFF
        uncompressed = bool(hdr & 0x8000)
        raw = self.d[abs_off + 2:abs_off + 2 + size]
        if len(raw) < size:
            raise RootfsError("元数据块截断 @0x%x" % abs_off)
        data = raw if uncompressed else self._decompress(raw, META_SIZE, "元数据")
        item = (data, abs_off + 2 + size)
        self._meta_cache[abs_off] = item
        return item

    def meta_read(self, table_start, block_off, inner, size):
        """从 table_start + block_off 的元数据流读取 size 字节（可跨块）。"""
        if size < 0 or size > 16 * 1024 * 1024:
            raise RootfsError("元数据读取长度异常：%d" % size)
        abs_off = self.base + table_start + block_off
        data, nxt = self.meta_block(abs_off)
        if inner < 0 or inner > len(data):
            raise RootfsError("元数据内偏移越界：%d" % inner)
        out = bytearray(data[inner:])
        guard = 0
        while len(out) < size:
            data, nxt = self.meta_block(nxt)
            out += data
            guard += 1
            if guard > 64:
                raise RootfsError("元数据链过长")
        return bytes(out[:size])

    def inode(self, ref):
        block_off = (ref >> 16) & 0xFFFFFFFF
        inner = ref & 0xFFFF
        head = self.meta_read(self.inode_table, block_off, inner, 16)
        typ = self._u16(head, 0)
        mode = self._u16(head, 2)
        uid = self._u16(head, 4)
        gid = self._u16(head, 6)
        mtime = self._u32(head, 8)
        ino = self._u32(head, 12)
        info = {"type": typ, "mode": mode, "uid": uid, "gid": gid,
                "mtime": mtime, "ino": ino, "ref": ref}

        if typ == 1:  # 基本目录
            b = self.meta_read(self.inode_table, block_off, inner, 32)
            (start_block, nlink, file_size, block_offset, parent) = struct.unpack_from(
                self.e + "IIHHI", b, 16)
            info.update(kind="dir", start_block=start_block, file_size=file_size,
                        block_offset=block_offset, nlink=nlink, parent=parent)
        elif typ == 8:  # 扩展目录
            b = self.meta_read(self.inode_table, block_off, inner, 40)
            (nlink, file_size, start_block, parent, _i_count, block_offset, _xattr) = \
                struct.unpack_from(self.e + "IIIIHHI", b, 16)
            info.update(kind="dir", start_block=start_block, file_size=file_size,
                        block_offset=block_offset, nlink=nlink, parent=parent)
        elif typ == 2:  # 基本文件
            b = self.meta_read(self.inode_table, block_off, inner, 32)
            (start_block, fragment, frag_off, file_size) = struct.unpack_from(
                self.e + "IIII", b, 16)
            info.update(kind="file", start_block=start_block, fragment=fragment,
                        frag_off=frag_off, file_size=file_size, ext=False)
        elif typ == 9:  # 扩展文件
            b = self.meta_read(self.inode_table, block_off, inner, 56)
            (start_block, file_size, _sparse, _nlink, fragment, frag_off, _xattr) = \
                struct.unpack_from(self.e + "QQQIIII", b, 16)
            info.update(kind="file", start_block=start_block, fragment=fragment,
                        frag_off=frag_off, file_size=file_size, ext=True)
        elif typ in (3, 10):  # 符号链接
            b = self.meta_read(self.inode_table, block_off, inner, 24)
            _nlink, size = struct.unpack_from(self.e + "II", b, 16)
            if size > 65535:
                raise RootfsError("符号链接长度异常：%d" % size)
            target = self.meta_read(self.inode_table, block_off, inner, 24 + size)[24:24 + size]
            info.update(kind="symlink", target=target.decode("utf-8", "replace"),
                        file_size=size)
        elif typ in (4, 5, 11, 12):
            info.update(kind="dev")
        elif typ in (6, 7, 13, 14):
            info.update(kind="special")
        else:
            info.update(kind="unknown")
        return info

    def dir_entries(self, ino):
        raw = self.meta_read(self.dir_table, ino["start_block"],
                             ino["block_offset"], ino["file_size"])
        out = []
        pos = 0
        n = len(raw)
        while pos + 12 <= n:
            count = self._u32(raw, pos)
            start_block = self._u32(raw, pos + 4)
            base_ino = self._u32(raw, pos + 8)
            pos += 12
            for _ in range(count + 1):
                if pos + 8 > n:
                    break
                offset = self._u16(raw, pos)
                inode_off = struct.unpack_from(self.e + "h", raw, pos + 2)[0]
                typ = self._u16(raw, pos + 4)
                name_size = self._u16(raw, pos + 6) + 1
                pos += 8
                if name_size > 256 or pos + name_size > n:
                    raise RootfsError("目录项名称越界")
                name = raw[pos:pos + name_size].decode("utf-8", "replace")
                pos += name_size
                out.append({
                    "name": name,
                    "type": typ,
                    "ref": (start_block << 16) | offset,
                    "ino": base_ino + inode_off,
                })
            if len(out) > MAX_FILES * 4:
                raise RootfsError("目录项数量异常")
        return out

    def _fragments(self):
        if self.frag_count > 524288:
            raise RootfsError("fragment 数量过大")
        if self._frag_cache is not None:
            return self._frag_cache
        entries = []
        if self.frag_count:
            start = self.base + self.frag_table
            table = self.d[start:start + self.frag_count * 8]
            if len(table) < self.frag_count * 8:
                raise RootfsError("fragment 查找表截断")
            for i in range(self.frag_count):
                ptr = self._u64(table, i * 8)
                data, _ = self.meta_block(self.base + ptr)
                for j in range(0, len(data) - 15, 16):
                    if len(entries) >= self.frag_count:
                        break
                    entries.append((self._u64(data, j), self._u32(data, j + 8)))
                if len(entries) >= self.frag_count:
                    break
            if len(entries) != self.frag_count:
                raise RootfsError("fragment 表长度不符：%d != %d"
                                  % (len(entries), self.frag_count))
        self._frag_cache = entries
        return entries

    def read_file(self, ino):
        if ino["file_size"] > MAX_FILE:
            raise UnsupportedRootfs("单文件超过内存读取上限")
        return b"".join(self.file_chunks(ino))

    def file_chunks(self, ino):
        size = ino["file_size"]
        if size == 0:
            return
        if size > MAX_IMAGE:
            raise UnsupportedRootfs("单文件超过 %d MB" % (MAX_IMAGE // (1024 * 1024)))
        bs = self.block_size
        fragment = ino["fragment"]
        nblocks = (size + bs - 1) // bs
        if fragment != 0xFFFFFFFF:
            nblocks = size // bs
        hdr = 16 + (40 if ino.get("ext") else 16)
        b = self.meta_read(self.inode_table, (ino["ref"] >> 16) & 0xFFFFFFFF,
                           ino["ref"] & 0xFFFF, hdr + nblocks * 4)
        sizes = [self._u32(b, hdr + i * 4) for i in range(nblocks)]
        written = 0
        pos = ino["start_block"]
        for sz in sizes:
            want = min(bs, size - written)
            if want <= 0:
                break
            if sz == 0:
                written += want
                yield bytes(want)
                continue
            raw_len = sz & 0xFFFFFF
            if raw_len > len(self.d):
                raise RootfsError("数据块长度异常：%d" % raw_len)
            raw = self.d[self.base + pos:self.base + pos + raw_len]
            if len(raw) < raw_len:
                raise RootfsError("数据块截断 @0x%x" % (self.base + pos))
            pos += raw_len
            if sz & 0x01000000:
                data = raw
            else:
                data = self._decompress(raw, want, "数据")
            written += min(len(data), want)
            yield data[:want]
        if fragment != 0xFFFFFFFF and written < size:
            tail = size - written
            frags = self._fragments()
            if fragment >= len(frags):
                raise RootfsError("fragment 索引越界：%d" % fragment)
            fstart, fsize = frags[fragment]
            raw_len = fsize & 0xFFFFFF
            raw = self.d[self.base + fstart:self.base + fstart + raw_len]
            if len(raw) < raw_len:
                raise RootfsError("fragment 数据截断")
            data = raw if self.uncompressed_fragments else self._decompress(raw, bs, "fragment")
            if ino["frag_off"] + tail > len(data):
                raise RootfsError("fragment 偏移越界")
            written += tail
            yield data[ino["frag_off"]:ino["frag_off"] + tail]
        if written < size:
            raise RootfsError("文件数据不完整：%d/%d" % (written, size))

    def walk(self, ref=None, path="", depth=0, seen=None):
        if ref is None:
            ref = self.root_ref
        if seen is None:
            seen = set()
        if ref in seen or depth > MAX_DEPTH:
            return
        seen.add(ref)
        ino = self.inode(ref)
        if ino["kind"] != "dir":
            return
        for ent in self.dir_entries(ino):
            p = path + "/" + ent["name"]
            yield p, ent
            if ent["type"] in (1, 8):
                yield from self.walk(ent["ref"], p, depth + 1, seen)


CRAMFS_MAGIC = 0x28CD3D45
CRAMFS_PAGE = 4096
CRAMFS_UNCOMPRESSED = 1 << 31
CRAMFS_DIRECT_PTR = 1 << 30


class CramFS:
    """cramfs 只读解析器（小端，4 KiB 压缩页）。"""

    def __init__(self, data):
        self.d = data
        if len(data) < 76:
            raise RootfsError("cramfs 超级块不完整")
        magic, size, flags, _future = struct.unpack_from("<IIII", data, 0)
        if magic != CRAMFS_MAGIC:
            raise RootfsError("不是 cramfs 镜像（magic 不匹配）")
        self.size = size or len(data)
        self.flags = flags
        self.root = self._inode(data[64:76], 64)
        if self.root["mode"] == 0:
            raise RootfsError("cramfs 根 inode 为空")

    @staticmethod
    def _inode(blob, off):
        a, b, c = struct.unpack_from("<III", blob, 0)
        return {
            "mode": a & 0xFFFF,
            "uid": (a >> 16) & 0xFFFF,
            "size": b & 0xFFFFFF,
            "gid": (b >> 24) & 0xFF,
            "namelen": c & 0x3F,
            "offset": (c >> 6) & 0x3FFFFFF,
            "inode_off": off,
        }

    @staticmethod
    def kind(ino):
        m = ino["mode"]
        if stat.S_ISDIR(m):
            return "dir"
        if stat.S_ISREG(m):
            return "file"
        if stat.S_ISLNK(m):
            return "symlink"
        if stat.S_ISCHR(m) or stat.S_ISBLK(m):
            return "dev"
        if stat.S_ISFIFO(m) or stat.S_ISSOCK(m):
            return "special"
        return "unknown"

    def entries(self, ino):
        start = ino["offset"] << 2
        end = start + ino["size"]
        if start <= 0 or end > len(self.d):
            raise RootfsError("cramfs 目录偏移越界")
        pos = start
        while pos + 12 <= end:
            ent = self._inode(self.d[pos:pos + 12], pos)
            nbytes = ent["namelen"] << 2
            if nbytes > 252 or pos + 12 + nbytes > end:
                raise RootfsError("cramfs 目录项越界")
            raw = self.d[pos + 12:pos + 12 + nbytes]
            name = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
            ent["name"] = name
            yield ent
            pos += 12 + nbytes

    def read_data(self, ino):
        size = ino["size"]
        if size == 0:
            return b""
        if size > MAX_FILE:
            raise UnsupportedRootfs("单文件超过 %d MB" % (MAX_FILE // (1024 * 1024)))
        start = ino["offset"] << 2
        nblocks = (size + CRAMFS_PAGE - 1) // CRAMFS_PAGE
        if start <= 0 or start + nblocks * 4 > len(self.d):
            raise RootfsError("cramfs 块指针表越界")
        ptrs = struct.unpack_from("<%dI" % nblocks, self.d, start)
        out = bytearray()
        # Normal pointers are exclusive byte ends. Only DIRECT_PTR uses
        # word-addressed starts, with a u16 length for compressed blocks.
        cursor = start + nblocks * 4
        limit = min(self.size, len(self.d))
        for ptr in ptrs:
            addr = ptr & 0x3FFFFFFF
            want = min(CRAMFS_PAGE, size - len(out))
            plain = ptr & CRAMFS_UNCOMPRESSED
            if ptr & CRAMFS_DIRECT_PTR:
                cursor = addr << 2
                if not cursor or cursor + 2 > limit:
                    raise RootfsError("cramfs 直接块越界")
                if plain:
                    end = cursor + want
                else:
                    length = struct.unpack_from("<H", self.d, cursor)[0]
                    cursor += 2
                    end = cursor + length
            else:
                end = addr
            if not cursor <= end <= limit or end - cursor > 2 * CRAMFS_PAGE:
                raise RootfsError("cramfs 数据块偏移越界")
            data = self.d[cursor:end]
            cursor = end
            if not data and self.flags & 0x100 and not ptr & CRAMFS_DIRECT_PTR:
                data = bytes(want)
            elif not plain:
                try:
                    stream = zlib.decompressobj()
                    data = stream.decompress(data, want + 1)
                except zlib.error as exc:
                    raise RootfsError("cramfs 压缩块损坏") from exc
                if not stream.eof or stream.unused_data:
                    raise RootfsError("cramfs 压缩块长度错误")
            if len(data) != want:
                raise RootfsError("cramfs 数据块长度错误")
            out += data
        return bytes(out[:size])


EXT4_EXTENTS_FL = 0x00080000
EXT4_INLINE_DATA_FL = 0x10000000
EXT4_ENCRYPT_FL = 0x00000800
EXT4_FEATURE_INCOMPAT_FILETYPE = 0x0002
EXT4_FEATURE_INCOMPAT_EXTENTS = 0x0040
EXT4_FEATURE_INCOMPAT_64BIT = 0x0080
EXT4_FEATURE_RO_COMPAT_BIGALLOC = 0x0200
EXT4_EXTENT_MAGIC = 0xF30A
EXT4_XATTR_MAGIC = 0xEA020000
EXT4_XATTR_INDEX_SYSTEM = 7


class ExtFS:
    """ext2/3/4 只读解析器（extents + 直接/间接块）。"""

    def __init__(self, data):
        self.d = data
        if len(data) < 2048:
            raise RootfsError("ext 超级块不完整")
        sb = data[1024:2048]
        self.inodes_count = struct.unpack_from("<I", sb, 0)[0]
        self.blocks_count = struct.unpack_from("<I", sb, 4)[0]
        self.first_data_block = struct.unpack_from("<I", sb, 20)[0]
        self.log_block_size = struct.unpack_from("<I", sb, 24)[0]
        self.blocks_per_group = struct.unpack_from("<I", sb, 32)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 40)[0]
        self.magic = struct.unpack_from("<H", sb, 56)[0]
        self.rev_level = struct.unpack_from("<I", sb, 76)[0]
        self.inode_size = struct.unpack_from("<H", sb, 88)[0] or 128
        self.feature_compat = struct.unpack_from("<I", sb, 92)[0]
        self.feature_incompat = struct.unpack_from("<I", sb, 96)[0]
        self.feature_ro_compat = struct.unpack_from("<I", sb, 100)[0]
        self.log_cluster_size = struct.unpack_from("<I", sb, 28)[0]
        desc_size = struct.unpack_from("<H", sb, 254)[0]
        if self.magic != 0xEF53:
            raise RootfsError("不是 ext2/3/4 镜像（magic 不匹配）")
        if self.log_block_size > 6:
            raise RootfsError("ext block size 异常")
        self.block_size = 1024 << self.log_block_size
        if self.block_size < 1024 or self.block_size > 65536:
            raise RootfsError("ext block size 异常：%d" % self.block_size)
        if self.inodes_per_group <= 0 or self.blocks_per_group <= 0:
            raise RootfsError("ext 组参数异常")
        if self.inode_size < 128 or self.inode_size > self.block_size:
            raise RootfsError("ext inode size 异常：%d" % self.inode_size)
        self.is64 = bool(self.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT)
        self.desc_size = desc_size if self.is64 and desc_size >= 32 else 32
        if self.desc_size > self.block_size:
            raise RootfsError("ext 组描述符过大")
        self.filetype = bool(self.feature_incompat & EXT4_FEATURE_INCOMPAT_FILETYPE)
        self.has_extents = bool(self.feature_incompat & EXT4_FEATURE_INCOMPAT_EXTENTS)
        self.bigalloc = bool(self.feature_ro_compat & EXT4_FEATURE_RO_COMPAT_BIGALLOC)
        if self.bigalloc:
            # In bigalloc images extent logical/physical values are clusters,
            # while inode file offsets remain expressed in filesystem blocks.
            # Keep the ratio bounded so malformed images cannot make the
            # address conversion or sparse reads unbounded.
            if self.log_cluster_size < self.log_block_size or self.log_cluster_size > 20:
                raise RootfsError("ext4 cluster size 异常")
            self.cluster_size = 1 << self.log_cluster_size
            if self.cluster_size < self.block_size or self.cluster_size > (1 << 20):
                raise RootfsError("ext4 cluster size 超出安全范围")
            self.cluster_ratio = self.cluster_size // self.block_size
            if self.cluster_ratio <= 0 or self.cluster_ratio > 1024:
                raise RootfsError("ext4 cluster/block 比例异常")
            if not self.has_extents:
                raise UnsupportedRootfs("ext4 bigalloc 需要 extents 特性")
        else:
            self.cluster_size = self.block_size
            self.cluster_ratio = 1
        self.gdt_offset = (self.first_data_block + 1) * self.block_size
        self.ptr_per_block = self.block_size // 4
        self._extent_cache = {}
        self._extent_budget = 524288

    def _read(self, off, size):
        if off < 0 or size < 0 or off + size > len(self.d):
            raise RootfsError("ext 读取越界 @0x%x + %d" % (off, size))
        return self.d[off:off + size]

    def _ptr(self, block_no, index):
        if block_no <= 0:
            return 0
        off = block_no * self.block_size + index * 4
        if off + 4 > len(self.d):
            return 0
        return struct.unpack("<I", self._read(off, 4))[0]

    def inode(self, ino):
        if ino < 1 or ino > self.inodes_count:
            raise RootfsError("ext inode 越界：%d" % ino)
        group = (ino - 1) // self.inodes_per_group
        index = (ino - 1) % self.inodes_per_group
        desc = self.gdt_offset + group * self.desc_size
        if desc + 32 > len(self.d):
            raise RootfsError("ext 组描述符越界")
        table = struct.unpack("<I", self._read(desc + 8, 4))[0]
        if self.is64 and self.desc_size >= 0x2C:
            table |= struct.unpack("<I", self._read(desc + 0x28, 4))[0] << 32
        off = table * self.block_size + index * self.inode_size
        raw = self._read(off, self.inode_size)
        mode = struct.unpack_from("<H", raw, 0)[0]
        uid = struct.unpack_from("<H", raw, 2)[0]
        size_lo = struct.unpack_from("<I", raw, 4)[0]
        gid = struct.unpack_from("<H", raw, 24)[0]
        links = struct.unpack_from("<H", raw, 26)[0]
        blocks_lo = struct.unpack_from("<I", raw, 28)[0]
        flags = struct.unpack_from("<I", raw, 32)[0]
        block = list(struct.unpack_from("<15I", raw, 40))
        acl = struct.unpack_from("<I", raw, 104)[0]
        size_high = struct.unpack_from("<I", raw, 108)[0]
        blocks_high = struct.unpack_from("<H", raw, 116)[0] if (self.is64 and self.inode_size >= 118) else 0
        size = size_lo
        if stat.S_ISREG(mode):
            size |= size_high << 32
        blocks = blocks_lo | (blocks_high << 32)
        if stat.S_ISDIR(mode):
            kind = "dir"
        elif stat.S_ISREG(mode):
            kind = "file"
        elif stat.S_ISLNK(mode):
            kind = "symlink"
        elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            kind = "dev"
        elif stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
            kind = "special"
        else:
            kind = "unknown"
        return {"ino": ino, "mode": mode, "uid": uid, "gid": gid,
                "size": size, "links": links, "blocks": blocks,
                "mtime": struct.unpack_from("<I", raw, 16)[0],
                "flags": flags, "block": block, "acl": acl,
                "kind": kind, "raw": raw}

    def _parse_extent_node(self, buf, depth, out, seen, guard=0):
        if guard > 8 or len(buf) < 12:
            raise RootfsError("ext extent 树异常")
        magic, entries, max_entries, node_depth, _gen = struct.unpack_from("<HHHHI", buf, 0)
        if magic != EXT4_EXTENT_MAGIC:
            raise RootfsError("ext extent magic 不匹配")
        if node_depth != depth or entries > max_entries:
            raise RootfsError("ext extent 头异常")
        if 12 + entries * 12 > len(buf):
            raise RootfsError("ext extent 条目越界")
        self._extent_budget -= 1 + entries
        if self._extent_budget < 0:
            raise RootfsError("ext extent 条目总数超过上限")
        if depth == 0:
            for i in range(entries):
                lbn, length, start_hi, start_lo = struct.unpack_from("<IHHI", buf, 12 + i * 12)
                n = length if length <= 32768 else length - 32768
                if n == 0:
                    continue
                out.append((lbn, (start_hi << 32) | start_lo, n, length > 32768))
        else:
            for i in range(entries):
                _lbn, leaf_lo, leaf_hi, _unused = struct.unpack_from("<IIHH", buf, 12 + i * 12)
                leaf = (leaf_hi << 32) | leaf_lo
                if not leaf or leaf in seen:
                    raise RootfsError("ext extent 子节点重复或无效")
                seen.add(leaf)
                child = self._read(leaf * self.block_size, self.block_size)
                self._parse_extent_node(child, depth - 1, out, seen, guard + 1)

    def _extents(self, ino):
        cached = self._extent_cache.get(ino["ino"])
        if cached is not None:
            return cached
        buf = struct.pack("<15I", *ino["block"])
        out = []
        self._parse_extent_node(buf, struct.unpack_from("<H", buf, 6)[0], out, set())
        out.sort()
        self._extent_cache[ino["ino"]] = out
        return out

    def _block_at(self, ino, lbn):
        if ino["flags"] & EXT4_EXTENTS_FL:
            runs = self._extents(ino)
            # Extent logical and physical coordinates use clusters when
            # bigalloc is enabled.  Convert the file block to its containing
            # cluster, then retain the intra-cluster block offset.
            if self.bigalloc:
                cluster, within = divmod(lbn, self.cluster_ratio)
            else:
                cluster, within = lbn, 0
            idx = bisect.bisect_right(runs, (cluster, 1 << 48)) - 1
            if idx >= 0:
                start, phys, length, unwritten = runs[idx]
                if start <= cluster < start + length:
                    if unwritten:
                        return 0
                    if self.bigalloc:
                        return phys * self.cluster_ratio + (cluster - start) * self.cluster_ratio + within
                    return phys + (lbn - start)
            return 0
        if self.bigalloc:
            raise UnsupportedRootfs("ext4 bigalloc 非 extents 文件不支持")
        b = ino["block"]
        per = self.ptr_per_block
        if lbn < 12:
            return b[lbn]
        lbn -= 12
        if lbn < per:
            return self._ptr(b[12], lbn)
        lbn -= per
        if lbn < per * per:
            a, r = divmod(lbn, per)
            q = self._ptr(b[13], a)
            return self._ptr(q, r)
        lbn -= per * per
        if lbn < per * per * per:
            a, r = divmod(lbn, per * per)
            q = self._ptr(b[14], a)
            a, r = divmod(r, per)
            q = self._ptr(q, a)
            return self._ptr(q, r)
        return 0

    def read_data(self, ino):
        size = ino["size"]
        if size == 0:
            return b""
        if size > MAX_FILE:
            raise UnsupportedRootfs("单文件超过 %d MB" % (MAX_FILE // (1024 * 1024)))
        if ino["flags"] & EXT4_ENCRYPT_FL:
            raise UnsupportedRootfs("ext4 加密文件暂不支持")
        if ino["flags"] & EXT4_INLINE_DATA_FL:
            return self._inline_data(ino)
        bs = self.block_size
        nblocks = (size + bs - 1) // bs
        out = bytearray()
        for lbn in range(nblocks):
            want = min(bs, size - len(out))
            phys = self._block_at(ino, lbn)
            if phys <= 0:
                out += b"\x00" * want
                continue
            off = phys * bs
            data = self._read(off, want)
            if len(data) < want:
                raise RootfsError("ext 数据块不完整")
            out += data
        return bytes(out[:size])

    def _inline_data(self, ino):
        """Read ext4 inline data from i_block and the in-inode xattr area.

        The first 60 bytes live in i_block.  Larger inline files append the
        remainder in the in-inode ``system.data`` xattr.  We parse only that
        bounded, local xattr form and reject malformed/ external-value entries
        instead of guessing offsets.
        """
        size = ino["size"]
        raw = ino.get("raw", b"")
        if size <= 60:
            if ino.get("kind") not in ("file", "dir", "symlink"):
                raise UnsupportedRootfs("ext4 inline_data 类型不支持")
            return bytes(raw[40:40 + size])
        if len(raw) < 130:
            raise UnsupportedRootfs("ext4 inline_data inode 扩展区不完整")
        extra = struct.unpack_from("<H", raw, 128)[0]
        xoff = 128 + extra
        if xoff < 128 or xoff + 32 > len(raw):
            raise UnsupportedRootfs("ext4 inline_data xattr 偏移异常")
        if struct.unpack_from("<I", raw, xoff)[0] != EXT4_XATTR_MAGIC:
            raise UnsupportedRootfs("ext4 inline_data 缺少 xattr 头")
        pos = xoff + 32
        head = bytes(raw[40:100])
        tail = None
        end = len(raw)
        while pos + 16 <= end:
            name_len = raw[pos]
            name_index = raw[pos + 1]
            value_offs = struct.unpack_from("<H", raw, pos + 2)[0]
            value_inum = struct.unpack_from("<I", raw, pos + 4)[0]
            value_size = struct.unpack_from("<I", raw, pos + 8)[0]
            entry_size = (16 + name_len + 3) & ~3
            if name_len == 0:
                break
            if name_len > 255 or pos + entry_size > end:
                raise UnsupportedRootfs("ext4 inline_data xattr 条目异常")
            name_start = pos + 16
            name = bytes(raw[name_start:name_start + name_len])
            if (name_index == EXT4_XATTR_INDEX_SYSTEM and name == b"data"):
                if value_inum:
                    raise UnsupportedRootfs("ext4 inline_data 外部 xattr 值不支持")
                value_start = xoff + value_offs
                if value_start < xoff or value_size > end - value_start:
                    raise UnsupportedRootfs("ext4 inline_data xattr 值越界")
                tail = bytes(raw[value_start:value_start + value_size])
                break
            pos += entry_size
        if tail is None:
            raise UnsupportedRootfs("ext4 inline_data 缺少 system.data")
        data = head + tail
        if len(data) < size:
            raise UnsupportedRootfs("ext4 inline_data 数据不完整")
        return data[:size]

    def file_chunks(self, ino):
        if ino["flags"] & (EXT4_ENCRYPT_FL | EXT4_INLINE_DATA_FL):
            yield self.read_data(ino)
            return
        bs = self.block_size
        for start in range(0, ino["size"], bs):
            phys = self._block_at(ino, start // bs)
            n = min(bs, ino["size"] - start)
            yield self._read(phys * bs, n) if phys else bytes(n)

    def read_dir(self, ino):
        if ino["size"] > MAX_DIR_BYTES:
            raise UnsupportedRootfs("目录超过 %d MB" % (MAX_DIR_BYTES // (1024 * 1024)))
        data = self.read_data(ino)
        pos = 0
        n = len(data)
        while pos + 8 <= n:
            ino_num = struct.unpack_from("<I", data, pos)[0]
            rec_len = struct.unpack_from("<H", data, pos + 4)[0]
            if rec_len < 8 or (rec_len & 3) or pos + rec_len > n:
                break
            if self.filetype:
                name_len = data[pos + 6]
            else:
                name_len = struct.unpack_from("<H", data, pos + 6)[0]
            if ino_num == 0 or name_len == 0:
                pos += rec_len
                continue
            if name_len > rec_len - 8:
                pos += rec_len
                continue
            name = data[pos + 8:pos + 8 + name_len].decode("utf-8", "replace")
            yield ino_num, name
            pos += rec_len

    def read_symlink(self, ino):
        size = ino["size"]
        if size > 4096:
            raise UnsupportedRootfs("符号链接超过 4 KB")
        if ino["blocks"] == 0 and size <= 60:
            return bytes(ino["raw"][40:40 + size]).decode("utf-8", "replace")
        return self.read_data(ino).decode("utf-8", "replace")


class FatFS:
    """FAT12/16/32 只读解析器（含 LFN 长文件名）。"""

    def __init__(self, data):
        self.d = data
        if len(data) < 512:
            raise RootfsError("FAT 引导扇区不完整")
        bs = data[:512]
        self.bytes_per_sector = struct.unpack_from("<H", bs, 11)[0]
        self.sectors_per_cluster = bs[13]
        self.reserved = struct.unpack_from("<H", bs, 14)[0]
        self.num_fats = bs[16]
        self.root_entry_count = struct.unpack_from("<H", bs, 17)[0]
        total16 = struct.unpack_from("<H", bs, 19)[0]
        self.total_sectors = total16 or struct.unpack_from("<I", bs, 32)[0]
        fat16 = struct.unpack_from("<H", bs, 22)[0]
        self.fat_size = fat16 or struct.unpack_from("<I", bs, 36)[0]
        self.root_cluster = struct.unpack_from("<I", bs, 44)[0] or 2
        if (self.bytes_per_sector not in (512, 1024, 2048, 4096)
                or self.sectors_per_cluster <= 0
                or self.sectors_per_cluster & (self.sectors_per_cluster - 1)
                or self.reserved <= 0 or self.num_fats <= 0
                or self.total_sectors <= 0 or self.fat_size <= 0):
            raise RootfsError("FAT 引导参数异常")
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        root_dir_sectors = ((self.root_entry_count * 32) + self.bytes_per_sector - 1) // self.bytes_per_sector
        self.root_dir_sectors = root_dir_sectors
        self.first_data_sector = self.reserved + self.num_fats * self.fat_size + root_dir_sectors
        self.data_sectors = self.total_sectors - self.first_data_sector
        if self.data_sectors <= 0:
            raise RootfsError("FAT 数据区为空")
        self.cluster_count = self.data_sectors // self.sectors_per_cluster
        if self.cluster_count < 4085:
            self.bits = 12
        elif self.cluster_count < 65525:
            self.bits = 16
        else:
            self.bits = 32
        self.fat_offset = self.reserved * self.bytes_per_sector
        self.root_offset = (self.reserved + self.num_fats * self.fat_size) * self.bytes_per_sector
        # A forged total-sector field can advertise billions of clusters even
        # when the input buffer contains only a few sectors.  Bound traversal
        # by the physically present data area so a cyclic FAT cannot force an
        # attacker-controlled million-entry walk or set allocation.
        data_bytes = max(0, len(self.d) - self.first_data_sector * self.bytes_per_sector)
        physical_clusters = data_bytes // self.cluster_size
        self.max_clusters = min(self.cluster_count + 2, physical_clusters + 2)

    def _cluster_off(self, cluster):
        return (self.first_data_sector + (cluster - 2) * self.sectors_per_cluster) * self.bytes_per_sector

    def _fat_entry(self, cluster):
        if cluster < 0 or cluster >= self.max_clusters:
            return 0x0FFFFFFF
        if self.bits == 12:
            off = self.fat_offset + cluster + cluster // 2
            if off + 2 > len(self.d):
                return 0x0FFF
            value = struct.unpack_from("<H", self.d, off)[0]
            return (value >> 4) if (cluster & 1) else (value & 0x0FFF)
        if self.bits == 16:
            off = self.fat_offset + cluster * 2
            if off + 2 > len(self.d):
                return 0xFFFF
            return struct.unpack_from("<H", self.d, off)[0]
        off = self.fat_offset + cluster * 4
        if off + 4 > len(self.d):
            return 0x0FFFFFFF
        return struct.unpack_from("<I", self.d, off)[0] & 0x0FFFFFFF

    def _eoc(self, value):
        if self.bits == 12:
            return value >= 0x0FF8
        if self.bits == 16:
            return value >= 0xFFF8
        return value >= 0x0FFFFFF8

    def _bad(self, value):
        if self.bits == 12:
            return value == 0x0FF7
        if self.bits == 16:
            return value == 0xFFF7
        return value == 0x0FFFFFF7

    def chain(self, start):
        out = []
        seen = set()
        cluster = start
        while 2 <= cluster < self.max_clusters and cluster not in seen:
            seen.add(cluster)
            out.append(cluster)
            if len(out) > 1000000:
                raise RootfsError("FAT 簇链异常")
            nxt = self._fat_entry(cluster)
            if self._eoc(nxt) or self._bad(nxt) or nxt < 2:
                break
            cluster = nxt
        return out

    def read_clusters(self, start, size=None):
        if start < 2:
            return b""
        out = bytearray()
        for cluster in self.chain(start):
            off = self._cluster_off(cluster)
            chunk = self.d[off:off + self.cluster_size]
            if not chunk:
                break
            out += chunk
            if size is None and len(out) > 64 * 1024 * 1024:
                break
            if size is not None and len(out) >= size:
                break
        return bytes(out[:size]) if size is not None else bytes(out)

    @staticmethod
    def _short_name(raw):
        name = raw[:8].decode("ascii", "replace").rstrip()
        ext = raw[8:11].decode("ascii", "replace").rstrip()
        if name == "":
            return ""
        return name + ("." + ext if ext else "")

    @staticmethod
    def _lfn_text(ent):
        raw = ent[1:11] + ent[14:26] + ent[28:32]
        text = raw.decode("utf-16le", "replace")
        text = text.split("\x00", 1)[0].replace("\uffff", "")
        return text

    def entries(self, data):
        lfn = {}
        pos = 0
        n = len(data)
        while pos + 32 <= n:
            ent = data[pos:pos + 32]
            pos += 32
            first = ent[0]
            if first == 0:
                break
            if first == 0xE5:
                lfn = {}
                continue
            attr = ent[11]
            if attr == 0x0F:
                seq = ent[0] & 0x3F
                lfn[seq] = self._lfn_text(ent)
                continue
            if attr & 0x08:
                lfn = {}
                continue
            name = self._short_name(ent[:11])
            if lfn:
                name = "".join(lfn[k] for k in sorted(lfn)).split("\x00", 1)[0]
                lfn = {}
            if not name:
                continue
            cluster = (struct.unpack_from("<H", ent, 20)[0] << 16) | \
                struct.unpack_from("<H", ent, 26)[0]
            size = struct.unpack_from("<I", ent, 28)[0]
            yield name, attr, cluster, size

    def root_entries(self):
        if self.bits == 32:
            yield from self.entries(self.read_clusters(self.root_cluster))
        else:
            data = self.d[self.root_offset:self.root_offset + self.root_dir_sectors * self.bytes_per_sector]
            yield from self.entries(data)

    def dir_entries(self, cluster):
        yield from self.entries(self.read_clusters(cluster))

    def read_file(self, cluster, size):
        if size == 0:
            return b""
        if size > MAX_FILE:
            raise UnsupportedRootfs("单文件超过 %d MB" % (MAX_FILE // (1024 * 1024)))
        return self.read_clusters(cluster, size)


class _SafeWriter:
    """把镜像里的名字安全地落到 Windows 目录，挡住路径穿越/保留名/大小写冲突。"""

    def __init__(self, out_dir, max_files=MAX_FILES, max_bytes=MAX_BYTES, deadline=None):
        self.root = Path(out_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_files = int(max_files)
        self.max_bytes = int(max_bytes)
        self.deadline = float(deadline) if deadline is not None else time.monotonic() + MAX_ROOTFS_SECONDS
        self.files = 0
        self.dirs = 0
        self.links = 0
        self.skipped = 0
        self.size = 0
        self.notes = []
        self._names = {"": {"_symlinks.json", "_takeapart_meta.json"}}
        self._meta_files = {}
        self._meta_dirs = {}
        self._meta_links = {}

    def check_deadline(self):
        if time.monotonic() > self.deadline:
            raise RootfsError("根文件系统解包超过时间上限")

    def _check_entries(self):
        if self.files + self.dirs + self.links >= self.max_files:
            raise UnsupportedRootfs("文件系统条目超过上限 %d" % self.max_files)

    def _safe_path(self, rel):
        """Reject pre-existing symlink/junction parents and resolved escapes."""
        path = self.root / rel
        try:
            real = path.resolve(strict=False)
            root = self.root.resolve()
            real.relative_to(root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise RootfsError("输出路径越界") from exc
        cur = path
        while cur != self.root:
            try:
                is_junction = bool(getattr(cur, "is_junction", lambda: False)())
                if cur.is_symlink() or is_junction:
                    raise RootfsError("输出路径包含链接目录")
            except OSError as exc:
                raise RootfsError("无法检查输出路径") from exc
            cur = cur.parent
        return path

    @staticmethod
    def _meta_of(ino):
        if not isinstance(ino, dict):
            return {}
        out = {}
        for key in ("mode", "uid", "gid", "mtime"):
            value = ino.get(key)
            if isinstance(value, int):
                out[key] = value
        return out

    def note(self, text):
        if len(self.notes) < MAX_NOTES and text not in self.notes:
            self.notes.append(text)

    def _clean(self, name):
        name = str(name or "").replace("\x00", "")
        name = name.replace("/", "_").replace("\\", "_")
        name = "".join("_" if c in '<>:"|?*' or ord(c) < 32 else c for c in name)
        name = name.strip().rstrip(". ")
        if name in ("", ".", ".."):
            return ""
        if name.split(".")[0].upper() in _WIN_RESERVED:
            name = "_" + name
        if len(name) > 100:
            h = hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()[:6]
            name = name[:90] + "~" + h
        return name

    def _rel(self, parent, name):
        clean = self._clean(name)
        if not clean:
            self.skipped += 1
            self.note("跳过不安全文件名")
            return ""
        key = (parent or "").lower()
        used = self._names.setdefault(key, set())
        base = clean
        n = 1
        while clean.lower() in used:
            stem, dot, ext = base.rpartition(".")
            if dot and stem:
                clean = "%s~%d.%s" % (stem, n, ext)
            else:
                clean = "%s~%d" % (base, n)
            n += 1
            if n > 999:
                self.skipped += 1
                self.note("同名文件过多，已跳过")
                return ""
        used.add(clean.lower())
        rel = (parent + "/" + clean).lstrip("/") if parent else clean
        if len(rel) > 230:
            self.skipped += 1
            self.note("路径过长，已跳过")
            return ""
        return rel

    def mkdir(self, parent, name, meta=None):
        self.check_deadline()
        self._check_entries()
        rel = self._rel(parent, name)
        if not rel:
            return ""
        path = self._safe_path(rel)
        try:
            path.mkdir(parents=True, exist_ok=True)
            self.dirs += 1
            self._meta_dirs[rel] = self._meta_of(meta)
        except OSError:
            self.skipped += 1
            self.note("目录创建失败")
            return ""
        return rel

    @classmethod
    def image(cls, folder):
        writer = cls(folder, max_files=MAX_IMAGE_FILES)
        writer.max_bytes = image_budget(writer.root)
        return writer

    def stream_file(self, parent, name, chunks, size, meta, max_file=MAX_FILE):
        self.check_deadline()
        max_file = int(max_file)
        if size < 0 or size > max_file:
            raise UnsupportedRootfs("单文件超过 %d MB" % (max_file // (1024 * 1024)))
        self._check_entries()
        if size > self.max_bytes - self.size:
            raise RuntimeError("文件数或解包总量超限，或可用磁盘空间不足")
        rel = self._rel(parent, name)
        if not rel:
            return ""
        path = self._safe_path(rel)
        if not _reserve_disk(self.root, size):
            raise RuntimeError("并发解包的磁盘 reservation 不足")
        written = 0
        try:
            with path.open("xb") as out:
                for chunk in chunks:
                    self.check_deadline()
                    chunk_len = len(chunk)
                    if chunk_len > size - written:
                        raise RootfsError("文件数据超出声明长度")
                    out.write(chunk)
                    written += chunk_len
                    if written > size:
                        raise RootfsError("文件数据超出声明长度")
                if written != size:
                    raise RootfsError("文件数据截断")
        except Exception:
            path.unlink(missing_ok=True)
            raise
        finally:
            _release_disk(self.root, size)
        self.size += size
        self.files += 1
        self._meta_files[rel] = dict(self._meta_of(meta), size=size)
        return rel

    def file(self, parent, name, data, meta=None):
        self.check_deadline()
        self._check_entries()
        if self.files >= self.max_files:
            raise UnsupportedRootfs("文件数超过上限 %d" % self.max_files)
        if self.size + len(data) > self.max_bytes:
            raise UnsupportedRootfs("解包总大小超过 %d MB" % (self.max_bytes // (1024 * 1024)))
        if len(data) > MAX_FILE:
            raise UnsupportedRootfs("单文件超过 %d MB" % (MAX_FILE // (1024 * 1024)))
        try:
            self.stream_file(parent, name, (data,), len(data), meta)
        except OSError as exc:
            self.skipped += 1
            self.note("写入失败：%s" % exc)

    def symlink(self, parent, name, target, meta=None):
        self.check_deadline()
        self._check_entries()
        target = str(target or "")
        if len(target.encode("utf-8", "replace")) > 4096:
            raise UnsupportedRootfs("符号链接超过 4 KB")
        rel = self._rel(parent, name)
        if not rel:
            return
        self.links += 1
        item = self._meta_of(meta)
        item["target"] = str(target)
        self._meta_links[rel] = item

    def finish(self, kind=""):
        self.check_deadline()
        links = {rel: item.get("target", "") for rel, item in self._meta_links.items()}
        if links:
            try:
                (self.root / "_symlinks.json").write_text(
                    json.dumps(links, ensure_ascii=False, indent=1), encoding="utf-8")
            except OSError:
                pass
        try:
            meta = {
                "format": 1,
                "kind": kind,
                "files": self._meta_files,
                "dirs": self._meta_dirs,
                "symlinks": self._meta_links,
            }
            (self.root / "_takeapart_meta.json").write_text(
                json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
        except OSError:
            pass
        return {
            "files": self.files,
            "dirs": self.dirs,
            "links": self.links,
            "skipped": self.skipped,
            "size": self.size,
            "note": "；".join(self.notes),
            "meta": {"files": len(self._meta_files), "dirs": len(self._meta_dirs),
                     "links": len(self._meta_links)},
        }


def unpack_squashfs(data, out_dir, base=0):
    fs = SquashFS(data, base=base)
    writer = _SafeWriter.image(out_dir)
    seen = set()
    stack = [(fs.root_ref, "", 0)]
    while stack:
        writer.check_deadline()
        ref, parent, depth = stack.pop()
        if ref in seen or depth > MAX_DEPTH:
            continue
        seen.add(ref)
        ino = fs.inode(ref)
        if ino["kind"] != "dir":
            continue
        try:
            entries = fs.dir_entries(ino)
        except RootfsError as exc:
            writer.note("目录解析失败：%s" % exc)
            continue
        for ent in entries:
            writer.check_deadline()
            try:
                cino = fs.inode(ent["ref"])
            except RootfsError as exc:
                writer.skipped += 1
                writer.note("inode 解析失败：%s" % exc)
                continue
            if ent["type"] in (1, 8) or cino["kind"] == "dir":
                child = writer.mkdir(parent, ent["name"], meta=cino)
                if child:
                    stack.append((ent["ref"], child, depth + 1))
                continue
            kind = cino["kind"]
            try:
                if kind == "file":
                    writer.stream_file(parent, ent["name"], fs.file_chunks(cino), cino["file_size"], cino)
                elif kind == "symlink":
                    writer.symlink(parent, ent["name"], cino.get("target") or "", meta=cino)
                else:
                    writer.skipped += 1
            except UnsupportedRootfs:
                raise
            except RootfsError as exc:
                writer.skipped += 1
                writer.note("%s：%s" % (ent["name"], exc))
    result = writer.finish("squashfs")
    result.update({
        "kind": "squashfs",
        "compression": fs.compression_name,
        "inode_count": fs.inode_count,
        "block_size": fs.block_size,
    })
    return result


SUPPORTED_KINDS = {"jffs2", "ubifs", "squashfs", "cramfs", "romfs", "ext", "fat"}


class RomFS:
    """Linux ROMFS (-rom1fs-) read-only parser."""

    def __init__(self, data):
        self.d = data
        if len(data) < 32 or data[:8] != b"-rom1fs-":
            raise RootfsError("romfs 头部无效")
        self.size, self.checksum = struct.unpack_from(">II", data, 8)
        if self.size < 32 or self.size > len(data):
            raise RootfsError("romfs 镜像大小越界")
        check_len = min(512, self.size)
        if check_len % 4 or sum(struct.unpack_from(">%dI" % (check_len // 4), data, 0)) % (1 << 32) != 0:
            raise RootfsError("romfs 头部校验和错误")
        vol_end = data.find(b"\x00", 16, min(self.size, 16 + 512))
        if vol_end < 0:
            raise RootfsError("romfs 卷名未终止")
        self.volume = bytes(data[16:vol_end]).decode("utf-8", "replace")
        self.root = (vol_end + 16) & ~15
        if self.root > self.size:
            raise RootfsError("romfs 根目录偏移越界")

    def read_entry(self, pos):
        if pos < 16 or pos + 16 > self.size or (pos & 15):
            raise RootfsError("romfs 节点偏移无效")
        nxt_raw, spec, size, _csum = struct.unpack_from(">IIII", self.d, pos)
        name_end = self.d.find(b"\x00", pos + 16, min(self.size, pos + 16 + 512))
        if name_end < 0:
            raise RootfsError("romfs 文件名未终止")
        data_start = (name_end + 16) & ~15
        if data_start > self.size:
            raise RootfsError("romfs 节点头越界")
        words = (data_start - pos) // 4
        if sum(struct.unpack_from(">%dI" % words, self.d, pos)) % (1 << 32) != 0:
            raise RootfsError("romfs 节点校验和错误")
        name = bytes(self.d[pos + 16:name_end]).decode("utf-8", "replace")
        ftype = nxt_raw & 7
        executable = bool(nxt_raw & 8)
        mode_map = {
            1: 0o040755,
            2: 0o100755 if executable else 0o100644,
            3: 0o120777,
        }
        return {
            "offset": pos,
            "next": nxt_raw & ~15,
            "ftype": ftype,
            "spec": spec,
            "size": size,
            "name": name,
            "data_start": data_start,
            "mode": mode_map.get(ftype, 0o100644),
        }

    def read_data(self, ent):
        size = ent["size"]
        if size == 0:
            return b""
        if size > MAX_FILE:
            raise UnsupportedRootfs("单文件超过 %d MB" % (MAX_FILE // (1024 * 1024)))
        start = ent["data_start"]
        if start + size > self.size:
            raise RootfsError("romfs 文件数据越界")
        return bytes(self.d[start:start + size])


def unpack_romfs(data, out_dir):
    fs = RomFS(data)
    writer = _SafeWriter(out_dir)
    seen_dirs = set()
    stack = [(fs.root, "", 0)]
    while stack:
        writer.check_deadline()
        first_pos, parent, depth = stack.pop()
        if not first_pos or first_pos in seen_dirs or depth > MAX_DEPTH:
            continue
        seen_dirs.add(first_pos)
        pos = first_pos
        visited = set()
        while pos:
            writer.check_deadline()
            if pos in visited:
                writer.note("romfs 目录链表存在循环，已中断")
                break
            visited.add(pos)
            ent = fs.read_entry(pos)
            pos = ent["next"]
            name = ent["name"]
            if name in ("", ".", ".."):
                continue
            ftype = ent["ftype"]
            if ftype == 0:
                # Hard link: follow spec once to regular file target.
                try:
                    target = fs.read_entry(ent["spec"])
                except RootfsError as exc:
                    writer.skipped += 1
                    writer.note("%s：%s" % (name, exc))
                    continue
                if target["ftype"] == 2:
                    try:
                        writer.file(parent, name, fs.read_data(target), meta=target)
                    except (RootfsError, UnsupportedRootfs) as exc:
                        writer.skipped += 1
                        writer.note("%s：%s" % (name, exc))
                else:
                    writer.skipped += 1
            elif ftype == 1:
                child = writer.mkdir(parent, name, meta=ent)
                if child and ent["spec"] and ent["spec"] not in seen_dirs:
                    stack.append((ent["spec"], child, depth + 1))
            elif ftype == 2:
                try:
                    writer.file(parent, name, fs.read_data(ent), meta=ent)
                except (RootfsError, UnsupportedRootfs) as exc:
                    writer.skipped += 1
                    writer.note("%s：%s" % (name, exc))
            elif ftype == 3:
                try:
                    if ent["size"] > 4096:
                        raise UnsupportedRootfs("符号链接超过 4 KB")
                    target = fs.read_data(ent).decode("utf-8", "replace")
                    writer.symlink(parent, name, target, meta=ent)
                except (RootfsError, UnsupportedRootfs) as exc:
                    writer.skipped += 1
                    writer.note("%s：%s" % (name, exc))
            else:
                writer.skipped += 1
    result = writer.finish("romfs")
    result.update({"kind": "romfs", "volume": fs.volume, "image_size": fs.size})
    return result


def unpack_fat(data, out_dir):
    fs = FatFS(data)
    writer = _SafeWriter(out_dir)
    seen = set()
    stack = [(None, "", 0)]
    while stack:
        writer.check_deadline()
        cluster, parent, depth = stack.pop()
        if depth > MAX_DEPTH:
            continue
        if cluster is None:
            try:
                entries = list(fs.root_entries())
            except RootfsError as exc:
                writer.note("根目录解析失败：%s" % exc)
                entries = []
        else:
            if cluster in seen:
                continue
            seen.add(cluster)
            try:
                entries = list(fs.dir_entries(cluster))
            except RootfsError as exc:
                writer.note("目录解析失败：%s" % exc)
                continue
        for name, attr, child_cluster, size in entries:
            writer.check_deadline()
            if name in ("", ".", ".."):
                continue
            if attr & 0x10:
                sub = writer.mkdir(parent, name)
                if sub:
                    stack.append((child_cluster, sub, depth + 1))
            else:
                try:
                    writer.file(parent, name, fs.read_file(child_cluster, size))
                except (RootfsError, UnsupportedRootfs) as exc:
                    writer.skipped += 1
                    writer.note("%s：%s" % (name, exc))
    result = writer.finish("fat")
    result.update({"kind": "fat", "fat_bits": fs.bits})
    return result


def can_unpack(kind):
    return str(kind or "").lower() in SUPPORTED_KINDS


def unpack_cramfs(data, out_dir):
    fs = CramFS(data)
    writer = _SafeWriter(out_dir)
    seen = set()
    stack = [(fs.root, "", 0)]
    while stack:
        writer.check_deadline()
        ino, parent, depth = stack.pop()
        ident = (ino["offset"], ino["size"])
        if ident in seen or depth > MAX_DEPTH:
            continue
        seen.add(ident)
        try:
            entries = list(fs.entries(ino))
        except RootfsError as exc:
            writer.note("目录解析失败：%s" % exc)
            continue
        for ent in entries:
            writer.check_deadline()
            name = ent.get("name") or ""
            if name in ("", ".", ".."):
                continue
            kind = fs.kind(ent)
            if kind == "dir":
                child = writer.mkdir(parent, name, meta=ent)
                if child:
                    stack.append((ent, child, depth + 1))
            elif kind == "file":
                try:
                    writer.file(parent, name, fs.read_data(ent), meta=ent)
                except RootfsError as exc:
                    writer.skipped += 1
                    writer.note("%s：%s" % (name, exc))
            elif kind == "symlink":
                try:
                    if int(ent.get("size", 0)) > 4096:
                        raise UnsupportedRootfs("符号链接超过 4 KB")
                    target = fs.read_data(ent).decode("utf-8", "replace")
                    writer.symlink(parent, name, target, meta=ent)
                except RootfsError as exc:
                    writer.skipped += 1
                    writer.note("%s：%s" % (name, exc))
            else:
                writer.skipped += 1
    result = writer.finish("cramfs")
    result.update({"kind": "cramfs", "compression": "zlib", "image_size": fs.size})
    return result


def unpack_ext(data, out_dir):
    fs = ExtFS(data)
    writer = _SafeWriter.image(out_dir)
    seen = set()
    stack = [(2, "", 0)]
    while stack:
        writer.check_deadline()
        ino_num, parent, depth = stack.pop()
        if ino_num in seen or depth > MAX_DEPTH:
            continue
        seen.add(ino_num)
        try:
            ino = fs.inode(ino_num)
        except RootfsError as exc:
            writer.note("inode 解析失败：%s" % exc)
            continue
        if ino["kind"] != "dir":
            continue
        try:
            entries = list(fs.read_dir(ino))
        except (RootfsError, UnsupportedRootfs) as exc:
            writer.note("目录解析失败：%s" % exc)
            continue
        for child_ino, name in entries:
            writer.check_deadline()
            if name in ("", ".", ".."):
                continue
            try:
                child = fs.inode(child_ino)
            except RootfsError as exc:
                writer.skipped += 1
                writer.note("%s：%s" % (name, exc))
                continue
            kind = child["kind"]
            if kind == "dir":
                sub = writer.mkdir(parent, name, meta=child)
                if sub:
                    stack.append((child_ino, sub, depth + 1))
            elif kind == "file":
                try:
                    writer.stream_file(parent, name, fs.file_chunks(child), child["size"], child)
                except (RootfsError, UnsupportedRootfs) as exc:
                    writer.skipped += 1
                    writer.note("%s：%s" % (name, exc))
            elif kind == "symlink":
                try:
                    writer.symlink(parent, name, fs.read_symlink(child), meta=child)
                except (RootfsError, UnsupportedRootfs) as exc:
                    writer.skipped += 1
                    writer.note("%s：%s" % (name, exc))
            else:
                writer.skipped += 1
    result = writer.finish("ext")
    result.update({"kind": "ext", "block_size": fs.block_size,
                   "extents": fs.has_extents, "filetype": fs.filetype})
    return result


def unpack(data, kind, out_dir, base=0, *, fscrypt_key=None):
    kind = str(kind or "").lower()
    if kind in ("jffs2", "ubifs"):
        from . import flashfs
        return flashfs.unpack(data, kind, out_dir, fscrypt_key=fscrypt_key)
    if kind == "squashfs":
        return unpack_squashfs(data, out_dir, base=base)
    if kind == "cramfs":
        return unpack_cramfs(data, out_dir)
    if kind == "romfs":
        return unpack_romfs(data, out_dir)
    if kind == "ext":
        return unpack_ext(data, out_dir)
    if kind == "fat":
        return unpack_fat(data, out_dir)
    raise UnsupportedRootfs("暂不支持 %s 根文件系统解包" % (kind or "该格式"))
