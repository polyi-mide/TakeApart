"""只读根文件系统解包（SquashFS 4.0）。

这是按公开的 SquashFS 磁盘格式写的独立实现，不包含 squashfs-tools 的代码，
因此可以随 MIT 项目分发。当前支持：
  - SquashFS 4.0（LE/BE）
  - gzip / lzma / xz / lz4 压缩
  - 普通文件、稀疏块、fragment、目录、符号链接
  - 不安全文件名、大小写冲突、路径穿越、文件数/总大小上限

LZO / ZSTD 压缩未内置（需要额外解码器），遇到时会抛出 UnsupportedRootfs，
由 firmware.extract_firmware 回退成“只切出镜像文件”。
"""

import hashlib
import json
import lzma
import os
import struct
import zlib

from pathlib import Path

META_SIZE = 8192
MAX_FILES = 10000
MAX_BYTES = 512 * 1024 * 1024
MAX_FILE = 256 * 1024 * 1024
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


def _lz4_block(src, out_len):
    """解压 SquashFS 使用的原始 LZ4 block（无帧头，输出长度已知）。"""
    dst = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if lit:
            if i + lit > n:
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
            while True:
                b = src[i]
                i += 1
                mlen += b
                if b != 255:
                    break
        mlen += 4
        start = len(dst) - off
        for k in range(mlen):
            dst.append(dst[start + k])
        if len(dst) > out_len:
            raise RootfsError("LZ4 输出超过声明长度")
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
        c = self.compression
        try:
            if c == 1:
                out = zlib.decompress(raw)
            elif c == 2:
                try:
                    out = lzma.decompress(raw)
                except Exception:
                    out = lzma.decompress(raw, format=lzma.FORMAT_ALONE)
            elif c == 4:
                out = lzma.decompress(raw, format=lzma.FORMAT_XZ)
            elif c == 5:
                out = _lz4_block(raw, want)
            elif c == 3:
                raise UnsupportedRootfs("SquashFS 使用 LZO 压缩，当前未内置 LZO 解码器")
            elif c == 6:
                try:
                    import zstandard  # type: ignore
                except Exception as exc:
                    raise UnsupportedRootfs(
                        "SquashFS 使用 ZSTD 压缩，当前未内置 zstandard 解码器") from exc
                out = zstandard.ZstdDecompressor().decompress(raw, max_output_size=want)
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
        hdr = self._u16(self.d, abs_off)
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
        size = ino["file_size"]
        if size == 0:
            return b""
        if size > MAX_FILE:
            raise UnsupportedRootfs("单文件超过 %d MB" % (MAX_FILE // (1024 * 1024)))
        bs = self.block_size
        fragment = ino["fragment"]
        nblocks = (size + bs - 1) // bs
        if fragment != 0xFFFFFFFF:
            nblocks = size // bs
        hdr = 16 + (40 if ino.get("ext") else 16)
        b = self.meta_read(self.inode_table, (ino["ref"] >> 16) & 0xFFFFFFFF,
                           ino["ref"] & 0xFFFF, hdr + nblocks * 4)
        sizes = [self._u32(b, hdr + i * 4) for i in range(nblocks)]
        out = bytearray()
        pos = ino["start_block"]
        for sz in sizes:
            want = min(bs, size - len(out))
            if want <= 0:
                break
            if sz == 0:
                out += b"\x00" * want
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
            out += data[:want]
        if fragment != 0xFFFFFFFF and len(out) < size:
            tail = size - len(out)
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
            out += data[ino["frag_off"]:ino["frag_off"] + tail]
        if len(out) < size:
            raise RootfsError("文件数据不完整：%d/%d" % (len(out), size))
        return bytes(out[:size])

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


class _SafeWriter:
    """把镜像里的名字安全地落到 Windows 目录，挡住路径穿越/保留名/大小写冲突。"""

    def __init__(self, out_dir, max_files=MAX_FILES, max_bytes=MAX_BYTES):
        self.root = Path(out_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_files = int(max_files)
        self.max_bytes = int(max_bytes)
        self.files = 0
        self.dirs = 0
        self.links = 0
        self.skipped = 0
        self.size = 0
        self.notes = []
        self._names = {}

    def note(self, text):
        if len(self.notes) < MAX_NOTES and text not in self.notes:
            self.notes.append(text)

    def _clean(self, name):
        name = str(name or "").replace("\x00", "")
        name = name.replace("/", "_").replace("\\", "_")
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

    def mkdir(self, parent, name):
        rel = self._rel(parent, name)
        if not rel:
            return ""
        path = self.root / rel
        try:
            path.mkdir(parents=True, exist_ok=True)
            self.dirs += 1
        except OSError:
            self.skipped += 1
            self.note("目录创建失败")
            return ""
        return rel

    def file(self, parent, name, data):
        if self.files >= self.max_files:
            raise UnsupportedRootfs("文件数超过上限 %d" % self.max_files)
        if self.size + len(data) > self.max_bytes:
            raise UnsupportedRootfs("解包总大小超过 %d MB" % (self.max_bytes // (1024 * 1024)))
        if len(data) > MAX_FILE:
            raise UnsupportedRootfs("单文件超过 %d MB" % (MAX_FILE // (1024 * 1024)))
        rel = self._rel(parent, name)
        if not rel:
            return
        path = self.root / rel
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            self.files += 1
            self.size += len(data)
        except OSError as exc:
            self.skipped += 1
            self.note("写入失败：%s" % exc)

    def symlink(self, parent, name, target):
        rel = self._rel(parent, name)
        if not rel:
            return
        self.links += 1
        self._links = getattr(self, "_links", {})
        self._links[rel] = str(target)

    def finish(self):
        links = getattr(self, "_links", None)
        if links:
            try:
                (self.root / "_symlinks.json").write_text(
                    json.dumps(links, ensure_ascii=False, indent=1), encoding="utf-8")
            except OSError:
                pass
        return {
            "files": self.files,
            "dirs": self.dirs,
            "links": self.links,
            "skipped": self.skipped,
            "size": self.size,
            "note": "；".join(self.notes),
        }


def unpack_squashfs(data, out_dir, base=0):
    fs = SquashFS(data, base=base)
    writer = _SafeWriter(out_dir)
    seen = set()
    stack = [(fs.root_ref, "", 0)]
    while stack:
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
            if ent["type"] in (1, 8):
                child = writer.mkdir(parent, ent["name"])
                if child:
                    stack.append((ent["ref"], child, depth + 1))
                continue
            try:
                cino = fs.inode(ent["ref"])
            except RootfsError as exc:
                writer.skipped += 1
                writer.note("inode 解析失败：%s" % exc)
                continue
            kind = cino["kind"]
            try:
                if kind == "file":
                    writer.file(parent, ent["name"], fs.read_file(cino))
                elif kind == "symlink":
                    writer.symlink(parent, ent["name"], cino.get("target") or "")
                else:
                    writer.skipped += 1
            except UnsupportedRootfs:
                raise
            except RootfsError as exc:
                writer.skipped += 1
                writer.note("%s：%s" % (ent["name"], exc))
    result = writer.finish()
    result.update({
        "kind": "squashfs",
        "compression": fs.compression_name,
        "inode_count": fs.inode_count,
        "block_size": fs.block_size,
    })
    return result


def unpack(data, kind, out_dir, base=0):
    kind = str(kind or "").lower()
    if kind == "squashfs":
        return unpack_squashfs(data, out_dir, base=base)
    raise UnsupportedRootfs("暂不支持 %s 根文件系统解包" % (kind or "该格式"))
