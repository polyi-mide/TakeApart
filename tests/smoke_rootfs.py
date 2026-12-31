"""根文件系统解包冒烟测试（不依赖 Ghidra/GDB/外部工具）。

用手工构造的极小 SquashFS 4.0 镜像（LE 与 BE 各一份）验证：
  - 超级块、inode、目录项、文件数据、符号链接
  - 不安全名字（"." / ".."）被跳过
  - 通过 firmware.extract_firmware 走完整“提取 → 目录”链路

真实固件（OpenWrt 等）的验证命令见 README：设置 TAKEAPART_FW_SAMPLE 后运行
tests/smoke_rootfs.py 会额外解包该样本。
"""

import json
import lzma
import os
import shutil
import struct
import sys
import tempfile
import time
import tracemalloc
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart import firmware, rootfs


def _meta(data, e="<"):
    return struct.pack(e + "H", len(data) | 0x8000) + data


def build_tiny_squashfs(be=False):
    """构造一个包含 hello.txt 与 link -> hello.txt 的最小 SquashFS 4.0。"""
    e = ">" if be else "<"
    magic = b"sqsh" if be else b"hsqs"
    p = lambda fmt, *args: struct.pack(e + fmt, *args)

    # inode 表：root dir @0, hello.txt @32, link @68
    root = p("HHHHIIIIHHI", 1, 0o755, 0, 0, 0, 1, 0, 2, 60, 0, 0)
    # type, mode, uid, gid, mtime, ino, start_block, fragment, frag_off, size, block[0]
    body = b"hello\n"
    data_off = 96 + 2 + 32 + 36 + 33 + 2 + 60 + 2 + 4
    file_ino = p("HHHHIIIIII", 2, 0o644, 0, 0, 0, 2,
                 data_off, 0xFFFFFFFF, 0, len(body)) + p("I", len(body) | 0x01000000)
    target = b"hello.txt"
    link_ino = p("HHHHIIII", 3, 0o777, 0, 0, 0, 3, 1, len(target)) + target
    inode_data = root + file_ino + link_ino
    assert len(root) == 32 and len(file_ino) == 36 and len(link_ino) == 33

    # 目录表：header(count=3) + "." + ".." + "hello.txt" + "link"
    def ent(off, ino_off, typ, name):
        raw = name.encode()
        return p("HhHH", off, ino_off, typ, len(raw) - 1) + raw
    entries = (ent(0, 0, 1, ".") + ent(0, 0, 1, "..")
               + ent(32, 1, 2, "hello.txt") + ent(68, 2, 3, "link"))
    dir_data = p("III", 3, 0, 1) + entries
    assert len(dir_data) == 60

    inode_meta = _meta(inode_data, e)
    dir_meta = _meta(dir_data, e)
    id_meta = _meta(p("I", 0), e)

    inode_table = 96
    dir_table = inode_table + len(inode_meta)
    id_table = dir_table + len(dir_meta)
    data_off2 = id_table + len(id_meta)
    assert data_off2 == data_off, (data_off2, data_off)
    image = bytearray(inode_table + len(inode_meta) + len(dir_meta) + len(id_meta) + len(body))
    sb = p("4sIIIIHHHHHHQQQQQQQQ", magic, 3, 0, 131072, 0, 1, 17, 0, 1, 4, 0,
           0, data_off2 + len(body), id_table, 0xFFFFFFFFFFFFFFFF,
           inode_table, dir_table, 0, 0)
    image[:96] = sb
    image[inode_table:inode_table + len(inode_meta)] = inode_meta
    image[dir_table:dir_table + len(dir_meta)] = dir_meta
    image[id_table:id_table + len(id_meta)] = id_meta
    image[data_off:data_off + len(body)] = body
    return bytes(image)


def build_tiny_cramfs():
    def ino(mode, size, namelen, offset):
        return struct.pack("<III", mode, size | (0 << 24), namelen | (offset << 6))

    def ent(mode, size, name, offset):
        raw = name.encode()
        words = (len(raw) + 3) // 4
        raw += b"\x00" * (words * 4 - len(raw))
        return ino(mode, size, words, offset) + raw

    root_off, sub_off = 76, 116
    hello_ptr, hello_data = 140, 144
    world_ptr, world_data = 152, 156
    size = 164
    root = (ent(0o100644, 6, "hello.txt", hello_ptr // 4)
            + ent(0o40755, 24, "sub", sub_off // 4))
    sub = ent(0o100644, 6, "world.txt", world_ptr // 4)
    img = bytearray(size)
    img[0:16] = struct.pack("<IIII", 0x28CD3D45, size, 0, 0)
    img[16:32] = b"Compressed ROMFS"
    img[64:76] = ino(0o40755, 40, 0, root_off // 4)
    img[root_off:root_off + 40] = root
    img[sub_off:sub_off + 24] = sub
    img[hello_ptr:hello_ptr + 4] = struct.pack("<I", (hello_data >> 2) | 0xC0000000)
    img[hello_data:hello_data + 6] = b"hello\n"
    img[world_ptr:world_ptr + 4] = struct.pack("<I", (world_data >> 2) | 0xC0000000)
    img[world_data:world_data + 6] = b"world\n"
    return bytes(img)


def build_tiny_ext(filetype=True, extents=False):
    bs = 1024
    img = bytearray(32 * bs)
    sb = bytearray(1024)
    struct.pack_into("<I", sb, 0, 8)
    struct.pack_into("<I", sb, 4, 32)
    struct.pack_into("<I", sb, 20, 1)
    struct.pack_into("<I", sb, 32, 32)
    struct.pack_into("<I", sb, 40, 8)
    struct.pack_into("<H", sb, 56, 0xEF53)
    struct.pack_into("<H", sb, 58, 1)
    struct.pack_into("<I", sb, 76, 1)
    struct.pack_into("<I", sb, 84, 11)
    struct.pack_into("<H", sb, 88, 128)
    flags = 0x42 if (filetype and extents) else (
        0x2 if filetype else (0x40 if extents else 0))
    struct.pack_into("<I", sb, 96, flags)
    img[1024:2048] = sb
    gd = bytearray(32)
    struct.pack_into("<I", gd, 0, 3)
    struct.pack_into("<I", gd, 4, 4)
    struct.pack_into("<I", gd, 8, 5)
    img[2048:2080] = gd

    def ino(mode, size, block0=0, links=1):
        raw = bytearray(128)
        struct.pack_into("<H", raw, 0, mode)
        struct.pack_into("<I", raw, 4, size)
        struct.pack_into("<H", raw, 26, links)
        struct.pack_into("<I", raw, 28, 2 if block0 else 0)
        if block0:
            struct.pack_into("<I", raw, 40, block0)
        return raw

    hello = ino(0o100644, 6)
    if extents:
        struct.pack_into("<I", hello, 32, 0x80000)
        hello[40:64] = struct.pack("<HHHHI", 0xF30A, 1, 4, 0, 0) + \
            struct.pack("<IHHI", 0, 1, 0, 7)
    else:
        struct.pack_into("<I", hello, 40, 7)
    table = 5 * bs
    for num, raw in {
        2: ino(0o40755, bs, 6, 2),
        3: hello,
        4: ino(0o40755, bs, 8, 2),
        5: ino(0o100644, 6, 9),
    }.items():
        off = table + (num - 1) * 128
        img[off:off + 128] = raw

    def d(num, name, rec, typ=0):
        nb = name.encode()
        if filetype:
            return (struct.pack("<IHBB", num, rec, len(nb), typ) + nb).ljust(rec, b"\0")
        return (struct.pack("<IHH", num, rec, len(nb)) + nb).ljust(rec, b"\0")

    root = bytearray(bs)
    pos = 0
    for num, name, typ in [(2, ".", 2), (2, "..", 2), (3, "hello.txt", 1), (4, "sub", 2)]:
        rec = bs - pos if name == "sub" else (12 if name in (".", "..") else 20)
        root[pos:pos + rec] = d(num, name, rec, typ)
        pos += rec
    img[6 * bs:7 * bs] = root
    img[7 * bs:7 * bs + 6] = b"hello\n"
    sub = bytearray(bs)
    pos = 0
    for num, name, typ in [(4, ".", 2), (2, "..", 2), (5, "world.txt", 1)]:
        rec = bs - pos if name == "world.txt" else 12
        sub[pos:pos + rec] = d(num, name, rec, typ)
        pos += rec
    img[8 * bs:9 * bs] = sub
    img[9 * bs:9 * bs + 6] = b"world\n"
    return bytes(img)


def _fat_entry(name, attr, cluster, size=0):
    raw = bytearray(32)
    raw[0:11] = name
    raw[11] = attr
    struct.pack_into("<H", raw, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", raw, 26, cluster & 0xFFFF)
    struct.pack_into("<I", raw, 28, size)
    return bytes(raw)


def _fat_boot(total, fat_size, root_entries, label, bits):
    bs = bytearray(512)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", bs, 11, 512)
    bs[13] = 1
    struct.pack_into("<H", bs, 14, 32 if bits == 32 else 1)
    bs[16] = 1
    struct.pack_into("<H", bs, 17, root_entries)
    if bits == 32:
        struct.pack_into("<I", bs, 32, total)
        struct.pack_into("<I", bs, 36, fat_size)
        struct.pack_into("<I", bs, 44, 2)
        bs[66] = 0x29
        bs[71:82] = label.ljust(11)
        bs[82:90] = b"FAT32   "
    else:
        struct.pack_into("<H", bs, 19, total)
        struct.pack_into("<H", bs, 22, fat_size)
        bs[38] = 0x29
        bs[43:54] = label.ljust(11)
        bs[54:62] = b"FAT12   " if bits == 12 else b"FAT16   "
    bs[21] = 0xF8
    bs[510:512] = b"\x55\xAA"
    return bytes(bs)


def build_tiny_fat(bits):
    if bits == 32:
        total, fat_size, reserved = 66100, 520, 32
    elif bits == 16:
        total, fat_size, reserved = 4200, 16, 1
    else:
        total, fat_size, reserved = 64, 1, 1
    img = bytearray(total * 512)
    root_entries = 0 if bits == 32 else 16
    img[0:512] = _fat_boot(total, fat_size, root_entries, b"TEST", bits)
    fat = bytearray(fat_size * 512)
    if bits == 12:
        for n, v in ((0, 0xFF8), (1, 0xFFF), (2, 0xFFF), (3, 0xFFF), (4, 0xFFF)):
            off = n + n // 2
            if n & 1:
                fat[off] = (fat[off] & 0x0F) | ((v & 0x0F) << 4)
                fat[off + 1] = (v >> 4) & 0xFF
            else:
                fat[off] = v & 0xFF
                fat[off + 1] = (fat[off + 1] & 0xF0) | ((v >> 8) & 0x0F)
    elif bits == 16:
        for n, v in ((0, 0xFFF8), (1, 0xFFFF), (2, 0xFFFF), (3, 0xFFFF), (4, 0xFFFF)):
            struct.pack_into("<H", fat, n * 2, v)
    else:
        for n, v in ((0, 0x0FFFFFF8), (1, 0x0FFFFFFF), (2, 0x0FFFFFFF),
                     (3, 0x0FFFFFFF), (4, 0x0FFFFFFF), (5, 0x0FFFFFFF)):
            struct.pack_into("<I", fat, n * 4, v)
    img[reserved * 512:reserved * 512 + len(fat)] = fat

    root_sector = reserved + fat_size
    root = bytearray(512)
    root[0:32] = _fat_entry(b"HELLO   TXT", 0x20, 3 if bits == 32 else 2, 6)
    root[32:64] = _fat_entry(b"SUB        ", 0x10, 4 if bits == 32 else 3, 0)
    if bits == 32:
        c2 = (reserved + fat_size) * 512
        img[c2:c2 + 512] = root
        img[c2 + 512:c2 + 518] = b"hello\n"
        img[c2 + 1024:c2 + 1024 + 512] = (
            _fat_entry(b".          ", 0x10, 4, 0)
            + _fat_entry(b"..         ", 0x10, 0, 0)
            + _fat_entry(b"WORLD   TXT", 0x20, 5, 6) + b"\x00" * (512 - 96))
        img[c2 + 1536:c2 + 1542] = b"world\n"
    else:
        img[root_sector * 512:root_sector * 512 + 512] = root
        c2 = (root_sector + 1) * 512
        img[c2:c2 + 6] = b"hello\n"
        img[c2 + 512:c2 + 1024] = (
            _fat_entry(b".          ", 0x10, 3, 0)
            + _fat_entry(b"..         ", 0x10, 0, 0)
            + _fat_entry(b"WORLD   TXT", 0x20, 4, 6) + b"\x00" * (512 - 96))
        img[c2 + 1024:c2 + 1030] = b"world\n"
    return bytes(img)


def test_one(be, tmp):
    name = "tiny_be.squashfs" if be else "tiny_le.squashfs"
    img = tmp / name
    img.write_bytes(build_tiny_squashfs(be=be))
    out = tmp / (name + ".out")
    stats = rootfs.unpack(img.read_bytes(), "squashfs", out)
    assert stats["files"] == 1, stats
    assert stats["links"] == 1, stats
    assert stats["size"] == 6, stats
    assert stats["skipped"] >= 2, stats
    assert (out / "hello.txt").read_bytes() == b"hello\n"
    assert (out / "_symlinks.json").is_file()
    meta = json.loads((out / "_takeapart_meta.json").read_text(encoding="utf-8"))
    assert meta["kind"] == "squashfs"
    assert meta["files"]["hello.txt"]["mode"] == 0o644
    assert meta["symlinks"]["link"]["target"] == "hello.txt"

    # 走 firmware.extract_firmware 的完整链路（它会用 data/fw 下的唯一目录）
    res = firmware.extract_firmware(str(img), 0, "squashfs")
    assert res["dir"] is True, res
    assert res["files"] == 1, res
    assert (Path(res["path"]) / "hello.txt").read_bytes() == b"hello\n"
    shutil.rmtree(res["path"], ignore_errors=True)
    print("  %s: ok" % ("BE" if be else "LE"))


def _pipeline(tmp, kind, img, marker):
    fw = tmp / ("pipeline_" + kind + ".bin")
    fw.write_bytes(img)
    res = firmware.extract_firmware(str(fw), 0, kind)
    assert res.get("dir") is True, res
    root = Path(res["path"])
    try:
        assert (root / marker).is_file(), res
        meta = json.loads((root / "_takeapart_meta.json").read_text(encoding="utf-8"))
        assert meta["kind"] == kind
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_cramfs_ext_fat(tmp):
    # cramfs
    img = build_tiny_cramfs()
    out = tmp / "cramfs.out"
    res = rootfs.unpack(img, "cramfs", out)
    assert res["files"] == 2 and res["dirs"] == 1, res
    assert (out / "hello.txt").read_bytes() == b"hello\n"
    assert (out / "sub" / "world.txt").read_bytes() == b"world\n"
    assert json.loads((out / "_takeapart_meta.json").read_text(encoding="utf-8"))["kind"] == "cramfs"
    _pipeline(tmp, "cramfs", img, "hello.txt")
    print("  cramfs：ok")

    # ext2/ext4：有/无 filetype、有/无 extents 各测一组
    for filetype, extents in ((True, True), (False, False)):
        img = build_tiny_ext(filetype=filetype, extents=extents)
        out = tmp / ("ext_%s_%s.out" % (filetype, extents))
        res = rootfs.unpack(img, "ext", out)
        assert res["files"] == 2 and res["dirs"] == 1, res
        assert (out / "hello.txt").read_bytes() == b"hello\n"
        assert (out / "sub" / "world.txt").read_bytes() == b"world\n"
        assert json.loads((out / "_takeapart_meta.json").read_text(encoding="utf-8"))["kind"] == "ext"
    _pipeline(tmp, "ext", build_tiny_ext(True, True), "hello.txt")
    print("  ext2/ext4：ok")

    # FAT12/16/32
    for bits in (12, 16, 32):
        img = build_tiny_fat(bits)
        out = tmp / ("fat%d.out" % bits)
        res = rootfs.unpack(img, "fat", out)
        assert res["files"] == 2 and res["dirs"] == 1, res
        assert res["fat_bits"] == bits, res
        assert (out / "HELLO.TXT").read_bytes() == b"hello\n"
        assert (out / "SUB" / "WORLD.TXT").read_bytes() == b"world\n"
        assert json.loads((out / "_takeapart_meta.json").read_text(encoding="utf-8"))["kind"] == "fat"
    _pipeline(tmp, "fat", build_tiny_fat(12), "HELLO.TXT")
    print("  FAT12/16/32：ok")

    # 红队样本：头部把卷声明成极大容量，但输入缓冲区很小。遍历上限
    # 必须按实际数据区收紧，不能信任伪造的 total_sectors。
    forged = bytearray(build_tiny_fat(12))
    struct.pack_into("<H", forged, 19, 0xFFFF)
    bounded = rootfs.FatFS(bytes(forged))
    assert bounded.max_clusters <= len(forged) // bounded.cluster_size + 2


def test_decompress_bounds():
    """压缩块很小、展开很大时，解压器必须只产出 want 字节或直接拒绝。"""
    fs = rootfs.SquashFS(build_tiny_squashfs(False))

    # gzip/zlib：8 MB 输出，只允许产出 4 KB
    payload = zlib.compress(b"\0" * (8 * 1024 * 1024))
    tracemalloc.start()
    try:
        fs.compression = 1
        out = fs._decompress(payload, 4096)
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(out) == 4096, len(out)
    assert peak < 2 * 1024 * 1024, "zlib 解压峰值 %d 字节，疑似没有输出上限" % peak

    # xz：正常 4 KB 块可解
    fs.compression = 4
    good = lzma.compress(b"\0" * 4096, preset=0)
    assert len(fs._decompress(good, 4096)) == 4096

    # xz：8 MB 输出，只允许产出 4 KB
    out = fs._decompress(lzma.compress(b"\0" * (8 * 1024 * 1024), preset=0), 4096)
    assert len(out) == 4096, len(out)

    # xz：声明 4 KB 输出但使用 8 MB 字典，必须拒绝
    huge = lzma.compress(b"\0" * 4096, format=lzma.FORMAT_XZ,
                         filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 8 << 20}])
    try:
        fs._decompress(huge, 4096)
    except rootfs.RootfsError:
        pass
    else:
        raise AssertionError("XZ 8 MB 字典没有被拒绝")

    # lzma alone：正常块可解，8 MB 字典必须拒绝
    fs.compression = 2
    good = lzma.compress(b"\0" * 4096, format=lzma.FORMAT_ALONE, preset=0)
    assert len(fs._decompress(good, 4096)) == 4096
    huge = lzma.compress(b"\0" * 4096, format=lzma.FORMAT_ALONE,
                         filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 8 << 20}])
    try:
        fs._decompress(huge, 4096)
    except rootfs.RootfsError:
        pass
    else:
        raise AssertionError("LZMA 8 MB 字典没有被拒绝")
    print("  zlib/xz/lzma 输出与字典上限：ok")


def test_health_metadata():
    """fw_health 应能使用解包元数据识别 SUID 与 BusyBox telnetd 链接。"""
    from takeapart.fwhealth import analyze_rootfs

    tmp = Path(tempfile.mkdtemp(prefix="rootfs_meta_"))
    try:
        (tmp / "bin").mkdir(parents=True)
        (tmp / "usr" / "bin").mkdir(parents=True)
        (tmp / "bin" / "busybox").write_bytes(b"BusyBox v1.36.1\n")
        (tmp / "usr" / "bin" / "sudo").write_bytes(b"x")
        meta = {
            "format": 1,
            "kind": "test",
            "files": {
                "usr/bin/sudo": {"mode": 0o4755, "uid": 0, "gid": 0, "size": 1},
            },
            "dirs": {},
            "symlinks": {
                "bin/telnetd": {"target": "busybox"},
                "bin/sh": {"target": "busybox"},
            },
        }
        (tmp / "_takeapart_meta.json").write_text(
            json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        res = analyze_rootfs(str(tmp))
        assert "usr/bin/sudo" in res["permissions"]["suid"], res["permissions"]
        assert any("SUID" in f["title"] for f in res["findings"]), res["findings"]
        assert any("telnetd" in f["title"] for f in res["findings"]), res["findings"]
        print("  SUID / BusyBox 链接体检：ok")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_lz4_bomb():
    """构造的 LZ4 长度字段不能把复制循环拖到几十亿次。"""
    # token=0x1f：1 字节字面量 + 15（+4）匹配；偏移 1；随后大量 0xff 扩展长度
    bad = b"\x1fA\x01\x00" + b"\xff" * 64
    try:
        rootfs._lz4_block(bad, 100)
    except rootfs.RootfsError:
        print("  LZ4 长度上限：ok")
        return
    raise AssertionError("LZ4 构造块没有被拒绝")


def test_writer_safety(tmp):
    """SafeWriter must bound individual files, deadlines, and link escapes."""
    out = tmp / "writer"
    out.mkdir()
    writer = rootfs._SafeWriter(out)
    try:
        writer.stream_file("", "too-big.bin", (), rootfs.MAX_FILE + 1, {})
    except rootfs.UnsupportedRootfs:
        pass
    else:
        raise AssertionError("SafeWriter accepted an oversized streamed file")
    assert not (out / "too-big.bin").exists()

    expired = rootfs._SafeWriter(tmp / "expired", deadline=time.monotonic() - 1)
    try:
        expired.file("", "late.txt", b"x")
    except rootfs.RootfsError:
        pass
    else:
        raise AssertionError("SafeWriter ignored an expired deadline")

    limited = rootfs._SafeWriter(tmp / "limited", max_files=1)
    limited.mkdir("", "one")
    try:
        limited.file("", "two.txt", b"x")
    except rootfs.UnsupportedRootfs:
        pass
    else:
        raise AssertionError("SafeWriter ignored the total entry limit")
    link_limited = rootfs._SafeWriter(tmp / "long-link")
    links_before = len(link_limited._meta_links)
    try:
        link_limited.symlink("", "long", "x" * 5000)
    except rootfs.UnsupportedRootfs:
        pass
    else:
        raise AssertionError("SafeWriter accepted an oversized symlink target")
    assert len(link_limited._meta_links) == links_before

    outside = tmp / "outside"
    outside.mkdir()
    link_parent = out / "linked"
    try:
        link_parent.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        print("  SafeWriter 文件/截止时间上限：ok（符号链接回归因权限跳过）")
        return
    try:
        writer.file("linked", "escape.txt", b"blocked")
    except rootfs.RootfsError:
        pass
    else:
        raise AssertionError("SafeWriter followed an output symlink")
    assert not (outside / "escape.txt").exists()
    print("  SafeWriter 文件/截止时间/链接边界：ok")


def test_ext4_variants():
    """Exercise safe bigalloc address conversion and inline xattr data."""
    fs = object.__new__(rootfs.ExtFS)
    fs.bigalloc = True
    fs.cluster_ratio = 4
    fs.block_size = 1024
    fs._extent_cache = {}
    fs._extent_budget = 100
    fs.d = bytearray(16 * 1024)
    extent = bytearray(60)
    struct.pack_into("<HHHHI", extent, 0, rootfs.EXT4_EXTENT_MAGIC, 1, 4, 0, 0)
    struct.pack_into("<IHHI", extent, 12, 0, 1, 0, 2)
    inode = {"ino": 1, "flags": rootfs.EXT4_EXTENTS_FL,
             "block": struct.unpack("<15I", extent)}
    assert fs._block_at(inode, 0) == 8
    assert fs._block_at(inode, 3) == 11
    assert fs._block_at(inode, 4) == 0

    raw = bytearray(256)
    raw[40:100] = b"A" * 60
    struct.pack_into("<I", raw, 128, rootfs.EXT4_XATTR_MAGIC)
    struct.pack_into("<BBHIII", raw, 160, 4, rootfs.EXT4_XATTR_INDEX_SYSTEM,
                     64, 0, 4, 0)
    raw[176:180] = b"data"
    raw[192:196] = b"WXYZ"
    inline = {"size": 64, "flags": rootfs.EXT4_INLINE_DATA_FL,
              "kind": "file", "raw": bytes(raw)}
    assert fs._inline_data(inline) == b"A" * 60 + b"WXYZ"
    bad = dict(inline)
    bad["raw"] = bytes(raw[:128])
    try:
        fs._inline_data(bad)
    except rootfs.UnsupportedRootfs:
        pass
    else:
        raise AssertionError("malformed inline_data xattr was accepted")
    print("  ext4 bigalloc / inline_data：ok")


def test_disk_reservation(tmp):
    """Concurrent extraction reservations must share one free-space budget."""
    rootfs._INFLIGHT_RESERVATIONS.clear()
    with mock.patch.object(rootfs.shutil, "disk_usage",
                           return_value=SimpleNamespace(free=4 * 1024**3)):
        assert rootfs._reserve_disk(tmp, 2 * 1024**3)
        assert not rootfs._reserve_disk(tmp, 2 * 1024**3)
        assert rootfs.image_budget(tmp) == 1 * 1024**3
        rootfs._release_disk(tmp, 2 * 1024**3)
        assert rootfs._reserve_disk(tmp, 2 * 1024**3)
        rootfs._release_disk(tmp, 2 * 1024**3)
    assert not rootfs._INFLIGHT_RESERVATIONS


def test_real_sample(tmp):
    sample = os.environ.get("TAKEAPART_FW_SAMPLE", "").strip()
    if not sample or not Path(sample).is_file():
        print("  真实固件样本：跳过（设置 TAKEAPART_FW_SAMPLE 可启用）")
        return
    # 扫描样本，找第一个 SquashFS，再用提取链路解包
    scan = firmware.scan_firmware(sample)
    hit = next((h for h in scan.get("hits") or [] if h.get("kind") == "squashfs"), None)
    if not hit:
        print("  真实固件样本：未发现 SquashFS，跳过")
        return
    res = firmware.extract_firmware(sample, hit["offset"], "squashfs")
    assert res["dir"] is True, res
    assert res["files"] > 10, res
    print("  真实固件：%s 个文件 / %s 字节" % (res["files"], res["size"]))
    shutil.rmtree(res["path"], ignore_errors=True)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="takeapart_rootfs_"))
    try:
        print("[1] SquashFS LE")
        test_one(False, tmp)
        print("[2] SquashFS BE")
        test_one(True, tmp)
        print("[3] cramfs / ext2-4 / FAT12-16-32")
        test_cramfs_ext_fat(tmp)
        print("[4] 解压炸弹上限")
        test_decompress_bounds()
        test_lz4_bomb()
        test_writer_safety(tmp)
        test_ext4_variants()
        test_disk_reservation(tmp)
        test_health_metadata()
        print("[5] 真实固件样本")
        test_real_sample(tmp)
        print("ROOTFS SMOKE: PASS")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
