"""Small reproducible images, including nested firmware and broken indexes."""
import struct
import os
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import firmware, rootfs, flashfs
sys.path.insert(0, str(Path(__file__).resolve().parent))
from smoke_rootfs import build_tiny_ext, build_tiny_squashfs

pack = struct.pack
put = struct.pack_into


def sparse(raw):
    expanded = raw + b"ABCD" * 1024 + bytes(4096)
    crc = zlib.crc32(expanded)
    return (pack("<I4H4I", 0xed26ff3a, 1, 0, 28, 12, 4096, len(expanded)//4096, 4, crc)
            + pack("<HHII", 0xcac1, 0, len(raw)//4096, 12 + len(raw)) + raw
            + pack("<HHII4s", 0xcac2, 0, 1, 16, b"ABCD")
            + pack("<HHII", 0xcac3, 0, 1, 12)
            + pack("<HHIII", 0xcac4, 0, 0, 16, crc))


def rk(payload, outer=True):
    table = bytearray(2048)
    put("<4sI128xI", table, 0, b"RKAF", len(table) + len(payload), 2)
    put("<32s60s4xI8xI", table, 140, b"rootfs", b"Image/rootfs.img", 2048, len(payload))
    put("<32s60s", table, 252, b"backup", b"RESERVED")
    head = bytearray(106 if outer else 0)
    if outer:
        put("<4sH19x4I4s", head, 0, b"RKFW", 102, 102, 4, 106, len(table)+len(payload), b"boot")
    return bytes(head + table + payload)


def fit():
    names = b"data\0data-size\0data-offset\0data-position\0"
    def begin(name):
        return pack(">I", 1) + name + bytes(4 - len(name) % 4)
    def prop(key, value):
        return pack(">III", 3, 4, names.index(key + b"\0")) + value
    end = pack(">I", 2)
    size = prop(b"data-size", pack(">I", 4))
    tree = (begin(b"") + begin(b"images") + begin(b"kernel") + prop(b"data", b"KERN") + end
            + begin(b"../dt:1") + size + prop(b"data-offset", bytes(4)) + end
            + begin(b"ramdisk") + size + prop(b"data-position", pack(">I", 516)) + end * 3
            + pack(">I", 9))
    head = pack(">10I", 0xd00dfeed, 512, 56, 56 + len(tree), 40, 17, 16, 0, len(names), len(tree))
    return (head + bytes(16) + tree + names).ljust(512, b"\0") + b"DTB!RAM!"


def jffs(e):
    def p(fmt, *args):
        return pack(e + fmt, *args)
    def crc(data):
        return p("I", zlib.crc32(data, 0xffffffff) ^ 0xffffffff)
    def hdr(typ, size):
        head = p("HHI", 0x1985, typ, size)
        return head + crc(head)
    def dent(name, ver, ino):
        h = hdr(0xe001, 40 + len(name)) + p("4IBBH", 1, ver, ino, 0, len(name), 8, 0)
        return h + crc(h) + crc(name) + name + bytes(-len(name) % 4)
    def ino(ver, size, off, data):
        raw = zlib.compress(data) if data else data
        h = hdr(0xe002, 68 + len(raw)) + p("IIIHH7IBBH", 2, ver, 0o100644, 0, 0, size,
                                           0, 0, 0, off, len(raw), len(data), 6, 0, 0)
        return h + crc(raw) + crc(h) + raw + bytes(-len(raw) % 4)
    return (hdr(0x2003, 12) + dent(b"hello", 1, 2) + dent(b"gone", 1, 2)
            + dent(b"gone", 2, 0) + ino(1, 6, 0, b"secret") + ino(2, 2, 0, b"")
            + ino(3, 6, 4, b"OK"))


def ubifs(cycle=False):
    leb = 16384
    image = bytearray(b"\xff" * (leb * 10))
    def node(pos, buf, typ):
        put("<IIQIB", buf, 0, 0x06101831, 0, pos, len(buf), typ)
        put("<I", buf, 4, zlib.crc32(buf[8:]) ^ 0xffffffff)
        image[pos:pos+len(buf)] = buf
    sb = bytearray(4096)
    put("<III", sb, 32, 8, leb, 10)
    node(0, sb, 6)
    master = bytearray(512)
    put("<III", master, 48, 9, 0, 108)
    node(leb, master, 7)
    node(2*leb, master, 7)
    idx = bytearray(108)
    put("<HH", idx, 24, 4, 0)
    payload = zlib.compress(b"world", wbits=-11)
    for i, (ino, typ, size) in enumerate([(1, 0, 160), (1, 2, 62), (2, 0, 160),
                                          (2, 1, 48 + len(payload))]):
        buf = bytearray(size)
        put("<II", buf, 24, ino, typ << 29)
        if typ == 0:
            put("<Q", buf, 48, 5)
            put("<I", buf, 104, 0o40755 if ino == 1 else 0o100644)
        elif typ == 2:
            put("<Q2xH", buf, 40, 2, 5)
            buf[56:61] = b"hello"
        else:
            put("<IH", buf, 40, 5, 2)
            buf[48:] = payload
        node(8*leb + i*512, buf, typ)
        put("<5I", idx, 28 + 20*i, 8, i*512, size, ino, typ << 29)
    if cycle:
        put("<III", idx, 28, 9, 0, 108)
    node(9*leb, idx, 9)
    return bytes(image)


def flash_node(image, pos, kind, buf, seq=None):
    put("<IIQIB", buf, 0, 0x06101831, 0, pos if seq is None else seq, len(buf), kind)
    put("<I", buf, 4, zlib.crc32(buf[8:]) ^ 0xffffffff)
    image[pos:pos + len(buf)] = buf


def dirty_volume(incomplete=False):
    image = bytearray(ubifs())
    leb = 16384
    sb = image[:4096]
    put("<4I", sb, 56, 1, 1, 1, 1)
    flash_node(image, 0, 6, sb)
    for pos in (leb, 2*leb):
        master = image[pos:pos+512]
        put("<II", master, 40, 1, 3)
        flash_node(image, pos, 7, master)
    flash_node(image, 3*leb, 10, bytearray(32), 200000)
    ref = bytearray(64)
    put("<III", ref, 24, 7, 0, 0)
    flash_node(image, 3*leb+32, 8, ref, 200001)
    data = bytearray(53)
    put("<II", data, 24, 2, 1 << 29)
    put("<I", data, 40, 5)
    data[48:] = b"newer"
    data[21] = 1
    flash_node(image, 7*leb, 1, data, 200002)
    if not incomplete:
        trunc = bytearray(56)
        trunc[21] = 2
        put("<I12xQQ", trunc, 24, 2, 5, 3)
        flash_node(image, 7*leb+56, 4, trunc, 200003)
    return bytes(image)


def protected_volume():
    # Independent fixture generated with cryptography HKDF, AES-CBC and AES-XTS.
    image = bytearray(ubifs())
    leb = 16384
    sb = image[:4096]
    put("<I", sb, 28, 0x10)
    flash_node(image, 0, 6, sb)
    idx = image[9*leb:9*leb+108] + bytearray(80)
    put("<H", idx, 24, 8)
    for pos in (leb, 2*leb):
        master = image[pos:pos+512]
        put("<I", master, 56, len(idx))
        flash_node(image, pos, 7, master)
    for i in (0, 2):
        pos = 8*leb + 512*i
        inode = image[pos:pos+160]
        put("<I", inode, 108, 0x40)
        flash_node(image, pos, 0, inode)
        parent = 1 + i//2
        xent = bytearray(58)
        put("<II8xQ2xH", xent, 24, parent, 3 << 29, parent+2, 1)
        xent[56] = 99
        attr = bytearray(200)
        put("<I", attr, 24, parent+2)
        put("<III", attr, 104, 0o100600, 0x20, 40)
        attr[160:168] = bytes([2, 1, 4, 0, 0, 0, 0, 0])
        attr[168:184] = bytes.fromhex("8699c2c53707405da5aba5ae4d8583c0")
        attr[184:] = bytes([parent])*16
        for slot, typ, content in ((4+i, 3, xent), (5+i, 0, attr)):
            flash_node(image, 8*leb + slot*512, typ, content)
            put("<III", idx, 28 + 20*slot, 8, slot*512, len(content))
    dent = image[8*leb+512:8*leb+568]
    put("<H", dent, 50, 16)
    dent += bytes.fromhex("dd69591612df4e92c87d084dcf8c1ae400")
    flash_node(image, 8*leb+512, 2, dent)
    put("<I", idx, 56, len(dent))
    data = image[8*leb+1536:8*leb+1536+48]
    put("<HH", data, 44, 0, 5)
    data += bytes.fromhex("68e44bad7f19860be4d62e3e163de97d")
    flash_node(image, 8*leb+1536, 1, data)
    put("<I", idx, 96, len(data))
    flash_node(image, 9*leb, 9, idx)
    return bytes(image)


def wrap_ubi(payload):
    width = 16384
    def crc(buf):
        return buf + pack(">I", zlib.crc32(buf) ^ 0xffffffff)
    def peb(vol, n, seq, data):
        head = pack(">4sB11xIII", b"UBI#", 1, 1024, 16384, 42)
        vid = pack(">4sBB2xII24xQ", b"UBI!", 1, 1, vol, n, seq)
        return crc(head.ljust(60, b"\0")).ljust(1024, b"\xff") + \
            crc(vid.ljust(60, b"\0")).ljust(15360, b"\xff") + data.ljust(width, b"\xff")
    record = pack(">IIIBBH4s", 10, 1, 0, 1, 0, 4, b"root")
    table = crc(record.ljust(168, b"\0")) + crc(bytes(168)) * (width//172 - 1)
    return (peb(0x7fffefff, 0, 0, table) + peb(0x7fffefff, 1, 0, table) +
            peb(0, 0, 1, b"old") + b"".join(peb(0, i, 2+i, payload[i*width:(i+1)*width])
            for i in reversed(range(10)) if i != 6))


class Images(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self._old_data_dir = os.environ.get("TAKEAPART_DATA_DIR")
        os.environ["TAKEAPART_DATA_DIR"] = str(self.folder / "data")
        self.addCleanup(self._restore_data_dir)
        fake = patch.object(firmware, "__file__", str(self.folder / "takeapart/firmware.py"))
        fake.start()
        self.addCleanup(fake.stop)
        firmware.clear_caches()

    def _restore_data_dir(self):
        if self._old_data_dir is None:
            os.environ.pop("TAKEAPART_DATA_DIR", None)
        else:
            os.environ["TAKEAPART_DATA_DIR"] = self._old_data_dir

    def extract(self, data, kind):
        src = self.folder / (kind + ".bin")
        src.write_bytes(b"HEAD" + data)
        hits = firmware.scan_firmware(str(src))["hits"]
        h = next(h for h in hits if h["offset"] == 4 and h["kind"] == kind)
        return firmware.extract_firmware(str(src), 4, kind, h["size"])

    def test_ubi_and_journal(self):
        raw = dirty_volume()
        r = self.extract(wrap_ubi(raw), "ubi")
        self.assertEqual(r["images"][0]["holes"], 1)
        path = Path(r["images"][0]["path"])
        self.assertEqual(path.read_bytes(), raw)
        out = firmware.extract_firmware(str(path), 0)
        self.assertIn("回放 2", out["note"])
        self.assertEqual((Path(out["path"]) / "hello").read_bytes(), b"new")
        broken = self.extract(dirty_volume(True), "ubifs")
        self.assertFalse(broken["dir"])
        self.assertIn("事务不完整", broken["note"])
        with self.assertRaises(RuntimeError):
            self.extract(wrap_ubi(raw)[:-2], "ubi")

    def test_fscrypt(self):
        r = self.extract(protected_volume(), "ubifs")
        self.assertIn("加密", r["note"])
        self.assertIn("ubifs_keys.py --key-file", r["note"])
        self.assertEqual(r["files"], 0)
        path = str(self.folder / "ubifs.bin")
        with self.assertRaisesRegex(rootfs.RootfsError, "标识不匹配"):
            firmware.extract_firmware(path, 4, "ubifs", fscrypt_key=bytes(64))
        result = firmware.extract_firmware(path, 4, "ubifs", fscrypt_key=bytes(range(64)))
        self.assertEqual((Path(result["path"]) / "hello").read_bytes(), b"world")
        self.assertNotIn("policy", (Path(result["path"]) / "_takeapart_meta.json").read_text())

    def test_high_entropy(self):
        import random
        import gzip
        import bz2
        noise = random.Random(343).randbytes(256 * 1024)
        path = self.folder / "opaque.bin"
        path.write_bytes(noise)
        r = firmware.scan_firmware(str(path))
        self.assertTrue(r["suspected_encrypted"], r["hits"])
        self.assertIn("疑似", r["notice"])
        with self.assertRaisesRegex(RuntimeError, "疑似"):
            firmware.extract_firmware(str(path), 0)
        self.assertFalse((self.folder / "data/fw").exists())
        for kind, raw in (("gzip", gzip.compress(noise)), ("bzip2", bz2.compress(noise))):
            valid = self.folder / (kind + ".enc")
            valid.write_bytes(raw)
            scan = firmware.scan_firmware(str(valid))
            self.assertFalse(scan["suspected_encrypted"])
            self.assertIn(kind, [h["kind"] for h in scan["hits"]])
            out = firmware.extract_firmware(str(valid), 0)
            self.assertEqual(Path(out["path"]).read_bytes(), noise)
            self.assertFalse(out["truncated"])

    def test_lrzip_header(self):
        from takeapart import fwmagic
        header = b"LRZI\0\x06" + pack("<Q", 123) + bytes(7) + b"\x01\0\0"
        for bad in (header[:4], header[:23], header, b"LRZI" + b"\xff"*64,
                    header[:21] + b"\x80" + bytes(12), header[:22] + b"\xff" + bytes(12)):
            self.assertFalse(any("lrzip" in h["label"] for h in fwmagic.scan(bad)))
        hits = fwmagic.scan(b"LRZI" + bytes(30) + header + bytes(64), base_offset=7, max_hits=1)
        self.assertEqual(hits[0]["offset"], 41)
        self.assertIn("lrzip", hits[0]["label"])

    def test_weak_hits_preserve_notice(self):
        import gzip
        import random
        noise = random.Random(343).randbytes(256 * 1024)
        path = self.folder / "candidate.bin"
        path.write_bytes(noise + b"LRZI")
        deep = firmware.deep_scan_firmware(str(path))
        self.assertFalse(deep["hits"])
        self.assertTrue(deep["suspected_encrypted"])
        path.write_bytes(noise + gzip.compress(b"short stream"))
        for scan in (firmware.scan_firmware, firmware.deep_scan_firmware):
            r = scan(str(path))
            self.assertIn("gzip", [h["kind"] for h in r["hits"]])
            self.assertTrue(r["suspected_encrypted"])
            self.assertIn("候选", r["notice"])
        path.write_bytes(b"head" + gzip.compress(noise))
        for scan in (firmware.scan_firmware, firmware.deep_scan_firmware):
            r = scan(str(path), 4)
            self.assertFalse(r["suspected_encrypted"])
            self.assertEqual(r["notice"], "")
        path.write_bytes(b"RKFW" + noise)
        self.assertTrue(firmware.scan_firmware(str(path))["suspected_encrypted"])

    def test_signature_checks(self):
        import gzip
        import io
        fake = b"\x7fELF" + bytes(64) + b"BZhX" + b"\x04\x22\x4d\x18" + bytes(16)
        fake += b"\x27\x05\x19\x56" + bytes(64) + (b"\x53\xef" * 2048)
        fake += b"\x1f\x8b\x08\x04" + bytes(6) + b"\xff\xff" + bytes(6000)
        out = io.BytesIO()
        with gzip.GzipFile(filename="x"*7000, fileobj=out, mode="wb") as f:
            f.write(b"long name")
        path = self.folder / "mixed.bin"
        path.write_bytes(fake + out.getvalue())
        hits = firmware.scan_firmware(str(path))["hits"]
        self.assertEqual([(h["kind"], h["offset"]) for h in hits], [("gzip", len(fake))])
        from takeapart.fwmagic import _os9_ok
        self.assertFalse(_os9_ok("Revision: -2390, Size: 12", 4096, 0))

    def test_raw_limits(self):
        import gzip
        path = self.folder / "raw.bin"
        path.write_bytes(bytes(200))
        with patch.object(firmware, "MAX_SCAN", 128):
            for kind, length, truncated in [("", 0, True), ("raw", 128, False),
                                             ("raw", 129, True), ("raw", 300, True)]:
                r = firmware.extract_firmware(str(path), 0, kind, length)
                self.assertEqual(r["truncated"], truncated)
                self.assertEqual("截断" in r["note"], truncated)
                self.assertEqual(r["size"], 128)
        path.write_bytes(gzip.compress(b"fixture")[:-4])
        self.assertTrue(firmware.extract_firmware(str(path), 0, "gzip")["truncated"])

    def test_archive_entry_budget(self):
        """目录项本身也必须有界，防止无文件归档耗尽 CPU/磁盘。"""
        def cpio_entry(name, mode=0o040755):
            namesize = len(name) + 1
            hdr = b"070701" + b"".join(
                b"%08X" % v for v in (0, mode, 0, 0, 1, 0, 0, 0, 0, 0, 0, namesize, 0))
            out = hdr + name.encode() + b"\0"
            return out + b"\0" * ((-len(out)) % 4)

        blob = b"".join(cpio_entry("d%d" % i) for i in range(4))
        out = self.folder / "cpio-limit"
        out.mkdir()
        with patch.object(firmware, "MAX_FILES", 2):
            files, total, note, truncated, reason = firmware._unpack_cpio(blob, out)
        self.assertEqual((files, total), (0, 0))
        self.assertTrue(truncated)
        self.assertEqual(reason, "entry_budget")
        self.assertIn("条目超过", note)

    def test_rootfs_diff_budget_keeps_both_trees(self):
        left = self.folder / "left"
        right = self.folder / "right"
        left.mkdir()
        right.mkdir()
        for i in range(4):
            (left / f"f{i}").write_bytes(bytes([i]))
            (right / f"f{i}").write_bytes(bytes([i + 1]))
        old_limit = firmware.MAX_DIFF_FILES
        try:
            firmware.MAX_DIFF_FILES = 2
            state = {"truncated": False}
            a = firmware._collect_tree(left, [firmware.MAX_HASH_TOTAL], state)
            b = firmware._collect_tree(right, [firmware.MAX_HASH_TOTAL], state)
            self.assertTrue(state["truncated"])
            self.assertTrue(a and b, "second tree must still be scanned after first hits budget")
        finally:
            firmware.MAX_DIFF_FILES = old_limit

    def test_fit(self):
        r = self.extract(fit(), "fit")
        self.assertEqual([Path(i["path"]).read_bytes() for i in r["images"]], [b"KERN", b"DTB!", b"RAM!"])
        for i in r["images"]:
            self.assertEqual(Path(i["path"]).parent, Path(r["path"]))
            self.assertNotIn(":", i["name"])
        self.assertFalse(firmware._fit_header(fit().replace(b"images", b"boards")))

    def test_nested(self):
        image = build_tiny_ext(True, True)
        for outer in (False, True):
            r = self.extract(rk(sparse(image), outer), "rkfw" if outer else "rkaf")
            img = Path(r["path"]) / "rootfs.img"
            raw = firmware.extract_firmware(str(img), 0)
            data = Path(raw["images"][0]["path"]).read_bytes()
            self.assertEqual(data, image + b"ABCD"*1024 + bytes(4096))
            out = firmware.extract_firmware(raw["images"][0]["path"], 0)
            self.assertEqual((Path(out["path"]) / "sub/world.txt").read_bytes(), b"world\n")

    def test_damaged(self):
        bad = sparse(bytes(4096))
        huge = bytearray(bad)
        put("<I", huge, 16, 0xffffffff)
        for data, kind in [(fit()[:-1], "fit"), (rk(b"DATA")[:-1], "rkfw"),
                           (bad[:-1] + bytes([bad[-1] ^ 1]), "android_sparse"),
                           (huge, "android_sparse")]:
            with self.assertRaises(RuntimeError):
                self.extract(data, kind)
            self.assertFalse(any((self.folder / "data/fw").iterdir()))

    def test_flash(self):
        for e in "<>":
            out = self.extract(jffs(e), "jffs2")
            self.assertTrue(out["dir"], out)
            self.assertEqual((Path(out["path"]) / "hello").read_bytes(), b"se\0\0OK")
            self.assertFalse((Path(out["path"]) / "gone").exists())
        out = self.extract(ubifs(), "ubifs")
        self.assertTrue(out["dir"], out)
        self.assertEqual((Path(out["path"]) / "hello").read_bytes(), b"world")

    def test_corruption(self):
        damaged = bytearray(jffs("<"))
        damaged[-5] ^= 1
        for img, kind in [(damaged, "jffs2"), (ubifs(True), "ubifs")]:
            r = self.extract(img, kind)
            self.assertFalse(r["dir"])
            self.assertIn("失败", r["note"])
            self.assertEqual(Path(r["path"]).read_bytes(), img)

    def test_rtime(self):
        self.assertEqual(flashfs.decode(b"a\0b\0a\x03", 6, 2, False), b"ababab")
        for bad in (b"a", b"a\x06"):
            with self.assertRaises(rootfs.RootfsError):
                flashfs.decode(bad, 6, 2, False)

    def test_lzo(self):
        self.assertEqual(flashfs.lzo(b"\x14abc\x48\0\x11\0\0", 6), b"abcabc")
        with self.assertRaises(rootfs.RootfsError):
            flashfs.lzo(b"\x14abc\x48\0\x11\0\0", 5)

    def test_zstd(self):
        frame = bytes.fromhex("28b52ffd6058016d00003068656c6c6f0a01004f529522")
        expected = b"hello\n" * 100
        try:
            self.assertEqual(rootfs._zstd_block(frame, 600), expected)
        except rootfs.UnsupportedRootfs:
            self.skipTest("libzstd unavailable")
        with self.assertRaises(rootfs.RootfsError):
            rootfs._zstd_block(frame, 5)
        blob = bytearray(build_tiny_squashfs()[:-6] + frame)
        put("<H", blob, 20, 6)
        put("<Q", blob, 40, len(blob))
        put("<II", blob, 98 + 32 + 28, len(expected), len(frame))
        out = self.extract(blob, "squashfs")
        self.assertEqual((Path(out["path"]) / "hello.txt").read_bytes(), expected)

    def test_extent_boundary(self):
        img = bytearray(build_tiny_ext(True, True))
        off = 5 * 1024 + 256 + 40
        for length, expected in [(32768, b"hello\n"), (32769, bytes(6))]:
            put("<H", img, off + 16, length)
            result = self.extract(img, "ext")
            self.assertEqual((Path(result["path"]) / "hello.txt").read_bytes(), expected)

    def test_chunk_boundary(self):
        image = build_tiny_ext(True, True)
        with patch.object(firmware, "_SCAN_CHUNK", 2048):
            r = self.extract(image, "ext")
            self.assertTrue(r["dir"], r)
            self.assertEqual((Path(r["path"]) / "hello.txt").read_bytes(), b"hello\n")

    def test_ui_tree_zero_size_container_fallback(self):
        """Keep the UI fallback for valid headers without declared lengths."""
        source = Path(__file__).resolve().parents[1] / "web" / "js" / "app.js"
        text = source.read_text(encoding="utf-8")
        self.assertIn("display-only parent range", text)
        self.assertIn("row.displaySize = Number(fileSize) - row.offset", text)
        self.assertIn('class="fw-tree-node"', text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
