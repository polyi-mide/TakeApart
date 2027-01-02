"""Small reproducible images, including nested firmware and broken indexes."""
import struct
import os
import hashlib
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import firmware, rootfs, flashfs, fwmagic, server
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


def fit_with_hash(expected_ok=True):
    """Minimal inline-data FIT with a verifiable sha256 child node."""
    names = b"data\0algo\0value\0"
    def begin(name):
        return pack(">I", 1) + name + bytes(4 - len(name) % 4)
    def prop(key, value):
        return pack(">III", 3, len(value), names.index(key + b"\0")) + value + bytes(-len(value) % 4)
    payload = b"HASH"
    digest = hashlib.sha256(payload).digest() if expected_ok else bytes(32)
    tree = (begin(b"") + begin(b"images") + begin(b"kernel") + prop(b"data", payload)
            + begin(b"hash@1") + prop(b"algo", b"sha256\0") + prop(b"value", digest)
            + pack(">I", 2) + pack(">I", 2) + pack(">I", 2) + pack(">I", 2)
            + pack(">I", 9))
    tree_offset = 56
    strings_offset = tree_offset + len(tree)
    total = (strings_offset + len(names) + 3) & ~3
    head = pack(">10I", 0xd00dfeed, total, tree_offset, strings_offset,
                40, 17, 16, 0, len(names), len(tree))
    return (head + bytes(16) + tree + names).ljust(total, b"\0")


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
    def test_deep_kernel_keeps_non_arm64_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "linux.bin"
            image.write_bytes(bytes.fromhex("b8c0078ed8b800908ec0b9000129f629")
                              + bytes(498) + b"HdrS" + bytes(1024))
            hits = firmware.deep_scan_firmware(str(image))["hits"]
            self.assertTrue(any(h["offset"] == 0 and h["kind"] == "kernel" for h in hits))

    def test_archive_and_kernel_headers(self):
        from takeapart import native_core
        ar = b"!<arch>\n" + b"debian-binary/".ljust(48) + b"4".ljust(10) + b"\x60\n2.0\n"
        self.assertTrue(fwmagic.ar_header_ok(ar, 0))
        self.assertFalse(fwmagic.ar_header_ok(ar[:-1], 0))
        self.assertEqual(fwmagic.scan(ar)[0]["kind"], "ar")
        self.assertEqual(fwmagic._kind("RAR archive"), "rar")
        image = bytearray(64)
        image[:2], image[7], image[56:60] = b"MZ", 0x14, b"ARMd"
        result = native_core.native_header(image, base=4096)
        self.assertEqual(result["format"], "Linux Image")
        self.assertEqual(result["runtime_entry"], 4096)
        self.assertFalse(result["reason"])
        self.assertFalse(firmware._candidate_ok("pe", image, 0))
        image[7] = 0
        self.assertFalse(firmware._candidate_ok("kernel", image, 0))

    def test_macho_headers_are_scanned_and_parsed(self):
        from takeapart import native_core
        macho = bytearray(32)
        macho[:4] = b"\xcf\xfa\xed\xfe"  # MH_MAGIC_64, little endian
        put("<IIIII", macho, 4, 0x01000007, 3, 2, 1, 0)
        src = self.folder / "tiny.macho"
        src.write_bytes(macho)
        hits = firmware.scan_firmware(str(src))["hits"]
        self.assertTrue(any(h["kind"] == "macho" and h["offset"] == 0 for h in hits), hits)
        header = native_core.native_header(macho)
        self.assertEqual(header["format"], "Mach-O64")
        self.assertTrue(header["valid"])
        self.assertEqual(header["arch"], "x86-64")

    def test_macho_universal_table_is_bounded(self):
        from takeapart import native_core
        truncated = bytearray(8)
        truncated[:4] = b"\xca\xfe\xba\xbe"
        put(">I", truncated, 4, 1)
        header = native_core.native_header(truncated)
        self.assertFalse(header["valid"])
        self.assertIn("记录表", header["reason"])
        src = self.folder / "truncated-fat.macho"
        src.write_bytes(truncated)
        self.assertFalse(any(h["kind"] == "macho" for h in firmware.scan_firmware(str(src))["hits"]))

        fat = bytearray(0x120)
        fat[:4] = b"\xca\xfe\xba\xbe"
        put(">I", fat, 4, 1)
        put(">IIIII", fat, 8, 0x01000007, 3, 0x100, 0x20, 2)
        valid = native_core.native_header(fat)
        self.assertTrue(valid["valid"])
        self.assertEqual(valid["nfat_arch"], 1)
        self.assertFalse(valid["fat64"])
        src.write_bytes(fat)
        self.assertTrue(any(h["kind"] == "macho" for h in firmware.scan_firmware(str(src))["hits"]))

    def test_modern_boot_layout_and_selected_range(self):
        src = self.folder / "modern.img"
        for version in (3, 4):
            blob = bytearray(12288 + (3 if version == 4 else 0))
            put("<8s9I", blob, 0, b"ANDROID!", 2, 3, 0, 1580 if version == 3 else 1584,
                0, 0, 0, 0, version)
            blob[4096:4098], blob[8192:8195] = b"ab", b"xyz"
            if version == 4:
                put("<I", blob, 1580, 3)
                blob[-3:] = b"sig"
            src.write_bytes(b"prefix" + blob)
            self.assertTrue(any(h["kind"] == "android_boot" and h["offset"] == 6
                                for h in firmware.scan_firmware(str(src))["hits"]))
            result = firmware.extract_firmware(str(src), 6, "android_boot")
            root = Path(result["path"])
            self.assertEqual(result["header_version"], version)
            self.assertEqual((root / "kernel").read_bytes(), b"ab")
            self.assertEqual((root / "ramdisk").read_bytes(), b"xyz")
            if version == 4:
                self.assertEqual((root / "boot_signature").read_bytes(), b"sig")
            with self.assertRaisesRegex(RuntimeError, "越界"):
                firmware.extract_firmware(str(src), 6, "android_boot", 8194)
            put("<I", blob, 20, 0)
            with self.assertRaisesRegex(RuntimeError, "header_size"):
                firmware._android_boot_layout(blob, len(blob))

    def test_png_ends_before_next_payload(self):
        def chunk(tag, body):
            return pack(">I", len(body)) + tag + body + pack(">I", zlib.crc32(tag + body))

        png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
               + chunk(b"IDAT", zlib.compress(b"\0\0")) + chunk(b"IEND", b""))
        src = self.folder / "icons.bin"
        src.write_bytes(b"xx" + png * 2 + b"end")
        result = firmware.extract_firmware(str(src), 2, "png")
        self.assertEqual(Path(result["path"]).read_bytes(), png)
        self.assertFalse(result.get("truncated"))
        # Oversized declared range past EOF must not mark a CRC-valid PNG truncated.
        over = firmware.extract_firmware(str(src), 2, "png", len(png) * 10)
        self.assertEqual(Path(over["path"]).read_bytes(), png)
        self.assertFalse(over.get("truncated"))
        with self.assertRaises(RuntimeError):
            firmware.extract_firmware(str(src), 2, "png", len(png) - 1)
        src.write_bytes(png[:-1] + bytes([png[-1] ^ 1]))
        with self.assertRaisesRegex(RuntimeError, "CRC"):
            firmware.extract_firmware(str(src), 0, "png")

    def test_archive_hints(self):
        src = self.folder / "old.bin"
        src.write_bytes(b"sqsh" + pack(">I", 3) + bytes(20) + pack(">HH", 2, 0) + bytes(96))
        for scan in (firmware.scan_firmware, firmware.deep_scan_firmware):
            info = scan(str(src))
            self.assertIn("SquashFS 2.0", info["notice"])
            self.assertFalse(info["suspected_encrypted"])
        # Embedded legacy SquashFS (non-zero offset) should also surface a notice.
        emb = self.folder / "emb_old.bin"
        emb.write_bytes(b"\x00" * 64 + b"hsqs" + pack("<I", 5) + bytes(20) + pack("<HH", 3, 1) + bytes(96))
        for scan in (firmware.scan_firmware, firmware.deep_scan_firmware):
            info = scan(str(emb))
            self.assertIn("SquashFS 3.1", info["notice"])
        # Bogus ZIP local header with unknown compression method must be rejected.
        src.write_bytes(b"Rar!\x1a\x07\x00PK\x03\x04\x14\x00\x00\x00\x99\x99" + b"\x00" * 16 + b"\x04\x00\x00\x00test" + b"x" * 20)
        self.assertEqual([h["kind"] for h in firmware.scan_firmware(str(src))["hits"]], ["rar"])
        self.assertIn("未解码", firmware.extract_firmware(str(src), 0, "rar")["note"])

    def test_android_boot_v0_is_split_into_payloads(self):
        page = 4096
        kernel = b"KERNEL-PAYLOAD"
        ramdisk = b"RAMDISK"
        image = bytearray(page * 2 + len(ramdisk))
        image[:8] = b"ANDROID!"
        put("<9I", image, 8, len(kernel), 0x10008000, len(ramdisk),
            0x11000000, 0, 0, 0x10000100, page, 0)
        image[page:page + len(kernel)] = kernel
        image[page * 2:page * 2 + len(ramdisk)] = ramdisk
        src = self.folder / "boot.img"
        src.write_bytes(image)
        result = firmware.extract_firmware(str(src), 0, "android_boot")
        self.assertTrue(result["dir"])
        self.assertEqual(result["header_version"], 0)
        self.assertEqual((Path(result["path"]) / "kernel").read_bytes(), kernel)
        self.assertEqual((Path(result["path"]) / "ramdisk").read_bytes(), ramdisk)
        self.assertEqual([part["name"] for part in result["parts"]], ["kernel", "ramdisk"])

    def test_loongarch_zboot_is_not_a_pe(self):
        from takeapart import native_core
        zboot = bytearray(128)
        zboot[:8] = b"MZ\x00\x00zimg"
        zboot[0x40:0x44] = b"PE\0\0"
        put("<H", zboot, 0x44, 0x6264)
        src = self.folder / "loongarch.bin"
        src.write_bytes(zboot)
        hits = firmware.scan_firmware(str(src))["hits"]
        self.assertTrue(any(h["kind"] == "kernel" and h["offset"] == 0 for h in hits), hits)
        self.assertFalse(any(h["kind"] == "pe" and h["offset"] == 0 for h in hits), hits)
        header = native_core.native_header(zboot)
        self.assertEqual(header["format"], "Linux Image")
        self.assertEqual(header["arch"], "loongarch64")
        self.assertTrue(header["zboot"])

    def test_arm64_efi_stub_static_open_is_rejected_before_ghidra(self):
        image = bytearray(128)
        image[:2] = b"MZ"
        image[7] = 0x14
        image[56:60] = b"ARM\x64"
        src = self.folder / "arm64-efi-kernel.bin"
        src.write_bytes(image)
        with self.assertRaises(server.HTTPException) as ctx:
            server.static_open(server.OpenReq(path=str(src)))
        self.assertEqual(ctx.exception.status_code, 422)
        self.assertIn("Linux EFI zImage", str(ctx.exception.detail))
        with patch.object(server, "_guard", return_value={"accepted": True}):
            explicit = server.static_open(server.OpenReq(path=str(src), proc="ARM64"))
        self.assertEqual(explicit, {"accepted": True})

    def test_dtb_validation_exact_size_and_false_positive_filters(self):
        # Build a valid minimal 72-byte FDT preceded by bogus FDT/sparse/boot/trx magic noise
        # and followed by trailing padding; extraction must keep exact FDT totalsize (72 B).
        fdt = pack(">10I", 0xD00DFEED, 72, 56, 72, 40, 17, 16, 0, 0, 16) + bytes(16) + pack(">4I", 1, 0, 2, 9)
        noise = bytearray(512)
        noise[0:4] = b"\xd0\x0d\xfe\xed"
        put(">I", noise, 4, 273355701)  # bogus 273 MB totalsize
        noise[64:76] = b"\x3a\xff\x26\xed\xb5\xc2\x15\xc0\xfd\xc1\x15\xc0"  # false android_sparse
        noise[128:164] = b"ANDROID!\x00hdr or boot_img_size ca" + b"0000"  # false android_boot text
        noise[200:216] = b"HDR0" + pack("<IIHH", 0xFFFFFFFF, 0, 0, 99)  # false trx
        blob = bytes(noise) + fdt + b"\xaa" * 4096
        src = self.folder / "mixed-dtb.bin"
        src.write_bytes(blob)
        hits = firmware.scan_firmware(str(src))["hits"]
        dtbs = [h for h in hits if h["kind"] == "dtb"]
        self.assertEqual(len(dtbs), 1, hits)
        self.assertEqual(dtbs[0]["offset"], len(noise))
        self.assertEqual(dtbs[0]["size"], 72)
        self.assertFalse(any(h["kind"] in ("android_sparse", "android_boot", "trx") for h in hits), hits)
        ext = firmware.extract_firmware(str(src), len(noise), "dtb")
        self.assertEqual(ext["size"], 72)
        self.assertEqual(Path(ext["path"]).read_bytes(), fdt)

    def test_uimage_arch_table_matches_uboot_spec(self):
        body = b"echo ok\n"
        dcrc = zlib.crc32(body) & 0xFFFFFFFF
        for arch_id, expected in ((9, "SuperH"), (14, "MicroBlaze"), (22, "ARM64"), (26, "RISC-V"), (27, "LoongArch")):
            hdr = bytearray(pack(">IIIIIIIBBBB32s", 0x27051956, 0, 1700000000, len(body),
                                 0, 0, dcrc, 5, arch_id, 6, 0, b"test"))
            put(">I", hdr, 4, zlib.crc32(hdr) & 0xFFFFFFFF)
            p = self.folder / f"uimage_{arch_id}.bin"
            p.write_bytes(bytes(hdr) + body)
            info = firmware.uimage_info(str(p), 0)
            self.assertEqual(info["arch"], expected, (arch_id, info))
            self.assertTrue(info["hcrc_ok"] and info["dcrc_ok"])

    def test_cpio_dirs_and_device_only_reports_note(self):
        def cpio_rec(name, mode):
            raw_name = name.encode("ascii") + b"\0"
            hdr = (b"070701"
                   + f"{1:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}{0:08x}"
                     f"{0:08x}{0:08x}{0:08x}{0:08x}{len(raw_name):08x}{0:08x}".encode("ascii"))
            rec = hdr + raw_name
            return rec + bytes(-len(rec) % 4)
        blob = cpio_rec("dev", 0o040755) + cpio_rec("dev/console", 0o020600) + cpio_rec("TRAILER!!!", 0)
        p = self.folder / "initramfs.cpio"
        p.write_bytes(blob)
        res = firmware.extract_firmware(str(p), 0, "cpio")
        self.assertEqual(res["files"], 0)
        self.assertIn("1 个目录", res["note"])
        self.assertIn("1 个设备/特殊节点", res["note"])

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

    def test_tables_and_corruption(self):
        import zlib
        src = self.folder / "disk.bin"
        disk = bytearray(10 * 512)
        disk[510:512] = b"\x55\xaa"
        disk[446:462] = pack("<B3xB3xII", 0x80, 0x83, 2, 3)
        src.write_bytes(disk)
        self.assertEqual(firmware.scan_firmware(src)["hits"][0]["kind"], "mbr")
        self.assertEqual(firmware.extract_firmware(src, 0, "mbr")["size"], 1536)
        disk[450] = 0xee
        disk[1024:1040] = b"A"*16
        disk[1056:1072] = pack("<QQ", 3, 4)
        disk[512:604] = pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 65536, 92, 0, 0,
                             1, 9, 3, 7, b"x"*16, 2, 1, 128, zlib.crc32(disk[1024:1152]))
        disk[528:532] = pack("<I", zlib.crc32(disk[512:604]))
        src.write_bytes(disk)
        self.assertEqual(firmware.extract_firmware(src, 0, "gpt")["size"], 1024)
        disk[1024] ^= 1
        src.write_bytes(disk)
        with self.assertRaisesRegex(RuntimeError, "CRC"):
            firmware.extract_firmware(src, 0, "gpt")
        src.write_bytes(pack("<IIQ", 0xaa640001, 1, 0) +
                        pack("<16sQQQ", b"a"*16, 96, 4, 0) +
                        pack("<16sQQQ", bytes(16), 100, 0, 0) + b"test")
        item = firmware.extract_firmware(src, 0, "fip")["images"][0]
        self.assertEqual(Path(item["path"]).read_bytes(), b"test")

    def test_weak_headers_and_reuse(self):
        import gzip
        import lzma
        src = self.folder / "data.bin"
        src.write_bytes(b"hsqs"+bytes(5000)+b"UBI#"+bytes(64))
        for fn in (firmware.scan_firmware, firmware.deep_scan_firmware, firmware.extract_firmware):
            with self.assertRaises(ValueError):
                fn(src, -1)
        self.assertFalse(firmware.scan_firmware(src)["hits"])
        for kind in ("ext", "squashfs", "ubi"):
            with self.assertRaises(RuntimeError):
                firmware.extract_firmware(src, 0, kind)
        self.assertFalse((self.folder / "data/fw").exists())
        embedded = lzma.compress(b"abc")
        payload = gzip.compress(embedded, compresslevel=0)
        src.write_bytes(payload+embedded)
        hits = firmware.scan_firmware(src)["hits"]
        self.assertEqual([(h["kind"],h["offset"]) for h in hits], [("gzip",0),("xz",len(payload))])
        out = firmware.extract_firmware(src, 0, "gzip")
        self.assertEqual(firmware.extract_firmware(src, 0, "gzip")["path"], out["path"])
        Path(out["path"]).write_bytes(bytes(len(embedded)))
        fresh = firmware.extract_firmware(src, 0, "gzip")
        self.assertNotEqual(fresh["path"], out["path"])
        self.assertEqual(Path(fresh["path"]).read_bytes(), embedded)

    def test_ubi_scan_and_directory_reuse(self):
        import lzma
        path = self.folder / "flash.bin"
        stream = lzma.compress(b"fragment")
        wrapped = wrap_ubi(stream)
        path.write_bytes(wrapped + stream)
        for scan in (firmware.scan_firmware, firmware.deep_scan_firmware):
            hits = scan(path)["hits"]
            self.assertEqual([h["offset"] for h in hits if h["kind"] == "ubi"], [0])
            self.assertFalse(any(h["kind"] == "xz" and h["offset"] < len(wrapped) for h in hits))
        self.assertIn(len(wrapped), [h["offset"] for h in firmware.scan_firmware(path)["hits"]])
        with self.assertRaisesRegex(RuntimeError, "UBI 卷表入口"):
            firmware.extract_firmware(path, 2 * 32768, "ubi", len(wrapped) - 2 * 32768)
        a = firmware.extract_firmware(path, 0, "ubi")
        b = firmware.extract_firmware(path, 0)
        self.assertTrue(b["reused"])
        self.assertEqual(a["path"], b["path"])
        target = Path(b["images"][0]["path"])
        target.write_bytes(bytes(target.stat().st_size))
        fresh = firmware.extract_firmware(path, 0, "ubi")
        self.assertNotEqual(a["path"], fresh["path"])
        self.assertTrue(Path(fresh["images"][0]["path"]).read_bytes().startswith(stream))

    def test_adjacent_ubi_images_and_scan_isolation(self):
        import lzma
        first = wrap_ubi(lzma.compress(b"inner") * 120)
        second = wrap_ubi(b"second")
        path = self.folder / "joined.bin"
        path.write_bytes(first + second + lzma.compress(b"standalone"))
        for scan in (firmware.scan_firmware, firmware.deep_scan_firmware):
            hits = scan(path)["hits"]
            self.assertEqual([h["offset"] for h in hits if h["kind"] == "ubi"], [0, len(first)])
            self.assertIn(len(first + second), [h["offset"] for h in hits if h["kind"] == "xz"])
            hits[0]["kind"] = "changed"
            hits.clear()
            self.assertEqual(scan(path)["hits"][0]["kind"], "ubi")
        for offset, expected in ((0, b"\xfd7z"), (len(first), b"second")):
            result = firmware.extract_firmware(path, offset, "ubi")
            self.assertTrue(Path(result["images"][0]["path"]).read_bytes().startswith(expected))
        with patch.object(firmware, "MAX_SCAN", len(first)):
            a = firmware.extract_firmware(path, 0, "ubi", len(first))
            b = firmware.extract_firmware(path, 0, "ubi", len(first))
            self.assertEqual(a["path"], b["path"])
            self.assertTrue(b["reused"])

    def test_clear_during_decompression(self):
        import gzip
        import threading
        from concurrent.futures import ThreadPoolExecutor
        path = self.folder / "paused.gz"
        path.write_bytes(gzip.compress(b"payload"))
        entered, resume = threading.Event(), threading.Event()
        decompress = firmware._stream_decompress

        def pause(*args):
            entered.set()
            self.assertTrue(resume.wait(5))
            return decompress(*args)

        with ThreadPoolExecutor(2) as pool, patch.object(firmware, "_stream_decompress", pause):
            task = pool.submit(firmware.extract_firmware, path, 0, "gzip")
            try:
                self.assertTrue(entered.wait(5))
                pool.submit(firmware.clear_caches).result(timeout=2)
            finally:
                resume.set()
            first = task.result(timeout=5)
        second = firmware.extract_firmware(path, 0, "gzip")
        self.assertNotEqual(first["path"], second["path"])
        self.assertEqual(Path(first["path"]).read_bytes(), b"payload")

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

    def test_compressed_extraction_honors_declared_window(self):
        import gzip
        payload = gzip.compress(b"window-boundary")
        path = self.folder / "bounded.gz"
        path.write_bytes(payload)
        result = firmware.extract_firmware(str(path), 0, "gzip", len(payload) - 4)
        self.assertTrue(result["truncated"], result)
        self.assertIn("截断", result["note"])

    def test_stream_cache_preserves_request_bounds(self):
        import gzip
        from concurrent.futures import ThreadPoolExecutor

        path = self.folder / "shared.gz"
        payload = gzip.compress(b"same payload")
        path.write_bytes(payload)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: firmware.extract_firmware(path, 0, "gzip"), range(8)))
        self.assertEqual(len({r["path"] for r in results}), 1)
        self.assertEqual(sum(bool(r.get("reused")) for r in results), 7)
        over = firmware.extract_firmware(path, 0, "gzip", len(payload) + 1)
        self.assertTrue(over["truncated"])
        self.assertIn("截断", over["note"])
        self.assertEqual(over["path"], results[0]["path"])
        exact = firmware.extract_firmware(path, 0, "gzip", len(payload))
        self.assertFalse(exact["truncated"])
        self.assertNotIn("截断", exact["note"])
        firmware.clear_caches()
        fresh = firmware.extract_firmware(path, 0, "gzip")
        self.assertNotEqual(fresh["path"], exact["path"])
        self.assertEqual(Path(exact["path"]).read_bytes(), b"same payload")

    def test_uimage_stream_and_remaining_budget(self):
        import struct
        import zlib

        path = self.folder / "image.bin"
        body = b"payload" * 160000
        header = bytearray(64)
        struct.pack_into(">IIII", header, 0, 0x27051956, 0, 0, len(body))
        struct.pack_into(">I", header, 24, zlib.crc32(body))
        struct.pack_into(">I", header, 4, zlib.crc32(header))
        path.write_bytes(b"HEAD" + header + body + b"TAIL")
        with patch.object(firmware, "MAX_FW_OUTPUT_TOTAL", len(body) + 3):
            out = firmware.extract_firmware(path, 4, "uimage")
            self.assertEqual(Path(out["path"]).read_bytes(), body)
            self.assertFalse(out["truncated"])
            for kind in ("raw", "uimage"):
                with self.assertRaisesRegex(RuntimeError, "全局预算"):
                    firmware.extract_firmware(path, 4, kind)
            piece = firmware.extract_firmware(path, 4, "uimage", 67)
            self.assertTrue(piece["truncated"])
            self.assertEqual(Path(piece["path"]).read_bytes(), body[:3])
            self.assertEqual(len(list(Path(out["path"]).parent.iterdir())), 2)
        header[8] ^= 1
        path.write_bytes(header + body)
        with self.assertRaisesRegex(RuntimeError, "CRC"):
            firmware.extract_firmware(path, 0, "uimage")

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

    def test_random_ustar_marker_does_not_walk_large_input(self):
        # GGUF/model bytes can contain the literal ustar marker. A checksum
        # gate must reject that weak hit before de-duplication scans the file.
        blob = bytearray(2 * 1024 * 1024)
        blob[257:262] = b"ustar"
        self.assertEqual(fwmagic._tar_end(blob, 0), 0)
        path = self.folder / "random-ustar.bin"
        path.write_bytes(blob)
        self.assertFalse(any(hit.get("kind") == "tar"
                             for hit in firmware.scan_firmware(str(path))["hits"]))

        header = bytearray(512)
        header[:5] = b"file\0"
        header[100:108] = b"0000644\0"
        header[108:116] = b"0000000\0"
        header[116:124] = b"0000000\0"
        header[124:136] = b"00000000001\0"
        header[136:148] = b"00000000000\0"
        header[156:157] = b"0"
        header[257:263] = b"ustar\0"
        header[148:156] = b"        "
        checksum = sum(header)
        header[148:156] = (f"{checksum:06o}\0 ").encode("ascii")
        self.assertGreater(fwmagic._tar_end(header + bytearray(1024), 0), 0)

    def test_archive_bytes_honor_selected_window(self):
        import io
        import tarfile
        def make_tar(name, payload):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                item = tarfile.TarInfo(name)
                item.size = len(payload)
                tf.addfile(item, io.BytesIO(payload))
            return buf.getvalue()
        outside = make_tar("outside", b"O")
        inside = make_tar("inside", b"I")
        out = self.folder / "tar-window"
        out.mkdir()
        result = firmware._unpack_tar(outside + inside, out, len(outside), len(inside))
        self.assertEqual(result[:2], (1, 1))
        self.assertFalse((out / "outside").exists())
        self.assertEqual((out / "inside").read_bytes(), b"I")
        # A zero size means the remainder of the source, matching the public
        # extraction default for a selected archive window.
        out2 = self.folder / "tar-window-default"
        out2.mkdir()
        result = firmware._unpack_tar(inside, out2)
        self.assertEqual(result[:2], (1, 1))
        self.assertEqual((out2 / "inside").read_bytes(), b"I")

    def test_archive_nul_name_is_skipped(self):
        # A CPIO name can contain an embedded NUL even though pathlib cannot
        # represent it. The extractor must skip that member and continue.
        def cpio_entry(name, payload=b"x", mode=0o100644):
            raw_name = name.encode("utf-8") + b"\0"
            namesize = len(raw_name)
            hdr = b"070701" + b"".join(
                b"%08X" % v for v in (0, mode, 0, 0, 1, 0, len(payload),
                                      0, 0, 0, 0, namesize, 0))
            body = hdr + raw_name
            body += b"\0" * ((-len(body)) % 4)
            body += payload
            return body + b"\0" * ((-len(body)) % 4)
        blob = cpio_entry("bad\x00name") + cpio_entry("good", b"ok") + cpio_entry("TRAILER!!!", b"")
        out = self.folder / "cpio-nul"
        out.mkdir()
        files, total, note, truncated, reason = firmware._unpack_cpio(blob, out)
        self.assertEqual((files, total), (1, 2))
        self.assertEqual((out / "good").read_bytes(), b"ok")
        self.assertTrue(truncated)
        self.assertEqual(reason, "skipped_entries")
        self.assertIn("不安全条目", note)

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
            self.assertEqual(i["validation_status"], "not_provided")
            self.assertEqual(i["parent"]["kind"], "fit")
            self.assertEqual(i["source_range"]["size"], i["size"])
            self.assertEqual(i["next_scan"]["offset"], i["offset"])
        self.assertFalse(firmware._fit_header(fit().replace(b"images", b"boards")))

    def test_fit_hash_metadata(self):
        good = self.extract(fit_with_hash(True), "fit")
        self.assertEqual(good["images"][0]["validation_status"], "ok")
        self.assertEqual(good["images"][0]["validation"][0]["algorithm"], "sha256")
        bad = self.extract(fit_with_hash(False), "fit")
        self.assertEqual(bad["images"][0]["validation_status"], "failed")
        from io import BytesIO
        from takeapart.fwcontainers import View, _hash_view
        digest, state = _hash_view(View(BytesIO(b"HASH"), 0, 4), 0, 4, "shake_128")
        self.assertIsNone(digest)
        self.assertEqual(state, "unsupported")

    def test_nested(self):
        image = build_tiny_ext(True, True)
        for outer in (False, True):
            r = self.extract(rk(sparse(image), outer), "rkfw" if outer else "rkaf")
            self.assertEqual(r["images"][0]["validation_status"], "structural")
            self.assertEqual(r["images"][0]["parent"]["kind"], "rkfw" if outer else "rkaf")
            img = Path(r["path"]) / "rootfs.img"
            raw = firmware.extract_firmware(str(img), 0)
            data = Path(raw["images"][0]["path"]).read_bytes()
            self.assertEqual(data, image + b"ABCD"*1024 + bytes(4096))
            out = firmware.extract_firmware(raw["images"][0]["path"], 0)
            self.assertEqual((Path(out["path"]) / "sub/world.txt").read_bytes(), b"world\n")
        sparse_out = self.extract(sparse(image), "android_sparse")
        self.assertEqual(sparse_out["images"][0]["validation_status"], "structural")
        self.assertEqual(sparse_out["images"][0]["parent"]["kind"], "android_sparse")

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

    def test_yaffs2_validation_and_ar_romfs_unpack(self):
        # Craft a valid LE YAFFS2 header and a kernel-like false positive.
        valid = bytearray(b"\xff" * 512)
        struct.pack_into("<IIH", valid, 0, 1, 1, 0xFFFF)
        valid[10:22] = b"hello.txt\x00\x00\x00"
        valid[22:266] = b"\x00" * (266 - 22)
        struct.pack_into("<I", valid, 268, 0x81B4)
        self.assertTrue(firmware._candidate_ok("yaffs2", bytes(valid), 0))
        bogus = bytearray(valid)
        bogus[10:14] = b"\xff\xff\x04\x00"
        self.assertFalse(firmware._candidate_ok("yaffs2", bytes(bogus), 0))
        bad_mode = bytearray(valid)
        struct.pack_into("<I", bad_mode, 268, 0x41ED)  # dir mode on file type
        self.assertFalse(firmware._candidate_ok("yaffs2", bytes(bad_mode), 0))

        # Unix ar archive unpacking (standard + GNU long name + traversal guard).
        def ar_member(name, payload):
            hdr = (name.encode("ascii").ljust(16) + b"0".ljust(12) + b"0".ljust(6)
                   + b"0".ljust(6) + b"100644".ljust(8)
                   + str(len(payload)).encode("ascii").ljust(10) + b"\x60\n")
            return hdr + payload + (b"\n" if len(payload) & 1 else b"")

        ar_blob = (b"!<arch>\n"
                   + ar_member("//", b"very_long_member_name.txt/\n")
                   + ar_member("debian-binary/", b"2.0\n")
                   + ar_member("/0", b"long-ok")
                   + ar_member("../escape", b"nope"))
        ar_src = self.folder / "pkg.deb"
        ar_src.write_bytes(ar_blob)
        ar_out = firmware.extract_firmware(str(ar_src), 0, "ar")
        self.assertTrue(ar_out["dir"], ar_out)
        self.assertEqual((Path(ar_out["path"]) / "debian-binary").read_bytes(), b"2.0\n")
        self.assertEqual((Path(ar_out["path"]) / "very_long_member_name.txt").read_bytes(), b"long-ok")
        self.assertFalse((Path(ar_out["path"]).parent / "escape").exists())

        # Linux ROMFS unpacking + checksum verification.
        def romfs_csum(buf):
            total = sum(struct.unpack_from(">%dI" % (len(buf) // 4), buf, 0))
            return (-total) & 0xFFFFFFFF

        file_hdr = bytearray(32)
        struct.pack_into(">IIII", file_hdr, 0, 2, 0, 5, 0)
        file_hdr[16:26] = b"hello.txt\x00"
        struct.pack_into(">I", file_hdr, 12, romfs_csum(file_hdr))
        file_body = b"world" + bytes(11)
        vol = b"testvol\x00" + bytes(8)
        total_len = 16 + len(vol) + len(file_hdr) + len(file_body)
        super_hdr = bytearray(16 + len(vol))
        super_hdr[0:8] = b"-rom1fs-"
        struct.pack_into(">II", super_hdr, 8, total_len, 0)
        super_hdr[16:] = vol
        rom_img = bytearray(super_hdr + file_hdr + file_body)
        struct.pack_into(">I", rom_img, 12, romfs_csum(rom_img[:min(512, len(rom_img))]))
        rom_src = self.folder / "tiny.romfs"
        rom_src.write_bytes(rom_img)
        hits = firmware.scan_firmware(str(rom_src))["hits"]
        self.assertTrue(any(h["kind"] == "romfs" and h["size"] == total_len for h in hits), hits)
        rom_out = firmware.extract_firmware(str(rom_src), 0, "romfs")
        self.assertTrue(rom_out["dir"], rom_out)
        self.assertEqual((Path(rom_out["path"]) / "hello.txt").read_bytes(), b"world")
        bad_rom = bytearray(rom_img)
        bad_rom[-1] ^= 0xFF
        bad_rom_src = self.folder / "bad.romfs"
        bad_rom_src.write_bytes(bad_rom)
        with self.assertRaises(RuntimeError):
            firmware.extract_firmware(str(bad_rom_src), 0, "romfs")

    def test_ui_tree_zero_size_container_fallback(self):
        """Keep the UI fallback for valid headers without declared lengths."""
        source = Path(__file__).resolve().parents[1] / "web" / "js" / "app.js"
        text = source.read_text(encoding="utf-8")
        self.assertIn("display-only parent range", text)
        self.assertIn("row.displaySize = Number(fileSize) - row.offset", text)
        self.assertIn('class="fw-tree-node"', text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
