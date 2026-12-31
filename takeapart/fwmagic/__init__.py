"""Firmware magic signature engine.

The signature database and parser are taken from binwalk 2.4.3 (OSPG fork),
as shipped in Kali Linux 2025.4. Binwalk is distributed under the Expat (MIT)
license; see binwalk/COPYRIGHT.

Only the pure-Python magic parser and signature files are vendored here, so
firmware scanning works offline on Windows without libmagic or any external
tool.
"""

import re
import threading
from pathlib import Path

from .binwalk.core.magic import Magic

_MAGIC_DIR = Path(__file__).resolve().parent / "binwalk" / "magic"
_engine = None
_lock = threading.RLock()

DESC_KIND = (
    ("squashfs", "squashfs"),
    ("cramfs", "cramfs"),
    ("jffs2", "jffs2"),
    ("ubifs", "ubifs"),
    ("ubi eraseblock", "ubi"),
    ("uimage", "uimage"),
    ("u-boot", "uimage"),
    ("device tree", "dtb"),
    ("flattened device tree", "dtb"),
    ("android boot", "android_boot"),
    ("elf", "elf"),
    ("pe32", "pe"),
    ("microsoft executable", "pe"),
    ("gzip compressed", "gzip"),
    ("xz compressed", "xz"),
    ("bzip2 compressed", "bzip2"),
    ("zlib compressed", "zlib"),
    ("lzma compressed", "lzma"),
    ("cpio", "cpio"),
    ("tar archive", "tar"),
    ("7-zip", "7z"),
    ("zip archive", "zip"),
    ("arcadyan", "arcadyan"),
    ("yaffs", "yaffs2"),
    ("pdf document", "pdf"),
    ("rar archive", "rar"),
    ("ar archive", "ar"),
    ("png image", "png"),
    ("iso 9660", "iso"),
    ("fat", "fat"),
    ("ext2", "ext"),
    ("ext3", "ext"),
    ("ext4", "ext"),
    ("f2fs", "f2fs"),
    ("btrfs", "btrfs"),
    ("romfs", "romfs"),
    ("minix filesystem", "minix"),
    ("trx", "trx"),
    ("jboot stag", "jboot"),
    ("esp image", "esp"),
    ("android sparse image", "sparse"),
    ("linux kernel", "kernel"),
    ("flattened image tree", "fit"),
    ("fit image", "fit"),
    ("opensbi", "opensbi"),
    ("vxworks", "vxworks"),
    ("qnx", "qnx"),
    ("efi application", "efi"),
    ("efi firmware", "efi"),
    ("lz4 compressed", "lz4"),
    ("zstandard compressed", "zstd"),
    ("lzo compressed", "lzo"),
    ("lzop compressed", "lzo"),
    ("sqlite", "sqlite"),
)

_GENERIC = (
    "instructions, function prologue",
    "instructions, function epilogue",
    "instructions, nops",
    "executable script, shebang",
)

_WEAK = (
    "mysql misam index file",
)


def engine():
    global _engine
    with _lock:
        if _engine is None:
            m = Magic()
            for p in sorted(_MAGIC_DIR.iterdir()):
                if p.is_file():
                    m.load(str(p))
            _engine = m
        return _engine


def _decompress_ok(kind, data, off):
    raw = data[off:off + 4 * 1024 * 1024]
    try:
        if kind == "zlib":
            d = __import__("zlib").decompressobj()
            out = d.decompress(raw, 1 << 20)
            return bool(out or d.eof)
        if kind == "gzip":
            d = __import__("zlib").decompressobj(16 + __import__("zlib").MAX_WBITS)
            out = d.decompress(raw, 1 << 20)
            return bool(out or d.eof)
        if kind == "bzip2":
            import bz2
            out = bz2.BZ2Decompressor().decompress(raw, 1 << 20)
            return bool(out)
        if kind == "xz":
            import lzma
            out = lzma.LZMADecompressor(format=lzma.FORMAT_XZ).decompress(raw, 1 << 20)
            return bool(out)
        if kind == "lzma":
            import lzma
            out = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(raw, 1 << 20)
            return bool(out)
    except Exception:
        return False
    return True


def _kind(desc):
    low = desc.lower()
    for needle, kind in DESC_KIND:
        if needle in low:
            return kind
    return "raw"


def _lrzip_ok(data, off):
    # LRZI alone is a four-byte binwalk signature. Require a complete
    # 24-byte lrzip header and at least some payload in this scan window.
    if len(data) - off <= 24 or data[off:off+4] != b"LRZI":
        return False
    h = data[off:off+24]
    if h[4] != 0 or not 1 <= h[5] <= 7 or h[21] > 1:
        return False
    if h[5] < 7:
        return h[14:16] == bytes(2) and h[22] <= 1 and h[23] == 0
    return (h[14] <= 1 and h[15] == 0 and h[22] in (0, 1, 3)
            and h[23] <= 1 and (h[14] == 1 or h[23] == 1))


def _os9_ok(desc, data_len, off):
    if re.search(r"(?:Revision|Group ID|User ID):\s*-\d", desc):
        return False
    m = re.search(r"Size:\s*(-?\d+)", desc)
    if not m:
        return True
    try:
        size = int(m.group(1))
    except ValueError:
        return False
    return 0 < size <= data_len - off


def _declared_ok(desc, data_len, off):
    low = desc.lower()
    if "jboot stag" in low:
        m = re.search(r"image size:\s*(\d+)", low)
        if m:
            return int(m.group(1)) <= data_len - off
    if "swf file" in low:
        m = re.search(r"file size \(header included\)\s*(\d+)", low)
        if m:
            return int(m.group(1)) <= data_len - off
    return True


def _tar_header_ok(data, off):
    """Validate a POSIX tar header before walking a candidate span.

    The scanner can encounter the five-byte ``ustar`` marker inside arbitrary
    model weights or compressed data.  Checking the header checksum prevents a
    random marker from turning a large mapped file into a sequential archive
    walk during container de-duplication.
    """
    if off < 0 or off + 512 > len(data):
        return False
    hdr = bytes(data[off:off + 512])
    if hdr[257:262] != b"ustar":
        return False
    raw = hdr[148:156].strip(b" \0")
    if not raw:
        return False
    try:
        expected = int(raw, 8)
    except ValueError:
        return False
    check_hdr = bytearray(hdr)
    check_hdr[148:156] = b"        "
    return expected == sum(check_hdr)


def _tar_end(data, off):
    if not _tar_header_ok(data, off):
        return off
    pos = off
    for _ in range(65536):
        if pos + 512 > len(data):
            return len(data)
        hdr = data[pos:pos + 512]
        if hdr == b"\x00" * 512:
            return pos + 512
        if hdr[257:262] != b"ustar" or not _tar_header_ok(data, pos):
            return pos if pos > off else off
        try:
            size = int((hdr[124:136].split(b"\x00", 1)[0].strip() or b"0"), 8)
        except ValueError:
            return pos
        pos += 512 + ((size + 511) // 512) * 512
    return min(pos, len(data))


def _cpio_end(data, off):
    pos = off
    for _ in range(200000):
        if pos + 110 > len(data):
            return len(data)
        hdr = data[pos:pos + 110]
        if hdr[:6] not in (b"070701", b"070702"):
            return pos if pos > off else off
        try:
            vals = [int(hdr[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        except ValueError:
            return pos if pos > off else off
        fsize, namesize = vals[6], vals[11]
        if namesize < 1 or namesize > 4096:
            return pos if pos > off else off
        name_end = pos + 110 + namesize
        if name_end > len(data):
            return len(data)
        name = data[pos + 110:name_end - 1]
        data_start = pos + ((110 + namesize + 3) & ~3)
        if fsize > len(data) - data_start:
            return len(data)
        if name == b"TRAILER!!!":
            return data_start
        pos = data_start + ((fsize + 3) & ~3)
    return min(pos, len(data))


def _zip_end(data, off):
    idx = data.find(b"PK\x05\x06", off)
    if idx < 0 or idx + 22 > len(data):
        return off
    comment = int.from_bytes(data[idx + 20:idx + 22], "little")
    return min(len(data), idx + 22 + comment)


def _ar_end(data, off):
    if off < 0 or data[off:off + 8] != b"!<arch>\n":
        return off
    pos = off + 8
    for _ in range(65536):
        if pos + 60 > len(data):
            return pos if pos > off + 8 else off
        hdr = data[pos:pos + 60]
        if hdr[58:60] != b"\x60\n":
            return pos if pos > off + 8 else off
        size = hdr[48:58].strip()
        if not size.isdigit():
            return pos if pos > off + 8 else off
        n = int(size)
        nxt = pos + 60 + n + (n & 1)
        if nxt > len(data):
            return len(data)
        pos = nxt
    return min(pos, len(data))


_CONTAINERS = {"tar": _tar_end, "cpio": _cpio_end, "zip": _zip_end, "ar": _ar_end}


def _dedupe_containers(hits, data, base_offset):
    spans = {}
    kept = []
    for h in hits:
        off = h["offset"] - base_offset
        inside = any(s <= off < e for s, e in spans.get(h["kind"], ()))
        if inside:
            continue
        fn = _CONTAINERS.get(h["kind"])
        if fn:
            end = fn(data, off)
            if end > off:
                spans.setdefault(h["kind"], []).append((off, end))
        kept.append(h)
    return kept


def dedupe_containers(hits, data, base_offset=0):
    """Drop duplicate container hits that fall inside an earlier same-kind span."""
    return _dedupe_containers(hits, data, base_offset)


def ar_header_ok(data, start, read_abs=None):
    if start < 0 or data[start:start+8] != b"!<arch>\n":
        return False
    header = data[start+8:start+68]
    if len(header) != 60 or header[58:] != b"\x60\n" or not header[:16].strip():
        return False
    size = header[48:58].strip()
    if not size.isdigit():
        return False
    end = start + 68 + int(size)
    return end <= len(data) or bool(read_abs and read_abs(end - 1, 1))


def scan(data, base_offset=0, max_hits=400, *, exclude=None):
    """Scan bytes with the binwalk signature database.

    Returns a list of dicts: offset, kind, label, size, src. Offsets are absolute
    (base_offset + match offset). Invalid compressed streams are dropped; weak
    OS-9 matches with impossible sizes are also dropped.
    """
    if not data:
        return []
    max_hits = max(1, min(int(max_hits or 400), 4000))
    m = engine()
    with _lock:
        m.reset()
        results = m.scan(data.decode("latin-1"))
    out = []
    seen = set()
    # The bundled signature database omits Unix ar (including Debian packages).
    pos = data.find(b"!<arch>\n")
    while pos >= 0 and len(out) < max_hits:
        if ar_header_ok(data, pos) and not (exclude and exclude(base_offset + pos)):
            out.append(dict(offset=base_offset + pos, kind="ar", label="ar archive", size=0, src="header"))
        pos = data.find(b"!<arch>\n", pos + 8)
    for r in results:
        desc = (r.description or "").replace("\x00", " ").replace("\r", " ").replace("\n", " ")
        desc = " ".join(desc.split())
        if not desc:
            continue
        off = int(r.offset)
        if off < 0 or off >= len(data) or (exclude and exclude(base_offset + off)):
            continue
        kind = _kind(desc)
        low = desc.lower()
        if kind == "raw" and any(g in low for g in _GENERIC):
            continue
        if any(g in low for g in _WEAK):
            continue
        if kind in ("zlib", "gzip", "bzip2", "xz", "lzma") and not _decompress_ok(kind, data, off):
            continue
        if low.startswith("lrzip compressed") and not _lrzip_ok(data, off):
            continue
        if desc.startswith("Microware OS-9") and not _os9_ok(desc, len(data), off):
            continue
        if not _declared_ok(desc, len(data), off):
            continue
        if desc.startswith("PE32") or desc.startswith("MS-DOS executable"):
            # Let libmagic-ish text rules match; require a real PE header if possible.
            if not (data[off:off + 2] == b"MZ"):
                continue
        size = int(r.size or 0)
        if size < 0 or size > len(data) - off:
            size = 0
        key = (base_offset + off, kind, desc)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "offset": base_offset + off,
            "kind": kind,
            "label": desc,
            "size": size,
            "src": "binwalk",
        })
    out.sort(key=lambda h: (h["offset"], h["kind"]))
    out = _dedupe_containers(out, data, base_offset)
    return out[:max_hits]


def signature_count():
    return len(engine().signatures)
