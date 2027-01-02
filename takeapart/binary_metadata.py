"""Bounded metadata reads for static triage. Never load an input as a library."""
import struct


_ELF_TYPES = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
_PE_RESOURCE_NAMES = {
    1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU",
    5: "RT_DIALOG", 6: "RT_STRING", 7: "RT_FONTDIR", 8: "RT_FONT",
    9: "RT_ACCELERATOR", 10: "RT_RCDATA", 11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR", 14: "RT_GROUP_ICON", 16: "RT_VERSION",
    24: "RT_MANIFEST",
}


def java_header(raw):
    if len(raw) < 11 or raw[:4] != b"\xca\xfe\xba\xbe":
        return None
    minor, major, count = struct.unpack_from(">HHH", raw, 4)
    if not 45 <= major <= 255 or count < 2 or raw[10] not in (1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 16, 17, 18, 19, 20):
        return None
    return dict(format="Java class", arch="JVM", bits=0, valid=True, reason="",
                entry=None, runtime_entry=None, endianness="big", machine=None,
                class_major=major, class_minor=minor)


def elf_metadata(raw, stream=None):
    """Extract bounded ELF type, PT_INTERP path, and linking mode from headers."""
    out = {}
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        return out
    cls, enc = raw[4], raw[5]
    bits = 32 if cls == 1 else 64 if cls == 2 else 0
    order = "<" if enc == 1 else ">" if enc == 2 else ""
    if not bits or not order:
        return out
    hs = 52 if bits == 32 else 64
    if len(raw) < hs:
        return out
    etype = struct.unpack_from(order + "H", raw, 16)[0]
    out["elf_type"] = _ELF_TYPES.get(etype, f"0x{etype:x}")
    if etype == 1:
        out["linking"] = "relocatable"
        return out
    phoff = struct.unpack_from(order + ("I" if bits == 32 else "Q"), raw, 28 if bits == 32 else 32)[0]
    phentsize = struct.unpack_from(order + "H", raw, 42 if bits == 32 else 54)[0]
    phnum = min(struct.unpack_from(order + "H", raw, 44 if bits == 32 else 56)[0], 256)
    min_ph = 32 if bits == 32 else 56
    if not phoff or phentsize < min_ph or not phnum:
        if etype in (2, 3):
            out["linking"] = "static"
        return out

    def read_at(pos, length):
        if pos < 0 or length <= 0:
            return b""
        if pos + length <= len(raw):
            return raw[pos:pos + length]
        if stream is not None:
            try:
                stream.seek(pos)
                return stream.read(length)
            except OSError:
                return b""
        return b""

    has_dynamic = False
    interp = ""
    ph_bytes = read_at(phoff, phnum * phentsize)
    count = min(phnum, len(ph_bytes) // phentsize)
    for idx in range(count):
        off = idx * phentsize
        p_type = struct.unpack_from(order + "I", ph_bytes, off)[0]
        if p_type == 2:  # PT_DYNAMIC
            has_dynamic = True
        elif p_type == 3 and not interp:  # PT_INTERP
            if bits == 32:
                p_offset, _, _, p_filesz = struct.unpack_from(order + "4I", ph_bytes, off + 4)
            else:
                p_offset = struct.unpack_from(order + "Q", ph_bytes, off + 8)[0]
                p_filesz = struct.unpack_from(order + "Q", ph_bytes, off + 32)[0]
            if 1 <= p_filesz <= 512:
                blob = read_at(p_offset, p_filesz)
                text = blob.split(b"\0", 1)[0].decode("utf-8", "replace").strip()
                if text and all(32 <= ord(ch) < 127 for ch in text):
                    interp = text
    if interp:
        out["interpreter"] = interp
    if etype in (2, 3):
        out["linking"] = "dynamic" if (interp or has_dynamic) else "static"
    return out


def pe_metadata(raw, opt, bits, stream=None):
    """Resolve RT_VERSION through the section table, never by searching arbitrary bytes."""
    out = {}
    if opt < 18 or opt > len(raw):
        return out
    size = struct.unpack_from("<H", raw, opt - 4)[0]
    if size < 70 or opt + 70 > len(raw):
        return out
    sub = struct.unpack_from("<H", raw, opt + 68)[0]
    names = {1: "Native", 2: "Windows GUI", 3: "Windows CUI", 7: "POSIX CUI",
             9: "Windows CE", 10: "EFI Application", 11: "EFI Boot Service Driver",
             12: "EFI Runtime Driver", 13: "EFI ROM", 14: "Xbox", 16: "Windows Boot"}
    out.update(subsystem=sub, subsystem_name=names.get(sub, "Unknown"))
    dirs = opt + (112 if bits == 64 else 96)
    if dirs + 24 > min(opt + size, len(raw)) or struct.unpack_from("<I", raw, dirs - 4)[0] < 3:
        return out
    base, span = struct.unpack_from("<II", raw, dirs + 16)
    if not base or span < 16 or base + span > 2**32:
        return out
    sections = []
    for index in range(min(96, struct.unpack_from("<H", raw, opt - 18)[0])):
        pos = opt + size + index * 40
        if pos + 40 > len(raw):
            break
        sections.append(struct.unpack_from("<III", raw, pos + 12))

    def read(rva, length):
        for va, length_on_disk, start in sections:
            delta = rva - va
            if 0 <= delta and delta + length <= length_on_disk:
                pos = start + delta
                if pos + length <= len(raw):
                    return raw[pos:pos + length]
                if stream is not None:
                    try:
                        stream.seek(pos)
                        return stream.read(length)
                    except OSError:
                        return b""
        return b""

    def directory(offset, length):
        return read(base + offset, length) if offset + length <= span else b""

    # Type / name / language. Bound both fan-out and depth on corrupt tables.
    offset = 0
    for level in range(3):
        hdr = directory(offset, 16)
        if len(hdr) != 16:
            return out
        count = min(512, sum(struct.unpack_from("<HH", hdr, 12)))
        entries = directory(offset + 16, count * 8)
        if len(entries) != count * 8:
            return out
        if level == 0:
            types = [key for key, _ in struct.iter_unpack("<II", entries) if key < 0x80000000]
            out["resources"] = {
                "rva": base, "size": span, "type_ids": types,
                "type_names": [_PE_RESOURCE_NAMES.get(t, f"ID_{t}") for t in types],
                "truncated": sum(struct.unpack_from("<HH", hdr, 12)) > count,
            }
        for name, target in struct.iter_unpack("<II", entries):
            if level == 0 and name != 16:
                continue
            if bool(target & 0x80000000) == (level < 2):
                offset = target & 0x7fffffff
                break
        else:
            return out
    leaf = directory(offset, 16)
    if len(leaf) != 16:
        return out
    rva, length = struct.unpack_from("<II", leaf)
    data = read(rva, min(length, 65535))
    key = "VS_VERSION_INFO\0".encode("utf-16le")
    if len(data) < 92 or data[6:6 + len(key)] != key:
        return out
    total, value_size, typ = struct.unpack_from("<HHH", data)
    if not 92 <= total <= len(data) or value_size != 52 or typ != 0:
        return out
    sig, _, ms, ls = struct.unpack_from("<IIII", data, 40)
    if sig != 0xfeef04bd:
        return out
    fixed = f"{ms >> 16}.{ms & 65535}.{ls >> 16}.{ls & 65535}"
    out.update(file_version=fixed, fixed_file_version=fixed)

    def children(start, end):
        while start + 6 <= end:
            n, units, kind = struct.unpack_from("<HHH", data, start)
            if n < 8 or start + n > end:
                return
            i = start + 6
            while i + 2 <= start + n and data[i:i+2] != b"\0\0":
                i += 2
            yield data[start+6:i].decode("utf-16le", "replace"), (i+5) & ~3, start+n, units, kind
            start += (n+3) & ~3

    want = {
        "FileVersion": "file_version",
        "ProductVersion": "product_version",
        "FileDescription": "file_description",
        "OriginalFilename": "original_filename",
        "CompanyName": "company_name",
    }
    found = set()
    for key, a, b, _, _ in children(92, total):
        if key == "StringFileInfo":
            for _, left, right, _, _ in children(a, b):
                for tag, pos, end, units, kind in children(left, right):
                    dest = want.get(tag)
                    if dest and dest not in found and kind == 1 and 0 < units <= 128 and pos + 2 * units <= end:
                        text = data[pos:pos + 2 * units].decode("utf-16le", "replace").strip("\0 ")
                        if text:
                            out[dest] = text
                            found.add(dest)
                if len(found) == len(want):
                    return out
    return out
