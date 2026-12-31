"""Read-only firmware containers. All offsets are relative to the selected image."""
import hashlib
import struct
import zlib
from pathlib import Path

from .rootfs import _SafeWriter, MAX_IMAGE, MAX_IMAGE_FILES, image_budget

TABLES = {"fip", "mbr", "gpt"}
KINDS = TABLES | {"ubi", "fit", "rkfw", "rkaf", "android_sparse"}


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


class View:
    def __init__(self, stream, base, length):
        self.stream, self.base, self.length = stream, base, length

    def read(self, off, size):
        check(0 <= off <= self.length and 0 <= size <= self.length - off, "镜像范围越界")
        self.stream.seek(self.base + off)
        data = self.stream.read(size)
        check(len(data) == size, "镜像读取不完整")
        return data

    def fields(self, fmt, off):
        return struct.unpack(fmt, self.read(off, struct.calcsize(fmt)))


MAX_FIT_HASH_BYTES = 64 * 1024 * 1024
MAX_FIT_HASH_TOTAL_BYTES = 128 * 1024 * 1024
MAX_FIT_HASHES_PER_IMAGE = 64


def _hash_view(v, start, size, algorithm):
    """Hash a bounded FIT payload without materialising the whole image."""
    algorithm = str(algorithm or "").strip().lower().replace("-", "")
    if size > MAX_FIT_HASH_BYTES:
        return None, "skipped_size"
    try:
        if algorithm == "crc32":
            digest = 0
            for pos in range(0, size, 1024 * 1024):
                digest = zlib.crc32(v.read(start + pos, min(size - pos, 1024 * 1024)), digest)
            return struct.pack(">I", digest & 0xffffffff), "checked"
        if algorithm not in {"sha1", "sha224", "sha256", "sha384", "sha512", "md5"}:
            return None, "unsupported"
        h = hashlib.new(algorithm)
    except (ValueError, TypeError):
        return None, "unsupported"
    for pos in range(0, size, 1024 * 1024):
        h.update(v.read(start + pos, min(size - pos, 1024 * 1024)))
    try:
        return h.digest(), "checked"
    except Exception:
        return None, "unsupported"


def fit_parts(v, *, detailed=False):
    magic, total, tree, strings, _, version, _, _, ns, nt = v.fields(">10I", 0)
    check(magic == 0xd00dfeed and version >= 17 and 40 <= total <= v.length
          and 40 <= tree <= tree + nt <= total and 40 <= strings <= strings + ns <= total
          and ns <= 2**20, "FIT 头无效")
    names = v.read(strings, ns)
    pos, end = tree, tree + nt
    stack, props, parts = [], {}, []
    hashes, hash_props = [], {}
    hash_truncated = False
    hash_bytes = 0
    hash_cache = {}
    external = (total + 3) & ~3
    for _ in range(65536):
        check(pos + 4 <= end, "FIT 结构截断")
        token, = v.fields(">I", pos)
        pos += 4
        if token == 1:
            name = v.read(pos, min(256, end - pos))
            n = name.find(b"\0")
            check(n >= 0 and len(stack) < 64, "FIT 节点名或深度异常")
            stack.append(name[:n])
            pos += (n + 4) & ~3
            if len(stack) == 3:
                props, hashes = {}, []
                hash_truncated = False
            elif len(stack) == 4 and stack[:2] == [b"", b"images"]:
                hash_props = {}
        elif token == 3:
            size, idx = v.fields(">II", pos)
            pos += 8
            stop = names.find(b"\0", idx, idx + 256)
            check(stop >= idx and pos + size <= end, "FIT 属性越界")
            key = names[idx:stop]
            if len(stack) == 3 and stack[:2] == [b"", b"images"]:
                if key == b"data":
                    props[key] = (pos, size)
                elif key in (b"data-position", b"data-offset", b"data-size"):
                    check(size in (4, 8), "FIT 数据地址无效")
                    props[key] = int.from_bytes(v.read(pos, size), "big")
            elif len(stack) == 4 and stack[:2] == [b"", b"images"]:
                if key in (b"algo", b"value") and size <= 4096:
                    hash_props[key] = v.read(pos, size)
            pos += (size + 3) & ~3
        elif token == 2:
            check(stack, "FIT 节点不匹配")
            if len(stack) == 4 and stack[:2] == [b"", b"images"]:
                if stack[-1].startswith(b"hash") and hash_props.get(b"algo") and hash_props.get(b"value"):
                    if len(hashes) < MAX_FIT_HASHES_PER_IMAGE:
                        hashes.append(dict(hash_props))
                    else:
                        hash_truncated = True
            elif len(stack) == 3 and stack[:2] == [b"", b"images"]:
                if b"data" in props:
                    start, size = props[b"data"]
                else:
                    check((b"data-position" in props) != (b"data-offset" in props),
                          "FIT 外部数据缺少唯一地址")
                    start = props.get(b"data-position", external + props.get(b"data-offset", 0))
                    size = props.get(b"data-size", 0)
                    check(start >= total, "FIT 外部数据地址无效")
                check(size and start + size <= v.length and len(parts) < 256, "FIT 数据缺失或越界")
                name = stack[-1].decode("utf8", "replace") + ".bin"
                if not detailed:
                    parts.append((name, start, size))
                else:
                    checks = []
                    for item in hashes:
                        algo = item[b"algo"].split(b"\0", 1)[0].decode("ascii", "replace")
                        cache_key = (start, size, algo)
                        if cache_key in hash_cache:
                            actual, state = hash_cache[cache_key]
                        elif size > MAX_FIT_HASH_BYTES or hash_bytes + size > MAX_FIT_HASH_TOTAL_BYTES:
                            actual, state = None, "skipped_budget"
                        else:
                            actual, state = _hash_view(v, start, size, algo)
                            if state == "checked":
                                hash_bytes += size
                            hash_cache[cache_key] = (actual, state)
                        expected = item[b"value"]
                        checks.append({"algorithm": algo[:32], "status": state if state != "checked"
                                       else ("ok" if actual == expected else "failed")})
                    if hash_truncated:
                        checks.append({"algorithm": "hash-list", "status": "skipped_limit"})
                    if not checks:
                        status = "not_provided"
                    elif all(item["status"] == "ok" for item in checks):
                        status = "ok"
                    elif any(item["status"] == "failed" for item in checks):
                        status = "failed"
                    else:
                        status = "not_checked"
                    parts.append({
                        "name": name, "relative_offset": start, "offset": v.base + start,
                        "size": size, "parent": {"kind": "fit", "offset": v.base,
                                                    "size": v.length},
                        "source_range": {"offset": v.base + start, "size": size},
                        "validation_status": status, "validation": checks,
                        "next_scan": {"offset": v.base + start, "size": size},
                    })
            stack.pop()
        elif token == 9:
            check(not stack and parts, "未找到 FIT images")
            return parts
        else:
            check(token == 4, "FIT 结构标记异常")
    raise RuntimeError("FIT 节点过多")


def fit_parts_detailed(v):
    return fit_parts(v, detailed=True)


def rockchip(v, kind, *, detailed=False):
    parts = []
    base, length = 0, v.length
    if kind == "rkfw":
        check(v.read(0, 4) == b"RKFW", "RKFW 标记错误")
        header, = v.fields("<H", 4)
        loader, n, base, length = v.fields("<4I", 25)
        check(41 <= header <= base and base + length <= v.length, "RKFW 归档越界")
        if n:
            check(header <= loader and loader + n <= base, "RKFW loader 越界")
            parts.append(("MiniLoader.bin", loader, n))
    magic, declared, count = v.fields("<4sI128xI", base)
    table_end = 140 + 112 * count
    check(magic == b"RKAF" and 1 <= count <= 32 and table_end <= declared <= length,
          "RKAF 分区表无效或不支持该版本")
    for i in range(count):
        name, file, pos, size = v.fields("<32s60s4xI8xI", base + 140 + i * 112)
        if not size or file.split(b"\0")[0] == b"RESERVED":
            continue
        check(table_end <= pos and pos + size <= declared, "RKAF 分区越界")
        label = name.split(b"\0")[0].decode("utf8", "replace") or str(i)
        parts.append((label + ".img", base + pos, size))
    check(parts, "没有可提取的分区")
    if not detailed:
        return parts
    return [{
        "name": name, "relative_offset": start, "offset": v.base + start,
        "size": size, "parent": {"kind": kind, "offset": v.base, "size": v.length},
        "source_range": {"offset": v.base + start, "size": size},
        "validation_status": "structural", "validation": [{"algorithm": "header", "status": "ok"}],
        "next_scan": {"offset": v.base + start, "size": size},
    } for name, start, size in parts]


def table_kind(head):
    if head.startswith(b"\x01\x00\x64\xaa"):
        return "fip"
    if head[510:512] == b"\x55\xaa":
        if head[512:520] == b"EFI PART":
            return "gpt"
        if any(head[i] for i in range(450, 511, 16)):
            return "mbr"
    return ""


def table_parts(v, kind):
    """Validate table and ranges before allocating any output files."""
    import uuid
    parts = []
    floor = 512
    check(kind in TABLES and table_kind(v.read(0, min(v.length, 520))) == kind, "容器头不匹配")
    if kind == "fip":
        check(v.fields("<I", 4)[0], "FIP 序列号无效")
        for i in range(257):
            floor = 16 + (i+1)*40
            ident, start, size, flags = v.fields("<16sQQQ", floor-40)
            if not any(ident):
                check(not size and floor <= start <= v.length, "FIP 结束记录无效")
                check(all(a+n <= start for _, a, n in parts), "FIP 组件越界")
                break
            parts.append((f"{i+1}-{uuid.UUID(bytes=ident)}.bin", start, size))
        else:
            raise RuntimeError("FIP 目录超过上限")
    elif kind == "mbr":
        for i in range(4):
            status, typ, lba, sectors = v.fields("<B3xB3xII", 446+16*i)
            if not typ and not lba and not sectors:
                continue
            check(status in (0, 128) and typ not in (0, 0xee), "无效或保护性 MBR")
            parts.append((f"p{i+1}-{typ:02x}.img", lba*512, sectors*512))
    else:
        head = bytearray(v.read(512, 512))
        length, expected = struct.unpack_from("<II", head, 12)
        head[16:20] = bytes(4)
        check(92 <= length <= 512 and zlib.crc32(head[:length]) == expected, "GPT 头 CRC 无效")
        here, backup, first, last = struct.unpack_from("<QQQQ", head, 24)
        lba, count, width, crc = struct.unpack_from("<QIII", head, 72)
        check(here == 1 and 2 <= lba < first <= last < backup and last < v.length//512,
              "GPT 逻辑扇区无效")
        check(0 < count <= 4096 and 128 <= width <= 1024 and width % 8 == 0
              and lba*512 + count*width <= first*512, "GPT 表大小无效")
        entries = v.read(lba*512, count*width)
        check(zlib.crc32(entries) == crc, "GPT 分区表 CRC 无效")
        floor = first*512
        for i in range(count):
            row = entries[i*width:(i+1)*width]
            if not any(row[:16]):
                continue
            a, b = struct.unpack_from("<QQ", row, 32)
            check(first <= a <= b <= last, "GPT 分区越界")
            parts.append((f"p{i+1}.img", a*512, (b-a+1)*512))
    check(parts, "空分区表")
    for name, start, size in sorted(parts, key=lambda row: row[1]):
        check(floor <= start and 0 < size <= v.length-start, "分区重叠或越界")
        floor = start + size
    return [dict(name=name, relative_offset=a, offset=v.base+a, size=n,
                 parent=dict(kind=kind, offset=v.base, size=v.length),
                 source_range=dict(offset=v.base+a, size=n), next_scan=dict(offset=v.base+a, size=n),
                 validation_status="structural",
                 validation=[dict(algorithm="gpt-crc32" if kind == "gpt" else "header", status="ok")])
            for name, a, n in parts]


def container_parts(v, kind):
    if kind in TABLES:
        return table_parts(v, kind)
    return fit_parts_detailed(v) if kind == "fit" else rockchip(v, kind, detailed=True)


def _sparse_header(v, budget):
    magic, major, _, header, chunk, block, blocks, count, checksum = v.fields("<I4H4I", 0)
    check(magic == 0xed26ff3a and major == 1 and header >= 28 and chunk >= 12
          and block and block % 4 == 0 and 0 < blocks * block <= budget
          and 0 < count <= 262144, "Sparse 头无效、展开超过 16 GiB 或磁盘空间不足")
    return header, chunk, block, blocks, count, checksum


def _sparse_chunks(v, budget=MAX_IMAGE):
    header, chunk, block, blocks, count, checksum = _sparse_header(v, budget)
    pos, written, crc = header, 0, 0
    for _ in range(count):
        code, _, num, total = v.fields("<2H2I", pos)
        size = num * block
        if code == 0xcac1:
            check(num > 0 and total == chunk + size,
                  f"Sparse RAW 块长度错误 @0x{pos:x}：声明 {num} × {block} 字节，载荷 {total-chunk} 字节")
        expected = {0xcac1: size, 0xcac2: 4, 0xcac3: 0, 0xcac4: 4}.get(code)
        check(expected is not None and total == chunk + expected and pos + total <= v.length
              and written + size <= blocks * block, "Sparse 块长度或类型错误")
        src, pos = pos + chunk, pos + total
        if code == 0xcac4:
            check(not num and v.fields("<I", src)[0] == crc, "Sparse CRC32 校验失败")
            continue
        fill = v.read(src, 4) if code == 0xcac2 else bytes(4)
        written += size
        while size:
            n = min(size, 2**20)
            raw = v.read(src, n) if code == 0xcac1 else fill * (n // 4)
            crc = zlib.crc32(raw, crc)
            yield raw
            size -= n
            src += n
    check(written == blocks * block and checksum in (0, crc), "Sparse 总长度或校验和错误")


def unsparse(v, out, budget=MAX_IMAGE):
    _, _, block, blocks, _, _ = _sparse_header(v, budget)
    for chunk in _sparse_chunks(v, budget):
        out.write(chunk)
    return block * blocks


def unpack(v, kind, folder):
    writer = _SafeWriter(folder, max_files=MAX_IMAGE_FILES, max_bytes=image_budget(folder))
    items = []
    if kind == "ubi":
        from . import ubi
        items = ubi.unpack(v, folder, writer)
        size = sum(item["size"] for item in items)
    elif kind == "android_sparse":
        _, _, block, blocks, _, _ = _sparse_header(v, writer.max_bytes)
        size = block * blocks
        writer.stream_file(
            "", "raw.img", _sparse_chunks(v, writer.max_bytes), size,
            {"format": "android_sparse", "offset": v.base}, max_file=MAX_IMAGE)
        items.append({
            "name": "raw.img", "size": size, "offset": v.base,
            "parent": {"kind": "android_sparse", "offset": v.base, "size": v.length},
            "source_range": {"offset": v.base, "size": v.length},
            "validation_status": "structural",
            "validation": [{"algorithm": "sparse-header", "status": "ok"}],
            "next_scan": {"offset": v.base, "size": size},
        })
    else:
        parts = container_parts(v, kind)
        size = sum(int(item["size"]) for item in parts)
        check(size <= image_budget(folder), "分区总大小超过 16 GiB 或磁盘空间不足")
        for item in parts:
            label, start, n = item["name"], item["relative_offset"], item["size"]
            def chunks(start=start, n=n):
                for i in range(0, n, 2**20):
                    yield v.read(start + i, min(n - i, 2**20))
            name = writer.stream_file("", label, chunks(), n, item, max_file=MAX_IMAGE)
            check(name, "镜像名无效")
            item = dict(item)
            item.update({"name": name, "size": n, "offset": v.base + start})
            items.append(item)
    for item in items:
        item["path"] = str(Path(folder) / item["name"])
    return {"dir": True, "files": len(items), "path": str(folder), "size": size,
            "kind": kind, "offset": v.base, "images": items,
            "note": "已重建 UBI 逻辑卷，结构校验状态见 images" if kind == "ubi"
            else "已还原原始镜像，结构校验状态见 images" if kind == "android_sparse"
            else "已切分，校验状态见 images，未验证签名"}
