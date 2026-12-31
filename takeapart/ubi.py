"""Read-only UBI reconstruction, without mounting flash or executing vendor tools."""
import struct
import zlib

from .fwcontainers import check
from .rootfs import image_budget

LAYOUT = 0x7fffefff
ERASED = b"\xff" * 65536
MAX_PEB_COUNT = 262144
MAX_VOLUME_COUNT = 128
MAX_LOGICAL_BLOCKS = 262144
MAX_IMAGE_BYTES = 16 * 1024 ** 3


def crc_ok(record):
    return zlib.crc32(record[:-4]) ^ 0xffffffff == struct.unpack_from(">I", record, len(record)-4)[0]


def layout_index(record):
    """Identify a CRC-checked layout VID, not just a valid erase counter."""
    if (len(record) == 64 and record[:5] == b"UBI!\x01" and crc_ok(record)
            and struct.unpack_from(">I", record, 8)[0] == LAYOUT):
        return struct.unpack_from(">I", record, 12)[0]
    return None


def layout_pair(v, base, step, vid, start, seq):
    """A new 0/1 layout pair after user data can begin a concatenated image."""
    if base + 2 * step > v.length:
        return False
    for index in (0, 1):
        off = base + index * step
        ec = v.read(off, 64)
        if (ec[:5] != b"UBI#\x01" or not crc_ok(ec)
                or struct.unpack_from(">III", ec, 16) != (vid, start, seq)
                or layout_index(v.read(off + vid, 64)) != index):
            return False
    return True


def geometry(v):
    """Infer a power-of-two PEB size from two CRC-checked EC headers; strip OOB first."""
    ec = v.read(0, 64)
    check(ec[:5] == b"UBI#\x01" and crc_ok(ec), "UBI 擦除计数头 CRC 无效")
    vid, start, seq = struct.unpack_from(">III", ec, 16)
    check(64 <= vid <= start - 64 and start < 2**24, "UBI 头位置异常")
    # Normal NAND/NOR dumps use a power-of-two PEB size, without OOB bytes.
    for shift in range(10, 25):
        step = 1 << shift
        if step <= start:
            continue
        if step + 64 > v.length:
            break
        other = v.read(step, 64)
        if (other[:5] == b"UBI#\x01" and crc_ok(other)
                and struct.unpack_from(">III", other, 16) == (vid, start, seq)):
            return step, vid, start, seq
    raise RuntimeError("找不到第二个有效 UBI 擦除块，请使用已去除 OOB 的完整镜像")


def table(v, pos, width):
    records = {}
    for i in range(min(128, width // 172)):
        r = v.read(pos + i*172, 172)
        if not crc_ok(r):
            return None
        count, alignment, pad, kind, update, n = struct.unpack_from(">IIIBBH", r)
        if count:
            if not (0 < alignment <= width and pad == width % alignment and
                    kind in (1, 2) and 0 < n <= 127 and not update):
                return None
            records[i] = (count, pad, kind, r[16:16+n].decode("utf8", "replace"))
    return records or None


def _collect_volumes(v, budget):
    """Validate UBI metadata and return volume mappings without writing files."""
    step, vid, start, seq = geometry(v)
    width = step - start
    check(v.length // step <= MAX_PEB_COUNT, "UBI 擦除块数量超限")
    chosen, layouts = {}, []
    for base in range(0, v.length, step):
        if v.length - base < 64:
            break
        ec = v.read(base, 64)
        if ec == ERASED[:64]:
            continue
        if ec[:4] != b"UBI#" and layouts and chosen:
            break  # end of an embedded image
        check(ec[:5] == b"UBI#\x01" and crc_ok(ec), "UBI 擦除计数头损坏")
        if struct.unpack_from(">III", ec, 16) != (vid, start, seq):
            break
        check(base + step <= v.length, "UBI 擦除块截断")
        h = v.read(base + vid, 64)
        if h == ERASED[:64]:
            continue
        check(h[:5] == b"UBI!\x01" and crc_ok(h), "UBI VID 头 CRC 错误")
        kind, copy = h[5:7]
        vol, num, n, used, pad, crc, sq = struct.unpack_from(">II4xIIII4xQ", h, 8)
        pos = base + start
        if vol == LAYOUT:
            if (num == 0 and layouts and chosen and layout_pair(v, base, step, vid, start, seq)
                    and layout_pair(v, 0, step, vid, start, seq)):
                break
            records = table(v, pos, width)
            if records:
                layouts.append((sq, records))
            continue
        if vol >= LAYOUT:
            continue
        check(vol < 128 and kind in (1, 2) and copy <= 1 and pad < width and n <= width - pad,
              "UBI 卷参数错误")
        if kind == 2 or copy:
            if zlib.crc32(v.read(pos, n)) ^ 0xffffffff != crc:
                if copy:
                    continue
                raise RuntimeError("UBI 静态卷数据 CRC 错误")
        key = (vol, num)
        if key in chosen:
            check(chosen[key][0] != sq, "UBI 重复块序号冲突")
            if chosen[key][0] > sq:
                continue
        chosen[key] = (sq, kind, used, pad, pos, n)
    if chosen and not layouts:
        raise RuntimeError("当前范围只有 UBI 数据块，缺少有效卷表。请从扫描结果中的 UBI 卷表入口提取完整逻辑卷")
    check(layouts, "未找到有效 UBI 卷表，请检查镜像起始位置和完整性")
    check(chosen, "UBI 卷表之后没有用户数据块，请检查提取范围是否完整")
    records = max(layouts, key=lambda x: x[0])[1]
    volumes = {}
    for (vol, num), entry in chosen.items():
        if vol in records:
            volumes.setdefault(vol, {})[num] = entry
    check(volumes, "UBI 无有效用户卷")
    check(len(volumes) <= MAX_VOLUME_COUNT, "UBI 用户卷数量超限")
    result = []
    for vol, mapping in sorted(volumes.items()):
        reserved, pad, kind, label = records[vol]
        count = max(mapping) + 1
        span = width - pad
        check(count <= min(reserved, MAX_LOGICAL_BLOCKS), "UBI 逻辑块序号越界")
        for num, (_, typ, used, padding, _, n) in mapping.items():
            check(typ == kind and pad == padding and
                  (kind == 1 or (used == count and (num == count-1 or n == span))),
                  "UBI 卷与逻辑块参数不一致")
        check(kind == 1 or len(mapping) == count, "UBI 静态卷缺块")
        size = span * count if kind == 1 else span * (count-1) + mapping[count-1][-1]
        budget -= size
        check(budget >= 0, "UBI 卷超过 16 GiB 或可用磁盘空间")
        ubifs = 0 in mapping and v.read(mapping[0][4], 4) == b"\x31\x18\x10\x06"
        result.append({
            "volume": vol,
            "label": label[:127],
            "offset": min(entry[4] for entry in mapping.values()),
            "size": size,
            "holes": count - len(mapping),
            "ubifs": bool(ubifs),
            "kind": kind,
            "count": count,
            "span": span,
            "pad": pad,
            "mapping": mapping,
        })
    return result


def inspect(v):
    """Return bounded UBI volume metadata without extracting any bytes."""
    return [
        {key: item[key] for key in ("volume", "label", "offset", "size", "holes", "ubifs", "kind", "count")}
        for item in _collect_volumes(v, MAX_IMAGE_BYTES)
    ]


def unpack(v, folder, writer):
    volumes = _collect_volumes(v, image_budget(folder))
    images = []
    for item in volumes:
        vol = item["volume"]
        label = item["label"]
        kind = item["kind"]
        count = item["count"]
        span = item["span"]
        mapping = item["mapping"]
        ubifs = item["ubifs"]
        label_name = f"{vol}-{label}" + (".ubifs" if ubifs else ".img")

        def chunks():
            for i in range(count):
                if i in mapping:
                    pos, n = mapping[i][-2:]
                    remaining = span if kind == 1 else n
                    for offset in range(0, remaining, 2**20):
                        yield v.read(pos + offset, min(remaining - offset, 2**20))
                else:
                    remaining = span
                    for j in range(0, remaining, len(ERASED)):
                        yield ERASED[:min(len(ERASED), remaining-j)]
        name = writer.stream_file("", label_name, chunks(), item["size"], item,
                                  max_file=MAX_IMAGE_BYTES)
        check(name, "UBI 卷名无效")
        source_offset = v.base + item["offset"]
        images.append({
            "name": name,
            "size": item["size"],
            "volume": vol,
            "holes": item["holes"],
            "offset": source_offset,
            "parent": {"kind": "ubi", "offset": v.base, "size": v.length},
            "source_range": {"offset": source_offset, "size": item["size"]},
            "validation_status": "structural",
            "validation": [{"algorithm": "ubi-header", "status": "ok"}],
            "next_scan": {"offset": source_offset, "size": item["size"]},
        })
    return images
