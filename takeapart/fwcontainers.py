"""Read-only firmware containers. All offsets are relative to the selected image."""
import struct
import zlib
from pathlib import Path

from .rootfs import _SafeWriter, MAX_IMAGE, image_budget

KINDS = {"ubi", "fit", "rkfw", "rkaf", "android_sparse"}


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


def fit_parts(v):
    magic, total, tree, strings, _, version, _, _, ns, nt = v.fields(">10I", 0)
    check(magic == 0xd00dfeed and version >= 17 and 40 <= total <= v.length
          and 40 <= tree <= tree + nt <= total and 40 <= strings <= strings + ns <= total
          and ns <= 2**20, "FIT 头无效")
    names = v.read(strings, ns)
    pos, end = tree, tree + nt
    stack, props, parts = [], {}, []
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
                props = {}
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
            pos += (size + 3) & ~3
        elif token == 2:
            check(stack, "FIT 节点不匹配")
            if len(stack) == 3 and stack[:2] == [b"", b"images"]:
                if b"data" in props:
                    start, size = props[b"data"]
                else:
                    check((b"data-position" in props) != (b"data-offset" in props),
                          "FIT 外部数据缺少唯一地址")
                    start = props.get(b"data-position", external + props.get(b"data-offset", 0))
                    size = props.get(b"data-size", 0)
                    check(start >= total, "FIT 外部数据地址无效")
                check(size and start + size <= v.length and len(parts) < 256, "FIT 数据缺失或越界")
                parts.append((stack[-1].decode("utf8", "replace") + ".bin", start, size))
            stack.pop()
        elif token == 9:
            check(not stack and parts, "未找到 FIT images")
            return parts
        else:
            check(token == 4, "FIT 结构标记异常")
    raise RuntimeError("FIT 节点过多")


def rockchip(v, kind):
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
    return parts


def unsparse(v, out, budget=MAX_IMAGE):
    magic, major, _, header, chunk, block, blocks, count, checksum = v.fields("<I4H4I", 0)
    check(magic == 0xed26ff3a and major == 1 and header >= 28 and chunk >= 12
          and block and block % 4 == 0 and 0 < blocks * block <= budget
          and 0 < count <= 262144, "Sparse 头无效、展开超过 16 GiB 或磁盘空间不足")
    pos, written, crc = header, 0, 0
    for _ in range(count):
        code, _, num, total = v.fields("<2H2I", pos)
        size = num * block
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
            out.write(raw)
            crc = zlib.crc32(raw, crc)
            size -= n
            src += n
    check(written == blocks * block and checksum in (0, crc), "Sparse 总长度或校验和错误")
    return written


def unpack(v, kind, folder):
    writer = _SafeWriter(folder)
    items = []
    if kind == "ubi":
        from . import ubi
        items = ubi.unpack(v, folder, writer)
        size = sum(item["size"] for item in items)
    elif kind == "android_sparse":
        with (folder / "raw.img").open("xb") as out:
            size = unsparse(v, out, image_budget(folder))
        items.append({"name": "raw.img", "size": size})
    else:
        parts = fit_parts(v) if kind == "fit" else rockchip(v, kind)
        size = sum(n for _, _, n in parts)
        check(size <= image_budget(folder), "分区总大小超过 16 GiB 或磁盘空间不足")
        for label, start, n in parts:
            name = writer._rel("", label)
            check(name, "镜像名无效")
            with (folder / name).open("xb") as out:
                for i in range(0, n, 2**20):
                    out.write(v.read(start + i, min(n - i, 2**20)))
            items.append({"name": name, "size": n, "offset": v.base + start})
    for item in items:
        item["path"] = str(Path(folder) / item["name"])
    return {"dir": True, "files": len(items), "path": str(folder), "size": size,
            "kind": kind, "offset": v.base, "images": items,
            "note": "已重建 UBI 逻辑卷" if kind == "ubi" else "已还原原始镜像" if kind == "android_sparse" else "已切分，未验证签名或哈希"}
