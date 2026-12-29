"""只读 JFFS2 日志与裸 UBIFS 已提交索引。不挂载，不执行镜像内容。"""
import stat
import struct
import time
import zlib
from collections import defaultdict

from .rootfs import (MAX_BYTES, MAX_DEPTH, MAX_FILE, MAX_FILES, RootfsError,
                     UnsupportedRootfs, _SafeWriter, _zstd_block)


def require(valid, reason="闪存节点损坏"):
    if not valid:
        raise RootfsError(reason)


def check_deadline(deadline):
    if deadline is not None and time.monotonic() > deadline:
        raise RootfsError("根文件系统解包超过时间上限")


def lzo(raw, size):
    """Linux LZO1X v0 block, bounded by the flash node's declared length."""
    buf = bytearray()
    src = iter(raw)

    def byte():
        value = next(src, None)
        require(value is not None, "LZO 数据截断")
        return value

    def run(value, mask):
        if value & mask:
            return value & mask
        n = mask
        while True:
            b = byte()
            if b:
                return n + b
            n += 255
            require(n <= size)

    def literals(n):
        require(len(buf) + n <= size)
        for _ in range(n):
            buf.append(byte())
        return min(n, 4)

    state, op = 0, byte()
    if op > 17:
        state = literals(op - 17)
        op = byte()
    while True:
        if op < 16 and not state:
            state = literals(3 + run(op, 15))
        else:
            tail = op & 3
            if op < 16:
                length = 3 if state == 4 else 2
                distance = (2049 if state == 4 else 1) + (op >> 2) + 4 * byte()
            elif op < 64:
                length = 2 + run(op, 31 if op >= 32 else 7)
                word = byte() + 256 * byte()
                tail = word & 3
                distance = (word >> 2) + (1 if op >= 32 else 16384 + ((op & 8) << 11))
                if op < 32 and distance == 16384:
                    require(length == 3 and next(src, None) is None)
                    return buf
            else:
                length = 1 + (op >> 5)
                distance = 1 + ((op >> 2) & 7) + 8 * byte()
            require(distance <= len(buf) and len(buf) + length <= size, "LZO 引用越界")
            for _ in range(length):
                buf.append(buf[-distance])
            state = literals(tail)
        op = byte()


def decode(raw, n, method, ubi):
    require(n <= 65536 and len(raw) <= 131072, "闪存数据块过大")
    if not method or (not ubi and method == 4):
        out = raw
    elif not ubi and method == 1:
        out = bytes(n)
    elif not ubi and method == 2:  # RTIME: literal followed by a previous-match length
        require(len(raw) % 2 == 0, "RTIME 数据截断")
        after = [0] * 256
        out = bytearray()
        for i in range(0, len(raw), 2):
            value, count = raw[i:i + 2]
            require(len(out) + 1 + count <= n, "RTIME 输出越界")
            start = after[value]
            out.append(value)
            after[value] = len(out)
            for j in range(count):
                out.append(out[start + j])
    elif method == (2 if ubi else 6):
        dec = zlib.decompressobj(-11 if ubi else 15)
        out = dec.decompress(raw, n + 1)
        require(dec.eof and not dec.unused_data)
    elif method == (1 if ubi else 7):
        out = lzo(raw, n)
    elif ubi and method == 3:
        out = _zstd_block(raw, n)
    else:
        raise UnsupportedRootfs("不支持的闪存压缩类型 %d" % method)
    require(len(out) == n, "闪存数据解压长度不符")
    return out


def jcrc(data):
    return zlib.crc32(data, 0xffffffff) ^ 0xffffffff


def jffs(data, entries, nodes, blocks, deadline=None):
    e = "<" if data[:2] == b"\x85\x19" else ">"
    magic = struct.pack(e + "H", 0x1985)
    pos = count = 0
    candidates = 0
    while pos + 12 <= len(data):
        check_deadline(deadline)
        start = data.find(magic, pos)
        if start < 0 or start + 12 > len(data):
            break
        candidates += 1
        require(candidates <= 500000, "JFFS2 候选节点过多")
        pos = start + 2
        if start % 4:
            continue
        typ, length, crc = struct.unpack(e + "HII", data[start + 2:start + 12])
        if typ & 0x2000 == 0:
            continue  # obsolete node
        if jcrc(data[start:start + 8]) != crc:
            require(typ not in (0xe001, 0xe002), "JFFS2 头 CRC 错误")
            continue
        count += 1
        require(count <= 200000 and 12 <= length <= len(data) - start)
        if typ not in (0xe001, 0xe002):
            pos = (start + length + 3) & ~3
            continue
        require(length <= 131140)
        node = data[start:start + length]
        pos = (start + length + 3) & ~3
        if typ == 0xe001:
            parent, version, ino, _, n, _, _, check, nc = struct.unpack_from(e + "4IBBHII", node, 12)
            require(40 + n == length and jcrc(node[:32]) == check and jcrc(node[40:]) == nc,
                    "JFFS2 目录 CRC 错误")
            key = (parent, bytes(node[40:]))
            if version >= entries.get(key, (-1,))[0]:
                entries[key] = (version, ino)
        elif typ == 0xe002:
            ino, version, mode, uid, gid, size, _, mtime, _, offset, c, n, method = \
                struct.unpack_from(e + "IIIHH7IB", node, 12)
            dc, check = struct.unpack_from(e + "II", node, 60)
            require(c <= 131072 and length == 68 + c and jcrc(node[:60]) == check and jcrc(node[68:]) == dc,
                    "JFFS2 inode CRC 错误")
            if version >= nodes.get(ino, {}).get("version", -1):
                nodes[ino] = dict(mode=mode, uid=uid, gid=gid, mtime=mtime, size=size, version=version)
            blocks[ino].append((version, size, offset, n, method, slice(start + 68, start + length)))
        require(len(entries) <= MAX_FILES * 2 and len(nodes) <= MAX_FILES * 2)
    require(count and (entries or nodes), "没有可用 JFFS2 节点")


def journal(data, read, sb, master, leb, count, deadline=None):
    """Only follow the active commit's circular log and its referenced buds."""
    commit, _, first = struct.unpack_from("<QII", master, 32)
    logs, lpt, orphan, heads = struct.unpack_from("<4I", sb, 56)
    main = 3 + logs + lpt + orphan
    require(3 <= first < 3 + logs <= main < count and logs <= 32768, "UBIFS 日志范围错误")
    refs, changes = {}, {}
    remaining = MAX_BYTES

    def scan(lnum, off):
        nonlocal remaining
        while off + 24 <= leb:
            check_deadline(deadline)
            pos = lnum * leb + off
            require(pos + 24 <= len(data), "UBIFS 日志块截断")
            header = data[pos:pos+8]
            if header == b"\xff" * 8:
                return
            if header == b"\xce" * 8:
                off += 8
                remaining -= 8
                require(remaining >= 0)
                continue
            typ, seq, node = read(pos, leb-off)
            skip = 0
            if typ == 5:
                skip, = struct.unpack_from("<I", node, 24)
            else:
                yield typ, seq, node
            step = (len(node) + skip + 7) & ~7
            remaining -= step
            off += step
            require(off <= leb and remaining >= 0, "UBIFS 日志超限")

    start = None
    for i in range(logs):
        check_deadline(deadline)
        lnum = 3 + (first - 3 + i) % logs
        empty = True
        for typ, seq, node in scan(lnum, 0):
            if start is None:
                require(i == 0 and typ == 10 and len(node) == 32
                        and struct.unpack_from("<Q", node, 24)[0] == commit, "UBIFS 提交记录不匹配")
                start, empty = seq, False
                continue
            if empty and seq < start:
                break
            empty = False
            require(typ == 8 and seq > start and len(node) == 64, "UBIFS 引用记录异常")
            target, off, head = struct.unpack_from("<III", node, 24)
            require(main <= target < count and off <= leb and off % 8 == 0 and head < heads + 2,
                    "UBIFS 日志引用越界")
            if target in refs:
                prev, old_head = refs[target]
                require(old_head == head and prev <= off)
            else:
                refs[target] = (off, head)
        if empty:
            break
    require(start is not None, "UBIFS 缺少当前提交记录")
    for lnum, (off, _) in refs.items():
        check_deadline(deadline)
        grouped = []
        for typ, seq, node in scan(lnum, off):
            check_deadline(deadline)
            require(typ in (0, 1, 2, 3, 4) and seq not in changes, "UBIFS 日志节点异常")
            group = node[21]
            require(group in (0, 1, 2) and (group or not grouped), "UBIFS 日志组不完整")
            grouped.append((seq, (typ, node)))
            require(len(grouped) + len(changes) <= 200000)
            if group != 1:
                changes.update(grouped)
                grouped.clear()
        require(not grouped, "UBIFS 日志末尾事务不完整")
    for seq in sorted(changes):
        typ, node = changes[seq]
        yield typ, seq, node


def ubifs(data, entries, nodes, blocks, writer, fscrypt_key, deadline=None):
    def read(pos, limit, expected=None):
        magic, crc, seq, length, typ = struct.unpack_from("<IIQIB", data[pos:pos+24])
        require(magic == 0x06101831 and 24 <= length <= min(limit, 65536)
                and pos + length <= len(data) and (expected is None or expected == length))
        node = data[pos:pos + length]
        require(zlib.crc32(node[8:]) ^ 0xffffffff == crc, "UBIFS 节点 CRC 错误")
        return typ, seq, node

    typ, _, sb = read(0, 4096, 4096)
    flags, io, leb, count = struct.unpack_from("<4I", sb, 28)
    require(typ == 6 and sb[27] == 0 and not flags & 0x20,
            "需要未启用身份认证的 UBIFS 简单键镜像")
    require(0 < io <= leb and 4096 <= leb <= 2**24 and 3 <= count <= 2**31)
    masters = []
    step = ((512 + io - 1) // io) * io
    for start in (leb, 2 * leb):
        check_deadline(deadline)
        for pos in range(start, min(start + leb, len(data)) - 511, step):
            check_deadline(deadline)
            if data[pos:pos + 4] == b"\xff" * 4:
                break
            typ, seq, master = read(pos, 512, 512)
            require(typ == 7)
            masters.append((seq, pos))
    require(masters, "UBIFS 主节点缺失")
    pos = max(masters)[1]
    master = data[pos:pos + 512]
    todo = [(*struct.unpack_from("<III", master, 48), None)]
    seen = set()
    budget = len(data)

    contexts, values, compressed = {}, {}, {}

    def apply(typ, seq, node, source=None):
        replay = source is None
        length = len(node)
        if replay and typ == 4:
            ino, old, size = struct.unpack_from("<I12xQQ", node, 24)
            require(length == 56 and ino in nodes and size <= old, "UBIFS 截断记录无效")
            nodes[ino]["size"] = size
            blocks[ino].append((seq, size, 0, 0, 0, b""))
            return
        ino, key = struct.unpack_from("<II", node, 24)
        require(typ == key >> 29 and typ <= 3)
        if typ == 0:
            size, mtime = struct.unpack_from("<Q16xQ", node, 48)
            uid, gid, mode, flags, n = struct.unpack_from("<5I", node, 96)
            require(length == 160 + n)
            if replay and not struct.unpack_from("<I", node, 92)[0]:
                nodes.pop(ino, None)
                blocks.pop(ino, None)
                return
            nodes[ino] = dict(size=size, mode=mode, uid=uid, gid=gid, mtime=mtime, encrypted=bool(flags & 0x40))
            if flags & 0x20 and n == 40:
                values[ino] = bytes(node[160:])
            if stat.S_ISLNK(mode):
                require(n <= 4096)
                nodes[ino]["target"] = bytes(node[160:])
        elif typ in (2, 3):
            child, n = struct.unpack_from("<Q2xH", node, 40)
            require(0 < n <= 255 and length == 57 + n and node[-1] == 0)
            if typ == 2:
                entries[ino, bytes(node[56:-1])] = (seq, child)
            elif node[56:-1] == b"c":
                contexts[ino] = child
        elif typ == 1:
            n, method = struct.unpack_from("<IH", node, 40)
            require(n <= 4096)
            off = (key & 0x1fffffff) * 4096
            if fscrypt_key is not None:
                compressed[ino, seq] = struct.unpack_from("<H", node, 46)[0]
            raw = node[48:] if replay else slice(source + 48, source + length)
            blocks[ino].append((seq, None, off, n, method, raw))
            if replay and ino in nodes:
                nodes[ino]["size"] = max(nodes[ino]["size"], off + n)
        require(len(entries) <= MAX_FILES * 2 and len(nodes) <= MAX_FILES * 2)

    while todo:
        check_deadline(deadline)
        lnum, off, length, level = todo.pop()
        pos = lnum * leb + off
        budget -= length
        require(3 <= lnum < count and off % 8 == 0 and pos not in seen and budget >= 0
                and len(seen) + len(todo) < 524288, "UBIFS 索引循环、越界或过大")
        seen.add(pos)
        typ, seq, node = read(pos, leb - off, length)
        if level != -1:
            require(typ == 9)
            num, depth = struct.unpack_from("<HH", node, 24)
            require(0 < num <= 512 and 28 + num * 20 == length and depth <= 32
                    and level in (None, depth))
            for i in range(num):
                check_deadline(deadline)
                todo.append((*struct.unpack_from("<III", node, 28 + i * 20), depth - 1))
            continue
        apply(typ, seq, node, pos)
    if master[40] & 1:
        updates = 0
        for typ, seq, node in journal(data, read, sb, master, leb, count, deadline):
            check_deadline(deadline)
            apply(typ, seq, node)
            updates += 1
        writer.note(f"已只读回放 {updates} 条 UBIFS 日志记录")
    require(1 in nodes and stat.S_ISDIR(nodes[1]["mode"]), "UBIFS 根目录缺失")


    if fscrypt_key is not None:
        from .ubifs_keys import Policy
        for ino, meta in nodes.items():
            if meta.get("encrypted"):
                meta["policy"] = Policy(fscrypt_key, values.get(contexts.get(ino), b""))
                meta["encrypted"] = False
    return compressed


def unpack(data, kind, folder, *, fscrypt_key=None):
    writer = _SafeWriter.image(folder)
    deadline = writer.deadline
    entries, nodes, blocks = {}, {}, defaultdict(list)
    ubi = kind == "ubifs"
    try:
        if ubi:
            compressed = ubifs(data, entries, nodes, blocks, writer, fscrypt_key, deadline)
        else:
            jffs(data, entries, nodes, blocks, deadline)
        children = defaultdict(list)
        for (parent, name), (_, ino) in entries.items():
            if ino:
                policy = nodes.get(parent, {}).get("policy")
                if policy:
                    name = policy.name(name)
                children[parent].append((name.decode("utf8", "replace"), ino))
        pending, visited = [(1, "", 0)], set()
        budget = work = writer.max_bytes
        while pending:
            check_deadline(deadline)
            parent, path, depth = pending.pop()
            require(parent not in visited and depth <= MAX_DEPTH, "目录循环或层级过深")
            visited.add(parent)
            if nodes.get(parent, {}).get("encrypted"):
                writer.skipped += 1
                writer.note("加密目录未解锁，已跳过受保护内容。默认 fscrypt v2 策略可用 takeapart/ubifs_keys.py --key-file 指定匹配的 64 字节主密钥离线提取")
                continue
            for name, ino in children[parent]:
                check_deadline(deadline)
                meta = nodes.get(ino)
                require(meta, "目录引用缺失的 inode")
                if meta.get("encrypted") and not stat.S_ISDIR(meta["mode"]):
                    writer.skipped += 1
                    writer.note("已跳过加密文件")
                    continue
                mode, size = meta["mode"], meta["size"]
                if stat.S_ISDIR(mode):
                    rel = writer.mkdir(path, name, meta)
                    if rel:
                        pending.append((ino, rel, depth + 1))
                elif stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                    budget -= size
                    require(size <= MAX_FILE and budget >= 0 and
                            (not stat.S_ISLNK(mode) or size <= 4096), "文件超出提取上限")
                    content = bytearray(size)
                    # Reverse truncation limits prevent stale bytes returning after regrowth.
                    limit, pieces = size, []
                    for ver, current, off, n, method, raw in sorted(
                            blocks[ino], key=lambda b: b[0], reverse=True):
                        check_deadline(deadline)
                        work -= n + 1
                        require(work >= 0, "历史块过多")
                        if current is not None:
                            limit = min(limit, current)
                        if off < limit and n:
                            pieces.append((off, min(n, limit - off), raw, n, method, ver))
                    for off, take, raw, n, method, ver in reversed(pieces):
                        if isinstance(raw, slice):
                            raw = data[raw]
                        if meta.get("policy"):
                            raw = meta["policy"].block(raw, off, compressed[ino, ver])
                        content[off:off + take] = decode(raw, n, method, ubi)[:take]
                    if stat.S_ISLNK(mode):
                        target = meta.get("target", content)
                        if meta.get("policy"):
                            length, = struct.unpack_from("<H", target)
                            require(length <= len(target) - 2)
                            target = meta["policy"].name(target[2:2 + length])
                        target = target.decode("utf8", "replace")
                        writer.symlink(path, name, target, meta)
                    else:
                        writer.file(path, name, content, meta)
                    del content
                else:
                    writer.skipped += 1
        return writer.finish(kind)
    except (struct.error, zlib.error, IndexError) as exc:
        raise RootfsError("闪存节点截断或压缩数据异常") from exc
