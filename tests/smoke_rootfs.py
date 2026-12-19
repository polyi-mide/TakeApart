"""根文件系统解包冒烟测试（不依赖 Ghidra/GDB/外部工具）。

用手工构造的极小 SquashFS 4.0 镜像（LE 与 BE 各一份）验证：
  - 超级块、inode、目录项、文件数据、符号链接
  - 不安全名字（"." / ".."）被跳过
  - 通过 firmware.extract_firmware 走完整“提取 → 目录”链路

真实固件（OpenWrt 等）的验证命令见 README：设置 TAKEAPART_FW_SAMPLE 后运行
tests/smoke_rootfs.py 会额外解包该样本。
"""

import os
import shutil
import struct
import sys
import tempfile
from pathlib import Path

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

    # 走 firmware.extract_firmware 的完整链路（它会用 data/fw 下的唯一目录）
    res = firmware.extract_firmware(str(img), 0, "squashfs")
    assert res["dir"] is True, res
    assert res["files"] == 1, res
    assert (Path(res["path"]) / "hello.txt").read_bytes() == b"hello\n"
    shutil.rmtree(res["path"], ignore_errors=True)
    print("  %s: ok" % ("BE" if be else "LE"))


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
        print("[3] 真实固件样本")
        test_real_sample(tmp)
        print("ROOTFS SMOKE: PASS")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
