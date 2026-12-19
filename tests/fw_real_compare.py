"""真实固件 SquashFS 解包对比测试（手动/自托管 runner 用）。

用法（在项目根目录）：
  $env:TAKEAPART_FW_SAMPLES = "path\\to\\a.bin;path\\to\\b.bin"
  $env:TAKEAPART_7Z = "$env:ProgramFiles\\7-Zip\\7z.exe"
  vendor\\python\\python.exe tests\\fw_real_compare.py

对每个样本：
  - 用 firmware.scan_firmware 找第一个 SquashFS
  - 用 firmware.extract_firmware 解包（走 rootfs.py）
  - 用 7-Zip 独立解码同一镜像，比较普通文件列表与大小
没有样本或没有 7z 时自动跳过；退出码 0。
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart import firmware


def find_7z():
    env = os.environ.get("TAKEAPART_7Z", "").strip()
    if env and Path(env).is_file():
        return env
    found = shutil.which("7z") or shutil.which("7z.exe")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
        if base:
            p = Path(base) / "7-Zip" / "7z.exe"
            if p.is_file():
                return str(p)
    return ""


def ref_entries(seven, inner):
    run = subprocess.run([seven, "l", "-slt", str(inner)], capture_output=True,
                         text=True, encoding="utf-8", errors="replace", timeout=300)
    entries = []
    cur = {}
    for line in run.stdout.splitlines():
        if line.startswith("Path = "):
            if cur.get("path") and cur.get("mode"):
                entries.append(cur)
            cur = {"path": line[7:].replace("\\", "/")}
        elif line.startswith("Folder = "):
            cur["folder"] = line[9:].strip()
        elif line.startswith("Size = "):
            try:
                cur["size"] = int(line[7:].strip())
            except ValueError:
                pass
        elif line.startswith("Mode = "):
            cur["mode"] = line[7:].strip()
        elif not line.strip():
            if cur.get("path") and cur.get("mode"):
                entries.append(cur)
            cur = {}
    if cur.get("path") and cur.get("mode"):
        entries.append(cur)
    return entries


def compare_one(sample, seven, tmp):
    scan = firmware.scan_firmware(str(sample))
    hits = [h for h in (scan.get("hits") or []) if h.get("kind") == "squashfs"]
    if not hits:
        print("  %s：未发现 SquashFS，跳过" % sample.name)
        return
    hit = hits[0]
    data = Path(sample).read_bytes()
    inner = tmp / (sample.stem + ".squashfs")
    inner.write_bytes(data[hit["offset"]:])
    res = firmware.extract_firmware(str(sample), hit["offset"], "squashfs")
    root = Path(res["path"])
    try:
        our = {}
        for p in root.rglob("*"):
            if p.is_file() and p.name not in ("_takeapart_meta.json", "_symlinks.json"):
                our[p.relative_to(root).as_posix()] = p.stat().st_size
        if not seven:
            print("  %s：%d 文件 / %d 字节（未提供 7z，跳过对比）"
                  % (sample.name, len(our), sum(our.values())))
            return
        ref = {}
        for e in ref_entries(seven, inner):
            if e.get("folder") == "+" or not e.get("mode", "").startswith("-"):
                continue
            ref[e["path"]] = e.get("size", 0)
        missing = sorted(set(our) - set(ref))
        extra = sorted(set(ref) - set(our))
        diff = sorted((k, our[k], ref[k]) for k in set(our) & set(ref) if our[k] != ref[k])
        if missing or extra or diff:
            raise AssertionError(
                "%s 与 7-Zip 不一致：missing=%s extra=%s size_diff=%s"
                % (sample.name, missing[:3], extra[:3], diff[:3]))
        print("  %s：%d 个普通文件，列表/大小与 7-Zip 完全一致" % (sample.name, len(our)))
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main():
    samples = [Path(x.strip().strip('"')) for x in
               os.environ.get("TAKEAPART_FW_SAMPLES", "").split(";") if x.strip()]
    samples = [p for p in samples if p.is_file()]
    if not samples:
        print("REAL FW COMPARE: SKIP - 设置 TAKEAPART_FW_SAMPLES 指向 1-3 个真实固件")
        return 0
    seven = find_7z()
    print("7-Zip:", seven or "未找到（只做解包，不对比）")
    tmp = Path(tempfile.mkdtemp(prefix="takeapart_fwcmp_"))
    try:
        for sample in samples:
            print("[样本]", sample)
            compare_one(sample, seven, tmp)
        print("REAL FW COMPARE: PASS")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
