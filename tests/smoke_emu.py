"""qemu-user 接入冒烟：ELF 架构映射 + 安全错误路径（不需要本机安装 qemu）。"""

import socket
import struct
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from takeapart.emulator import EmulatorManager, detect, elf_info


def elf_bytes(machine, bits=32, endian=1):
    head = bytearray(64)
    head[:4] = b"\x7fELF"
    head[4] = 1 if bits == 32 else 2
    head[5] = endian
    struct.pack_into("<H" if endian == 1 else ">H", head, 18, machine)
    return bytes(head)


def free_port():
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


print("[1] ELF machine -> qemu/gdb arch mapping")
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    cases = [
        ("armle.elf", 40, 32, 1, "qemu-arm", "ARM", "arm"),
        ("armbe.elf", 40, 32, 2, "qemu-armeb", "ARM", "arm"),
        ("aarch64.elf", 183, 64, 1, "qemu-aarch64", "AArch64", "arm64"),
        ("mipsle.elf", 8, 32, 1, "qemu-mipsel", "MIPS", ""),
        ("mipsbe.elf", 8, 32, 2, "qemu-mips", "MIPS", ""),
        ("mips64le.elf", 8, 64, 1, "qemu-mips64el", "MIPS", ""),
        ("x86.elf", 3, 32, 1, "qemu-i386", "x86", "x86-32"),
        ("x64.elf", 62, 64, 1, "qemu-x86_64", "x86-64", "x86-64"),
        ("riscv64.elf", 243, 64, 1, "qemu-riscv64", "RISC-V", ""),
        ("ppc.elf", 20, 32, 2, "qemu-ppc", "PowerPC", ""),
        ("sh4le.elf", 42, 32, 1, "qemu-sh4", "SuperH", ""),
        ("sh4be.elf", 42, 32, 2, "qemu-sh4eb", "SuperH", ""),
    ]
    for name, machine, bits, endian, qemu, arch, gdb_arch in cases:
        p = td / name
        p.write_bytes(elf_bytes(machine, bits, endian))
        info = elf_info(str(p))
        assert qemu in info["qemu"], (name, info)
        assert info["arch"] == arch and info["bits"] == bits, (name, info)
        assert info["gdb_arch"] == gdb_arch, (name, info)
        print(f"    {name:<14} -> {qemu}")

    print("[2] non-ELF input rejected")
    txt = td / "notelf.bin"
    txt.write_bytes(b"MZ" + b"\x00" * 62)
    try:
        elf_info(str(txt))
    except RuntimeError as e:
        assert "不是 ELF" in str(e), e
        print("    PE/raw rejected:", str(e)[:50])
    else:
        raise AssertionError("non-ELF should be rejected")

    print("[3] detection + start safety (no qemu required)")
    det = detect()
    assert isinstance(det["qemu"], list) and "vendor_dir" in det and "gdb_multiarch" in det
    assert "gdb_installable" in det
    if not det["qemu"]:
        assert "可选" in det["hint"] and "qemu" in det["hint"], det["hint"]
    print("    detected qemu:", [q["name"] for q in det["qemu"]] or "none",
          "| gdb-multiarch:", det["gdb_multiarch"] or "not installed")

    mgr = EmulatorManager()
    st = mgr.status()
    assert st["running"] is False and st["detected"]["count"] >= 0
    assert mgr.stop()["stopped"] is False
    print("    idle status ok; stop on idle is a no-op")

    good = td / "good.elf"
    good.write_bytes(elf_bytes(40, 32, 1))
    bad_qemu = td / "notepad.exe"
    bad_qemu.write_bytes(b"MZ")
    try:
        mgr.start(str(good), qemu=str(bad_qemu))
    except RuntimeError as e:
        assert "qemu-" in str(e), e
        print("    arbitrary exe rejected:", str(e)[:50])
    else:
        raise AssertionError("non-qemu executable should be rejected")

    try:
        mgr.start(str(good), port=80)
    except RuntimeError as e:
        assert "端口" in str(e), e
        print("    privileged port rejected:", str(e)[:50])
    else:
        raise AssertionError("port 80 should be rejected")

    port = free_port()
    try:
        mgr.start(str(good), port=port, sysroot=str(td / "missing"))
    except RuntimeError as e:
        assert "根目录" in str(e), e
        print("    missing sysroot rejected:", str(e)[:50])
    else:
        raise AssertionError("missing sysroot should be rejected")

    try:
        st = mgr.start(str(good), port=port, qemu="")
    except RuntimeError as e:
        msg = str(e)
        # 没有 qemu：提示 qemu/vendor 目录；装有 qemu 但假 ELF 跑不起来：提示模拟器已退出
        assert "qemu" in msg.lower() or "模拟器" in msg, e
        print("    no usable qemu gives actionable hint:", msg.splitlines()[0][:70])
    else:
        assert st["running"] is True
        print("    qemu installed locally: launch stage reached")
        mgr.stop()

print("[4] gdb-multiarch installer metadata")
from takeapart import emu_install

st = emu_install.status()
assert {"running", "done", "error", "message"}.issubset(st.keys()), st
pkgs = emu_install.PACKAGES
assert any(p["filename"].startswith("mingw-w64-x86_64-gdb-multiarch-") for p in pkgs), pkgs
for p in pkgs:
    assert len(p["sha256"]) == 64 and all(c in "0123456789abcdef" for c in p["sha256"]), p
    assert p["files"] and all(f.startswith("mingw64/bin/") for f in p["files"]), p
files = [f for p in pkgs for f in p["files"]]
assert "mingw64/bin/gdb-multiarch.exe" in files and len(files) == len(set(files))
assert len(emu_install.ZSTD_WHEEL["sha256"]) == 64
print("    packages:", len(pkgs), "| files:", len(files),
      "| installed:", bool(emu_install.installed_path()))

print("EMULATOR SMOKE: PASS")
