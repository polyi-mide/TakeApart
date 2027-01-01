"""Firmware mode smoke test: bundled Ghidra + scanner, no external installs."""

import gzip
import io
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
# Embeddable Python ignores PYTHONPATH and does not add the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from smoke_rootfs import build_tiny_squashfs

_vendor_py = ROOT / "vendor" / "python" / "python.exe"
PY = _vendor_py if _vendor_py.exists() else Path(sys.executable)
SAMPLE = ROOT / "samples" / "keygenme.exe"
TOKEN = secrets.token_urlsafe(24)
BASE = ""


def serve(port_file):
    import uvicorn
    from takeapart import lifecycle

    lifecycle.install_job_object()
    # Keep the OS-assigned socket bound until Uvicorn takes it over.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        pending = port_file.with_suffix(".tmp")
        pending.write_text(str(port), encoding="ascii")
        pending.replace(port_file)
        config = uvicorn.Config("takeapart.server:app", host="127.0.0.1", port=port,
                                log_level="warning", timeout_graceful_shutdown=6)
        uvicorn.Server(config).run(sockets=[sock])


def req(method, path, body=None, timeout=240):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("X-TakeApart-Token", TOKEN)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_health(srv, port_file):
    global BASE
    for _ in range(80):
        if srv.poll() is not None:
            raise RuntimeError(f"firmware server exited with code {srv.returncode}")
        try:
            port = int(port_file.read_text(encoding="ascii"))
            BASE = f"http://127.0.0.1:{port}"
            return req("GET", "/api/health", timeout=3)
        except OSError:
            time.sleep(0.4)
    raise RuntimeError("server did not start")


def wait_job():
    for _ in range(900):
        st = req("GET", "/api/static/status")
        job = st["job"]
        if job["state"] != "running":
            if job["state"] != "done":
                raise RuntimeError("open failed: " + str(job.get("error")))
            return job["meta"]
        time.sleep(0.4)
    raise TimeoutError("open timeout")


def has_char_A(text):
    """反编译结果里出现常量 'A'（0x41 / 65 / 'A' 三种写法均可）。"""
    low = (text or "").lower()
    return "'a'" in low or "0x41" in low or "65" in low


def expect_status(status, method, path, body=None):
    try:
        req(method, path, body, timeout=10)
    except urllib.error.HTTPError as exc:
        with exc:
            detail = exc.read()
            assert exc.code == status, (path, exc.code, detail)
    else:
        raise AssertionError(path)


def boundary_checks(tmp):
    for name in ("functions disasm lookup pseudo xrefs strings imports entries segments "
                 "hex search names decompile").split():
        expect_status(404, "GET", f"/api/static/{name}?ea=4096&name=test&pattern=abcd")
    expect_status(404, "POST", "/api/static/rename", {"ea": 4096, "name": "test"})
    expect_status(404, "POST", "/api/static/comment", {"ea": 4096, "text": "test"})
    for value, status in [("", 400), ('"  "', 400), ("bad\npath", 400), ("x"*4097, 400),
                          (str(tmp/"absent"), 404), (str(SAMPLE), 400)]:
        expect_status(status, "POST", "/api/fw/health", {"path": value})
        for a, b in [(value, str(tmp)), (str(tmp), value)]:
            expect_status(status, "POST", "/api/fw/diff", {"path_a": a, "path_b": b})
    for kind in ("../../evil", "squshfs"):
        expect_status(400, "POST", "/api/fw/extract", {"path": str(SAMPLE), "offset": 0, "kind": kind})
    from urllib.parse import urlencode
    expect_status(400, "GET", "/api/model/hex?" + urlencode(dict(path=str(SAMPLE), offset=-5)))
    for size in (-10, 0, 65537):
        expect_status(400, "GET", "/api/model/hex?" + urlencode(dict(path=str(SAMPLE), size=size)))
    header = req("POST", "/api/static/native-header", {"path": str(SAMPLE)})
    assert header["format"] == "PE" and header["valid"] and header["bits"] in (32, 64)
    for action in ("edit", "patch"):
        body = {"path": str(SAMPLE), "out_path": str(ROOT / (tmp.name + ".out"))}
        expect_status(400, "POST", "/api/model/" + action, body)
    req("POST", "/api/fw/scan", {"path": str(SAMPLE)})


def static_checks(tmp):
    """依赖内置 Ghidra 的多架构反编译检查；CI 环境没有 vendor/ghidra 时跳过。"""
    if not (ROOT / "vendor" / "ghidra").exists():
        print("skip Ghidra-dependent decompile checks (vendor/ghidra missing)")
        return
    # ARMv7（A 系列）：A32 代码 + 显式入口，直接反编译
    raw = tmp / "takeapart_fw_arm.bin"
    blob = bytearray(0x200)
    # int verify(char *p) { return *p != 'A'; }
    blob[0x100:0x100 + 28] = bytes.fromhex(
        "10402de90040a0e10010d4e5410051e30000a0030100a0131080bde8")
    raw.write_bytes(bytes(blob))

    body = {"path": str(raw), "proc": "ARM:ARMv7", "base": "0x08000000", "entry": "0x08000100"}
    req("POST", "/api/static/open", body)
    expect_status(409, "POST", "/api/static/open", body)
    meta = wait_job()
    print("arm meta:", meta["proc"], meta["bits"], hex(meta["base"]), "entry", hex(meta["entry"]))
    assert meta["proc"] == "ARM" and meta["bits"] == 32
    assert meta["base"] == 0x08000000 and meta["entry"] == 0x08000100
    dec = req("GET", f"/api/static/decompile?ea={0x08000100}")
    assert has_char_A(dec["text"]), dec["text"][:300]
    print("arm decompile:", dec["text"].strip().splitlines()[0])

    # Cortex-M：向量表自动取复位向量（Thumb）
    mcu = tmp / "takeapart_fw_mcu.bin"
    mblob = bytearray(0x400)
    mblob[0:4] = (0x20001000).to_bytes(4, "little")
    mblob[4:8] = (0x08000101).to_bytes(4, "little")  # Thumb 地址（bit0=1）
    mblob[0x100:0x112] = bytes.fromhex(
        "10b504462178412901d1002000e0012010bd")
    mcu.write_bytes(bytes(mblob))
    mm = wait_job_after({"path": str(mcu), "proc": "ARM:ARMv7-M", "base": "0x08000000"})
    assert mm["entry"] == 0x08000100, hex(mm["entry"])  # 向量表 PC & ~1
    dt = req("GET", f"/api/static/decompile?ea={0x08000100}")
    assert has_char_A(dt["text"]), dt["text"][:300]
    print("cortex-m decompile:", dt["text"].strip().splitlines()[0])

    # 裸 MIPS32（小端/大端）：worker 会自动套 ELF 头，按 32 位加载并反编译
    mips_words = [0x27BDFFF8, 0xAFBF0004, 0x90820000, 0x38420041,
                  0x2C420001, 0x8FBF0004, 0x03E00008, 0x27BD0008]
    for label, proc, base, endian in [
            ("mipsle", "mipsl", 0x80000000, "<"),
            ("mipsbe", "mipsb", 0x80000000, ">")]:
        p = tmp / f"takeapart_fw_{label}.bin"
        p.write_bytes(b"".join(struct.pack(endian + "I", w) for w in mips_words))
        m = wait_job_after({"path": str(p), "proc": proc,
                            "base": hex(base), "entry": hex(base)})
        print(f"{label} meta:", m["proc"], m["bits"], hex(m["base"]))
        assert m["proc"] == proc and m["bits"] == 32, m
        assert m["base"] == base and m["entry"] == base, m
        d = req("GET", f"/api/static/decompile?ea={base}")
        assert has_char_A(d["text"]), d["text"][:300]
        print(f"{label} decompile:", d["text"].strip().splitlines()[0])

    # 裸 ARM64：原生 binary loader + ARMv8-A
    p64 = tmp / "takeapart_fw_arm64.bin"
    p64.write_bytes(b"\x00" * 0x100 + struct.pack("<II", 0x52800820, 0xD65F03C0))
    m64 = wait_job_after({"path": str(p64), "proc": "ARM:ARMv8-A", "entry": "0x100"})
    print("arm64 meta:", m64["proc"], m64["bits"])
    assert m64["proc"] == "ARM" and m64["bits"] == 64, m64
    d64 = req("GET", f"/api/static/decompile?ea={0x100}")
    assert has_char_A(d64["text"]), d64["text"][:300]

    # 裸 PPC32 大端：ELF 垫片 + hexppc
    ppc = tmp / "takeapart_fw_ppc.bin"
    ppc.write_bytes(b"".join(struct.pack(">I", w) for w in [0x38600041, 0x4E800020]))
    mp = wait_job_after({"path": str(ppc), "proc": "ppc",
                         "base": "0x400000", "entry": "0x400000"})
    print("ppc meta:", mp["proc"], mp["bits"], hex(mp["base"]))
    assert mp["proc"] == "PPC" and mp["bits"] == 32, mp
    dp = req("GET", f"/api/static/decompile?ea={0x400000}")
    assert has_char_A(dp["text"]), dp["text"][:300]


def main():
    if not PY.exists():
        raise SystemExit(f"missing python: {PY}")
    with tempfile.TemporaryDirectory(prefix="takeapart_fw_") as directory:
        run_checks(Path(directory).resolve())


def run_checks(tmp):
    # A per-process token avoids reading or overwriting another test's session.token.
    tmp = Path(tmp).resolve()
    data_root = (tmp / "state").resolve()
    env = dict(os.environ, TAKEAPART_TEST="0", TAKEAPART_TOKEN=TOKEN,
               TAKEAPART_DATA_DIR=str(data_root))
    port_file = tmp / "server.port"
    srv = subprocess.Popen([str(PY), str(Path(__file__).resolve()), "--serve", str(port_file)],
                           cwd=str(ROOT), env=env)
    try:
        health = wait_health(srv, port_file)
        print("firmware server:", BASE, flush=True)
        if (ROOT / "vendor" / "gdb").exists():
            assert str(ROOT) in health["gdb"], health["gdb"]
        print("bundled gdb:", health["gdb"])

        boundary_checks(tmp)
        static_checks(tmp)

        # Extraction targets are derived from the input stem under the isolated state root.
        pkg = tmp / f"{tmp.name}_pkg.bin"
        payload = SAMPLE.read_bytes()
        pkg.write_bytes(b"\x00" * 0x100 + gzip.compress(payload) + b"\x00" * 0x80 + build_tiny_squashfs())

        # Expected file errors must never be reported as server failures.
        for route, path, params, status in [
                ("fw/scan", tmp, {}, 400),
                ("fw/scan", tmp/"missing", {}, 404),
                ("fw/scan", "", {}, 400),
                ("hw/open", tmp/"missing", {}, 404),
                ("hw/open", pkg, {}, 400),
                ("fw/extract", pkg, dict(offset=-1, size=16, kind="raw"), 422),
                ("fw/extract", pkg, dict(offset=0, kind="ubi"), 400),
                ("fw/extract", pkg, dict(offset=pkg.stat().st_size), 400),
                ("fw/uimage", pkg, {}, 400),
                ("fw/dtb", pkg, {}, 400)]:
            try:
                req("POST", "/api/"+route, dict(path=str(path), **params))
            except urllib.error.HTTPError as exc:
                with exc:
                    detail = exc.read()
                    assert exc.code == status, (route, exc.code, detail)
            else:
                raise AssertionError(route)
        assert not list((data_root/"fw").glob("*"))
        scan = req("POST", "/api/fw/scan", {"path": str(pkg)})
        kinds = {h["kind"] for h in scan["hits"]}
        print("scan hits:", [(hex(h["offset"]), h["kind"]) for h in scan["hits"]])
        assert {"gzip", "squashfs"} <= kinds

        gz = next(h for h in scan["hits"] if h["kind"] == "gzip")
        assert gz["offset"] == 0x100
        ex = req("POST", "/api/fw/extract", {"path": str(pkg), "offset": gz["offset"], "kind": "gzip"})
        extracted = Path(ex["path"]).resolve()
        assert extracted.parent == data_root / "fw" and extracted.name.startswith(pkg.stem + "_")
        assert extracted.read_bytes() == payload
        extracted.unlink()
        print("extract:", ex["path"], ex["size"])

        # 深度扫描：内置 binwalk 2.4.3 魔数库 + tar/zip/cpio 安全解包
        tbuf = io.BytesIO()
        with tarfile.open(fileobj=tbuf, mode="w") as tf:
            for name, data in [("bin/sh", b"#!/bin/sh\n"), ("../evil.txt", b"evil"), ("/abs.txt", b"abs")]:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("bin/sh", b"#!/bin/sh\n")
            zf.writestr("../evil.txt", b"evil")
            zf.writestr("/abs.txt", b"abs")

        def cpio_entry(name, data, mode=0o100644):
            namesize = len(name) + 1
            hdr = b"070701" + b"".join(
                b"%08X" % v for v in (0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, namesize, 0))
            out = hdr + name.encode() + b"\0"
            out += b"\0" * ((-len(out)) % 4) + data
            return out + b"\0" * ((-len(out)) % 4)

        cbuf = (cpio_entry("bin/sh", b"#!/bin/sh\n", 0o100755)
                + cpio_entry("../evil.txt", b"evil") + cpio_entry("/abs.txt", b"abs")
                + cpio_entry("TRAILER!!!", b""))
        mixed = tmp / f"{tmp.name}_containers.bin"
        mixed.write_bytes(b"\0" * 0x100 + tbuf.getvalue() + b"\0" * 0x40
                          + zbuf.getvalue() + b"\0" * 0x40 + cbuf)

        deep = req("POST", "/api/fw/deep", {"path": str(mixed)})
        print("deep:", deep["engine"], deep["signatures"], "signatures",
              [(hex(h["offset"]), h["kind"]) for h in deep["hits"]])
        assert deep["signatures"] == 470, deep["signatures"]
        assert "binwalk" in deep["engine"]
        assert deep["scanned_bytes"] == mixed.stat().st_size
        kinds = {h["kind"] for h in deep["hits"]}
        assert {"tar", "zip", "cpio"} <= kinds, kinds
        for kind in ("tar", "zip", "cpio"):
            hits = [h for h in deep["hits"] if h["kind"] == kind]
            assert len(hits) == 1, (kind, hits)  # 同类型容器头只保留第一个
            h = hits[0]
            ux = req("POST", "/api/fw/extract",
                     {"path": str(mixed), "offset": h["offset"], "kind": kind, "size": h["size"]})
            assert ux["dir"] and ux["files"] == 3, ux
            root = Path(ux["path"]).resolve()
            assert root.parent == data_root / "fw" and root.name.startswith(mixed.stem + "_")
            names = set()
            for q in root.rglob("*"):
                if q.is_file():
                    assert root in q.resolve().parents, q
                    names.add(q.relative_to(root).as_posix())
            assert {"evil.txt", "abs.txt", "bin/sh"} <= names, names
            assert (root / "bin" / "sh").read_bytes() == b"#!/bin/sh\n"
            shutil.rmtree(root)
            print("unpack:", kind, ux["files"], "files ->", ux["path"])

        deep2 = req("POST", "/api/fw/deep", {"path": str(mixed)})
        assert deep2["cached"] is True, deep2.get("cached")
        print("deep cache: hit")

        fast = req("POST", "/api/fw/scan", {"path": str(mixed)})
        counts = {}
        for h in fast["hits"]:
            counts[h["kind"]] = counts.get(h["kind"], 0) + 1
        for kind in ("tar", "zip", "cpio"):
            assert counts.get(kind) == 1, (kind, counts)
        print("fast container dedupe:", {k: counts[k] for k in ("tar", "zip", "cpio")})

        # 弱特征不应挤掉后面的强特征：1 MB 的假 JFFS2 魔数 + 真 ZIP
        noise = tmp / "takeapart_fw_noise.bin"
        cell = b"\x85\x19\x00\x00\x00\x00\x00\x00" + b"\x00" * 8
        noise.write_bytes(cell * 65536 + zbuf.getvalue())
        fast = req("POST", "/api/fw/scan", {"path": str(noise)})
        assert not any(h["kind"] == "jffs2" for h in fast["hits"]), fast["hits"][:5]
        assert any(h["kind"] == "zip" for h in fast["hits"]), fast["hits"][:5]
        print("fast weak-signature guard: zip survives JFFS2-like noise")

        # 固件体检：对合成根文件系统目录跑 /api/fw/health
        troot = Path(tempfile.mkdtemp(prefix="takeapart_fw_rootfs_"))
        try:
            (troot / "etc" / "init.d").mkdir(parents=True)
            (troot / "bin").mkdir()
            (troot / "etc" / "shadow").write_text("root::0:0:99999:7:::\n", encoding="utf-8")
            (troot / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8")
            (troot / "etc" / "init.d" / "rcS").write_text(
                "#!/bin/sh\ntelnetd -l /bin/sh -p 23\nPASSWORD=\"TopSecret123\"\n", encoding="utf-8")
            (troot / "bin" / "busybox").write_bytes(
                b"BusyBox v1.31.1 (2020-01-01)\x00OpenSSL 1.1.1k\x00")
            hl = req("POST", "/api/fw/health", {"path": str(troot)})
            titles = " | ".join(f["title"] for f in hl["findings"])
            assert hl["summary"]["high"] >= 3, hl["summary"]
            assert "1.31.1" in hl["versions"]["busybox"], hl["versions"]
            assert "1.1.1k" in hl["versions"]["openssl"], hl["versions"]
            assert "telnetd" in titles, titles
            assert "固件解包体检报告" in hl["text"] and "BusyBox: 1.31.1" in hl["text"]
            assert hl["reveal"] is False and hl["credentials"] >= 1 and hl["credentials_masked"] is True, hl["credentials"]
            hjson = json.dumps(hl, ensure_ascii=False)
            assert "TopSecret123" not in hjson and "To******23" in hjson, hjson[:500]
            assert "TopSecret123" not in hl["text"] and "已打码" in hl["text"]
            print("fw health:", hl["summary"], "| masked creds:", hl["credentials"], "|",
                  [f["title"] for f in hl["findings"]][:3])
            hr = req("POST", "/api/fw/health", {"path": str(troot), "reveal": True})
            rjson = json.dumps(hr, ensure_ascii=False)
            assert hr["reveal"] is True and hr["credentials_masked"] is False and "TopSecret123" in rjson, rjson[:500]
            assert "TopSecret123" in hr["text"] and "已打码" not in hr["text"]
            print("fw health reveal: plaintext exposed on demand only")
        finally:
            shutil.rmtree(troot, ignore_errors=True)

        # 文件数上限：达到 MAX_FILES 后整棵树停止遍历（不应继续钻子目录）
        from takeapart import fwhealth
        lroot = Path(tempfile.mkdtemp(prefix="takeapart_fw_limit_"))
        try:
            for i in range(8):
                d = lroot / f"d{i}" / "sub"
                d.mkdir(parents=True)
                for j in range(3):
                    (d / f"f{j}.txt").write_text("x", encoding="utf-8")
            orig_max, orig_walk = fwhealth.MAX_FILES, os.walk
            walked = []

            def counting_walk(*a, **kw):
                for item in orig_walk(*a, **kw):
                    walked.append(item[0])
                    yield item

            fwhealth.MAX_FILES = 2
            os.walk = counting_walk
            try:
                lr = fwhealth.analyze_rootfs(str(lroot))
            finally:
                fwhealth.MAX_FILES = orig_max
                os.walk = orig_walk
            assert lr["truncated"] is True and lr["files"] == 2, (lr.get("truncated"), lr.get("files"))
            # 根 + d0 + d0/sub + 最多再多 yield 一个目录；绝不应遍历完整棵树（1 + 8*2 = 17 个目录）
            assert len(walked) <= 4, walked
            print("fw health walk limit: MAX_FILES=2 stopped after", len(walked), "dir(s) of 17")
        finally:
            shutil.rmtree(lroot, ignore_errors=True)

        # 固件版本对比：/api/fw/diff（新增/修改/SUID 变化）
        droot = Path(tempfile.mkdtemp(prefix="takeapart_fw_diff_"))
        try:
            da, db = droot / "a", droot / "b"
            (da / "etc").mkdir(parents=True)
            (db / "etc").mkdir(parents=True)
            (db / "usr" / "bin").mkdir(parents=True)
            (da / "etc" / "passwd").write_text("root:x:0:0\n", encoding="utf-8")
            (db / "etc" / "passwd").write_text("root:x:0:0\n", encoding="utf-8")
            (da / "etc" / "shadow").write_text("root::0:0\n", encoding="utf-8")
            (db / "etc" / "shadow").write_text("root:$1$abcd$efgh:0:0\n", encoding="utf-8")
            (db / "usr" / "bin" / "dropbear").write_bytes(b"\x7fELF")
            (da / "_takeapart_meta.json").write_text(
                json.dumps({"format": 1, "files": {"etc/shadow": {"mode": 0o644}}}), encoding="utf-8")
            (db / "_takeapart_meta.json").write_text(
                json.dumps({"format": 1, "files": {"etc/shadow": {"mode": 0o4755}}}), encoding="utf-8")
            dr = req("POST", "/api/fw/diff", {"path_a": str(da), "path_b": str(db)})
            assert dr["summary"]["changed"] == 1 and dr["summary"]["suid_changed"] == 1, dr["summary"]
            assert dr["summary"]["added"] >= 1 and "dropbear" in dr["text"], dr["text"][:400]
            assert "SUID/SGID" in dr["text"], dr["text"][:400]
            print("fw diff:", dr["summary"])
        finally:
            shutil.rmtree(droot, ignore_errors=True)

        print("FIRMWARE SMOKE: PASS")
    finally:
        try:
            if BASE:
                req("POST", "/api/static/close", timeout=15)
        except Exception:
            pass
        srv.terminate()
        try:
            srv.wait(timeout=10)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait()


def wait_job_after(body):
    req("POST", "/api/static/open", body)
    return wait_job()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--serve"]:
        serve(Path(sys.argv[2]))
    else:
        main()
