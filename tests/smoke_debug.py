import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.gdb_engine import GdbSession
from takeapart import lifecycle

GDB = str(ROOT / "vendor" / "gdb" / "gdb.exe")
KEYGENME = ROOT / "samples" / "keygenme.exe"
SLEEPY = ROOT / "samples" / "sleepy.exe"

STATIC_MAIN = 0x1400017D8
STATIC_VERIFY = 0x140001760


def wait_stop(sess, timeout=20, baseline=None):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if baseline is not None:
            if sess.stop_seq > baseline and sess.stopped and not sess.running:
                return True
        elif sess.stopped and not sess.running:
            return True
        if sess.exited:
            return True
        time.sleep(0.1)
    return False


def wait_func(sess, name, timeout=25):
    t0 = time.time()
    last = -1
    while time.time() - t0 < timeout:
        if sess.exited:
            return "exited"
        if sess.stopped and sess.stop_seq != last:
            last = sess.stop_seq
            fr = (sess.stop_detail or {}).get("frame") or {}
            fn = fr.get("func") if isinstance(fr, dict) else ""
            if fn == name:
                return fn
        time.sleep(0.1)
    return None


def wait_exit(sess, timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if sess.exited:
            return True
        time.sleep(0.1)
    return False


def main():
    s = GdbSession()
    tmpdir = tempfile.mkdtemp(prefix="takeapart_dbg_")
    stdin_path = os.path.join(tmpdir, "keygenme_in.txt")
    with open(stdin_path, "w", newline="\n") as f:
        f.write("takeapart\n")
    dummy_in = os.path.join(tmpdir, "empty_in.txt")
    with open(dummy_in, "w") as f:
        f.write("")
    try:
        print("[1] start gdb")
        s.start(GDB)
        print("    ok, active:", s.active)

        print("[2] load", KEYGENME.name)
        s.load(str(KEYGENME), arch="x86-64")
        print("    loaded:", s.file_path)

        print("[3] run with stdin file (spawn-suspended + attach)")
        res = s.run(stop_at_main=True, stdin_file=stdin_path)
        print("    mode:", res.get("mode"), "pid:", res.get("pid"))
        assert res.get("mode") == "attach-stdin"
        tracked = lifecycle.tracked_process_snapshot()
        assert any(row.get("pid") == res.get("pid") and row.get("alive")
                   for row in tracked.get("rows", [])), \
            "stdin-attached inferior must remain lifecycle-tracked"
        hit = wait_func(s, "main")
        assert hit == "main", f"did not stop at main (got {hit})"
        snap = s.snapshot()
        print("    stopped at main, pc:", hex(snap["pc"]))
        print("    regs:", [(r["name"], r["value"]) for r in snap["regs"][:5]])
        print("    frames:", [(f["level"], f["func"], f["file"], f["line"]) for f in snap["frames"][:3]])
        print("    threads:", len(snap["threads"]), "modules:", len(snap["modules"]))
        print("    disasm@pc:", [d["text"] for d in snap["disasm"][:3]])
        print("    stack lines:", len(snap["stack"]))
        assert any("装载器初始断点" in l for l in s.console), "loader bp skip log missing"

        print("[4] step over x2")
        base = s.stop_seq
        s.step("over")
        assert wait_stop(s, 15, base), "no stop after step1"
        pc1 = s.snapshot(force=True)["pc"]
        base = s.stop_seq
        s.step("over")
        assert wait_stop(s, 15, base), "no stop after step2"
        pc2 = s.snapshot(force=True)["pc"]
        print("    pc:", hex(snap["pc"]), "->", hex(pc1), "->", hex(pc2))

        print("[5] evaluate &main (delta)")
        v = s.evaluate("&main")
        runtime_main = int(re.match(r"^0x[0-9a-fA-F]+", str(v)).group(0), 16)
        delta = runtime_main - STATIC_MAIN
        print("    &main =", v, "delta:", hex(delta))

        print("[6] break at verify (static+delta)")
        bk = s.break_insert(hex(STATIC_VERIFY + delta))
        print("    bkpt:", bk.get("number"), bk.get("addr"), bk.get("func"))

        print("[7] continue -> verify")
        base = s.stop_seq
        s.cont()
        assert wait_stop(s, 15, base), "no stop at verify"
        snap = s.snapshot(force=True)
        fn = snap["frames"][0]["func"] if snap["frames"] else "?"
        print("    reason:", snap["reason"], "pc:", hex(snap["pc"]), "func:", fn)
        assert fn == "verify", f"expected verify, got {fn}"
        # 数值断点停在函数首字节，DWARF 参数位置尚未生效；执行一条指令后再读 input
        base = s.stop_seq
        s.step("over")
        assert wait_stop(s, 10, base), "no stop after prologue step"
        snap = s.snapshot(force=True)
        arg = s.evaluate("(char*)input")
        print("    input =", arg)
        assert "takeapart" in str(arg), "stdin not consumed as expected"

        print("[7b] concurrent break + watch (MI commands serialized)")
        import threading
        out = {}

        def _do(name, fn):
            try:
                out[name] = ("ok", fn())
            except Exception as e:
                out[name] = ("err", str(e))

        t1 = threading.Thread(target=_do, args=("bp", lambda: s.break_insert("verify")))
        t2 = threading.Thread(target=_do, args=("watch", lambda: s.break_watch("*(int*)$rsp", "write")))
        t0 = time.time()
        t1.start()
        t2.start()
        t1.join(20)
        t2.join(20)
        summary = {k: (v[0], (v[1] or {}).get("number") if isinstance(v[1], dict) else v[1]) for k, v in out.items()}
        print("    results:", summary, "elapsed:", round(time.time() - t0, 2))
        assert len(out) == 2 and all(v[0] == "ok" for v in out.values()), out
        # 清掉新增的断点 / 观察点，避免影响后续 continue
        for v in out.values():
            num = v[1].get("number") if isinstance(v[1], dict) else None
            if num:
                try:
                    s.break_delete(int(num))
                except Exception:
                    pass

        print("[8] mem read/write")
        r = s.mem_read(hex(snap["sp"]), 32)
        print("    stack head:", r["lines"][0][:70])
        tgt = hex(snap["sp"] - 0x40)
        s.mem_write(tgt, "41424344")
        r2 = s.mem_read(tgt, 8)
        print("    after write:", r2["hex"])

        print("[9] break delete, run to exit")
        s.break_delete(int(bk["number"]))
        s.cont()
        ok = wait_exit(s, 20)
        print("    exited:", ok, "reason:", s.stop_reason, "exit-code:", s.stop_detail.get("exit-code"))
        out_lines = []
        for _ in range(40):
            out_lines = [l for l in s.console if l.startswith("[out]")]
            if any("OK: license accepted" in l for l in out_lines):
                break
            time.sleep(0.1)
        print("    console [out] lines:", out_lines[-3:])
        assert ok, "process did not exit"
        assert any("OK: license accepted" in l for l in out_lines), "stdout not captured"

        print("[10] interrupt (normal run path)")
        s.load(str(SLEEPY), arch="x86-64")
        s.run(stop_at_main=False)
        time.sleep(1.2)
        print("    running:", s.running)
        s.interrupt()
        snap = s.snapshot()
        print("    stopped:", snap["stopped"], "reason:", snap["reason"], "pc:", hex(snap["pc"] or 0))
        assert snap["stopped"], "interrupt did not stop target"

        print("[11] interrupt (attach/stdin path)")
        s.load(str(SLEEPY), arch="x86-64")
        res = s.run(stop_at_main=False, stdin_file=dummy_in)
        print("    mode:", res.get("mode"))
        time.sleep(1.2)
        print("    running:", s.running)
        s.interrupt()
        snap = s.snapshot()
        print("    stopped:", snap["stopped"], "reason:", snap["reason"], "pc:", hex(snap["pc"] or 0))
        assert snap["stopped"], "attach interrupt did not stop target"

        print("[12] console tail")
        print("    ", list(s.console)[-6:])
        print("DEBUG SMOKE: PASS")
    finally:
        try:
            s.stop_session()
        except Exception:
            pass
        shutil.rmtree(tmpdir, ignore_errors=True)
    # stdin 重定向的输出临时文件应在会话结束时被删掉
    left = [n for n in os.listdir(tempfile.gettempdir())
            if n.startswith(f"takeapart_out_{os.getpid()}_")]
    assert not left, f"stdin output temp files leaked: {left}"
    print("temp cleanup: no takeapart_out_* left for this pid")


if __name__ == "__main__":
    main()
