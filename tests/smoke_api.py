import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8721"
ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "tests" / "_work"
SAMPLE = ROOT / "samples" / "keygenme.exe"
SLEEPY = ROOT / "samples" / "sleepy.exe"
TOKEN_FILE = ROOT / "data" / "session.token"


def _token():
    try:
        return TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def req(method, path, body=None, timeout=180):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("X-TakeApart-Token", _token())
    if data is not None:
        r.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_job(timeout=120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        st = req("GET", "/api/static/status")
        state = st["job"]["state"]
        if state in ("done", "error"):
            return st
        time.sleep(1)
    raise TimeoutError("static job timeout")


def wait_dbg(pred, timeout=25):
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = req("GET", "/api/debug/state")
        if pred(s):
            return s
        time.sleep(0.25)
    raise TimeoutError("debug state timeout")


def run_all():
    print("[1] health")
    h = req("GET", "/api/health")
    assert h["ok"] and h["gdb"], h
    print("    gdb:", h["gdb"])

    print("[2] static open", SAMPLE.name)
    req("POST", "/api/static/open", {"path": str(SAMPLE)})
    st = wait_job()
    assert st["job"]["state"] == "done", st
    meta = st["meta"]
    print("    ready in", round(st["job"].get("elapsed", 0), 1), "s; base:", hex(meta["base"]), "bits:", meta["bits"])

    print("[3] functions / lookup / disasm / decompile")
    fns = req("GET", "/api/static/functions")["functions"]
    names = {f["name"]: f["ea"] for f in fns}
    assert "main" in names and "verify" in names, list(names)[:10]
    verify_ea, main_ea = names["verify"], names["main"]
    print("    functions:", len(fns), "verify:", hex(verify_ea), "main:", hex(main_ea))
    lk = req("GET", "/api/static/lookup?name=verify")
    assert lk["ea"] == verify_ea
    dis = req("GET", f"/api/static/disasm?ea={verify_ea}&max=12")["lines"]
    print("    disasm:", [d["text"] for d in dis[:3]])
    dec = req("GET", f"/api/static/decompile?ea={verify_ea}")
    assert "verify" in dec["text"] and "KEY" in dec["text"].upper() or "0x20" in dec["text"]
    print("    decompile lines:", len(dec["text"].splitlines()))
    ps = req("GET", f"/api/static/pseudo?ea={verify_ea}")
    assert ps["is_func"] and re.search(r'\b(?:int|void) verify\(', ps["text"]), ps["text"][:200]
    assert "goto loc_" in ps["text"] and ("if (" in ps["text"]), ps["text"][:400]
    print("    pseudo-C lines:", len(ps["text"].splitlines()))
    sn = req("GET", f"/api/static/pseudo?ea={verify_ea + 0x27}&any=1&max=30")
    assert "片段" in sn["text"] and not sn["is_func"], sn["text"][:200]
    print("    pseudo-C snippet ok:", len(sn["text"].splitlines()), "lines")
    ec = req("POST", "/api/static/export_c?max=400", timeout=600)
    cpath = Path(ec["path"])
    assert cpath.is_file() and ec["count"] >= 2 and ec["decompiler"], ec
    ctext = cpath.read_text(encoding="utf-8")
    assert "verify" in ctext and "[Ghidra]" in ctext, ctext[:400]
    print("    export C:", ec["count"], "funcs,", ec["size"], "bytes, fallback:", ec["fallback"])
    os.remove(cpath)

    print("[4] xrefs / strings / imports / entries / segments / hex / search")
    xr = req("GET", f"/api/static/xrefs?ea={verify_ea}&dir=to")["items"]
    print("    xrefs to verify:", len(xr))
    strs = req("GET", "/api/static/strings?min_len=4")["strings"]
    assert any("license" in s["text"] for s in strs), [s["text"] for s in strs][:10]
    imps = req("GET", "/api/static/imports")["imports"]
    print("    strings:", len(strs), "imports:", len(imps))
    ents = req("GET", "/api/static/entries")["entries"]
    segs = req("GET", "/api/static/segments")["segments"]
    print("    entries:", len(ents), "segments:", [s.get("name") for s in segs])
    hx = req("GET", f"/api/static/hex?ea={main_ea}&size=64")
    print("    hex lines:", len(hx["lines"]))
    sr = req("GET", "/api/static/search?pattern=" + urllib.parse.quote("54 41 4b 45 41 50 41 52 54"))["results"]
    assert sr, "search KEY bytes returned nothing"
    print("    search hits:", len(sr))

    print("[5] rename / comment / names / relations / patch / export / save")
    req("POST", "/api/static/rename", {"ea": verify_ea, "name": "verify_key_xor"})
    req("POST", "/api/static/comment", {"ea": verify_ea, "text": "takeapart smoke comment"})
    lk2 = req("GET", "/api/static/lookup?name=verify_key_xor")
    assert lk2["ea"] == verify_ea
    nm = req("GET", "/api/static/names?max=60000")["names"]
    assert len(nm) > 50 and any(n["name"] == "verify_key_xor" for n in nm), len(nm)
    print("    names:", len(nm))
    rel = req("GET", f"/api/static/rel?ea={verify_ea}")
    assert any(c["name"] == "main" for c in rel["callers"]), rel["callers"][:5]
    print("    callers:", [c["name"] for c in rel["callers"]], "callees:", [c["name"] for c in rel["callees"]][:5])
    raw = req("GET", f"/api/static/hex?ea={verify_ea}&size=8")["hex"]
    pr = req("POST", "/api/static/patch", {"ea": verify_ea, "bytes": raw, "file": True})
    assert pr["size"] == 8 and os.path.exists(pr["file"]), pr
    with open(pr["file"], "rb") as f:
        f.seek(pr["offset"])
        assert f.read(8).hex() == raw, "patched file content mismatch"
    os.remove(pr["file"])
    print("    patch ok, file offset:", hex(pr["offset"]))
    ex = req("POST", "/api/export", {"name": "smoke_export.txt", "text": "takeapart export ok\n"})
    assert os.path.exists(ex["path"])
    os.remove(ex["path"])
    print("    export:", ex["size"], "bytes")
    # Static databases are intentionally confined to data/db by the API.
    save_path = str(ROOT / "data" / "db" / "smoke_keygenme.gzf")
    sv = req("POST", "/api/static/save", {"path": save_path})
    assert os.path.exists(save_path)
    print("    saved:", save_path, os.path.getsize(save_path), "bytes")

    print("[6] debug load / run with stdin")
    stdin_path = str(WORK / "api_in.txt")
    with open(stdin_path, "w", newline="\n") as f:
        f.write("takeapart\n")
    req("POST", "/api/debug/load", {"path": str(SAMPLE)})
    rr = req("POST", "/api/debug/run", {"stdin": stdin_path})
    print("    run mode:", rr.get("mode"))
    assert rr.get("mode") == "attach-stdin"
    s = wait_dbg(lambda x: x.get("stopped") and ((x.get("frames") or [{}])[0].get("func") == "main"))
    print("    stopped at main, pc:", s["pc"], "delta:", hex(s["delta"]) if s.get("delta") else None)
    assert s.get("delta") is not None, "server did not compute static/runtime delta"

    print("[7] break by delta, continue, eval")
    target = verify_ea + s["delta"]
    bp = req("POST", "/api/debug/break", {"spec": hex(target)})
    print("    bkpt:", bp["number"], bp["addr"], bp["func"])
    seq0 = s["stop_seq"]
    req("POST", "/api/debug/continue")
    s = wait_dbg(lambda x: x.get("stopped") and x.get("stop_seq", 0) != seq0)
    print("    stop reason:", s["reason"], "func:", (s.get("frames") or [{}])[0].get("func"))
    assert (s.get("frames") or [{}])[0].get("func") == "verify"
    req("POST", "/api/debug/step/over")
    time.sleep(0.6)
    val = req("POST", "/api/debug/eval", {"expr": "(char*)input"})
    print("    input =", val["value"])
    assert "takeapart" in str(val["value"])

    print("[7b] breakpoint condition / ignore / enable, watch, thread / frame, disasm-at")
    req("POST", "/api/debug/break/condition", {"number": bp["number"], "cond": "input != 0"})
    req("POST", "/api/debug/break/ignore", {"number": bp["number"], "count": 2})
    req("POST", "/api/debug/break/enable", {"number": bp["number"], "enabled": False})
    req("POST", "/api/debug/break/enable", {"number": bp["number"], "enabled": True})
    s = req("GET", "/api/debug/state?force=1")
    b = next(x for x in s["breakpoints"] if str(x["number"]) == str(bp["number"]))
    assert b["cond"] == "input != 0" and str(b["ignore"]) == "2" and b["enabled"], b
    print("    breakpoint cond/ignore/enable ok")
    wp = req("POST", "/api/debug/watch", {"expr": "*(int*)$rsp", "kind": "write"})
    s = req("GET", "/api/debug/state?force=1")
    w = next((x for x in s["breakpoints"] if str(x["number"]) == str(wp["number"])), None)
    assert w and w.get("kind") == "watch", w
    req("DELETE", f"/api/debug/break/{wp['number']}")
    print("    watchpoint:", wp["number"], wp["addr"])
    tid = (s.get("threads") or [{}])[0].get("id")
    if tid:
        req("POST", "/api/debug/thread", {"id": tid})
    req("POST", "/api/debug/frame", {"level": 0})
    dd = req("POST", "/api/debug/disasm", {"addr": hex(s["pc"]), "count": 16})
    assert dd["lines"], dd
    print("    thread:", tid, "frame select ok, mem disasm:", len(dd["lines"]), "insns")

    print("[8] mem read/write, break delete, run to exit")
    mr = req("POST", "/api/debug/mem/read", {"addr": hex(s["sp"]), "len": 32})
    print("    stack head:", mr["lines"][0][:60])
    req("POST", "/api/debug/mem/write", {"addr": hex(s["sp"] - 0x40), "data": "41424344"})
    mr2 = req("POST", "/api/debug/mem/read", {"addr": hex(s["sp"] - 0x40), "len": 8})
    print("    after write:", mr2["hex"])
    req("DELETE", f"/api/debug/break/{bp['number']}")
    req("POST", "/api/debug/continue")
    s = wait_dbg(lambda x: x.get("exited"), timeout=30)
    print("    exited:", s["exited"], "reason:", s["reason"])
    # stdout 由转发线程在退出事件之后落进控制台，这里轮询等它出现
    t0 = time.time()
    cons = "\n".join(s.get("console") or [])
    while "OK: license accepted" not in cons and time.time() - t0 < 8:
        time.sleep(0.15)
        st = req("GET", "/api/debug/state")
        cons = "\n".join(st.get("console") or [])
    assert "OK: license accepted" in cons, "stdout tail missing"

    print("[9] interrupt via API")
    req("POST", "/api/debug/load", {"path": str(SLEEPY)})
    req("POST", "/api/debug/run", {"args": ""})
    time.sleep(1.0)
    req("POST", "/api/debug/interrupt")
    s = wait_dbg(lambda x: x.get("stopped") and not x.get("running"))
    print("    paused at:", s["pc"], "reason:", s["reason"])
    req("POST", "/api/debug/stop")

    print("[9b] attach to running process")
    req("POST", "/api/debug/load", {"path": str(SLEEPY)})
    ext = subprocess.Popen([str(SLEEPY)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.8)
        plist = req("GET", "/api/proc/list")["processes"]
        assert any(p["pid"] == ext.pid for p in plist), "pid not listed"
        req("POST", "/api/debug/attach", {"pid": ext.pid})
        s = wait_dbg(lambda x: x.get("stopped") and not x.get("running"), timeout=20)
        print("    attached pid:", ext.pid, "reason:", s.get("reason"), "pc:", s.get("pc"))
    finally:
        req("POST", "/api/debug/stop")
        try:
            ext.terminate()
        except OSError:
            pass

    print("[10] fs browse + cross-window UI sync")
    fs = req("GET", "/api/fs?path=" + urllib.parse.quote(str(ROOT / "samples")))
    assert any(f["name"] == "keygenme.exe" for f in fs["files"])
    print("    files:", [f["name"] for f in fs["files"]][:6])
    req("POST", "/api/ui/context", {"ws": "static", "addr": hex(verify_ea), "hw_comp": "U1"})
    uctx = req("GET", "/api/ui/sync?since_cmd=0")
    assert uctx["context"]["addr"] == hex(verify_ea) and uctx["context"]["hw_comp"] == "U1", uctx
    req("POST", "/api/ui/command", {"action": "goto_addr", "payload": {"addr": hex(main_ea)}})
    uctx2 = req("GET", "/api/ui/sync?since_cmd=0")
    assert any(c["action"] == "goto_addr" for c in uctx2["commands"]), uctx2
    print("API SMOKE: PASS")


def main():
    global SAMPLE, SLEEPY
    try:
        req("POST", "/api/static/close")
    except Exception:
        pass
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True, exist_ok=True)
    SAMPLE = Path(shutil.copy2(ROOT / "samples" / "keygenme.exe", WORK / "keygenme.exe"))
    SLEEPY = Path(shutil.copy2(ROOT / "samples" / "sleepy.exe", WORK / "sleepy.exe"))
    try:
        run_all()
    finally:
        try:
            req("POST", "/api/static/close", timeout=20)
        except Exception:
            pass
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
