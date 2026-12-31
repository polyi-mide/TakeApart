import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.static_engine import StaticEngine
from takeapart import lifecycle

DATA = ROOT / "data"
SAMPLE = ROOT / "samples" / "keygenme.exe"

def wait_job(engine, timeout=240):
    t0 = time.time()
    while time.time() - t0 < timeout:
        job = engine.job_status()
        if job.get("state") == "running":
            print(f"  ... analyzing {job.get('elapsed')}s")
            time.sleep(1.0)
            continue
        return job
    raise TimeoutError("analysis timeout")

def main():
    eng = StaticEngine(DATA)
    try:
        print("[1] open", SAMPLE)
        eng.start_open(str(SAMPLE))
        job = wait_job(eng)
        print("    job:", job["state"], job.get("error") or "")
        meta = job["meta"]
        worker_pid = eng.worker_pid()
        assert worker_pid and any(
            row.get("pid") == worker_pid and row.get("alive")
            for row in lifecycle.tracked_process_snapshot().get("rows", [])
        ), "Ghidra worker must remain lifecycle-tracked while open"
        print("    meta:", {k: meta[k] for k in ("format", "proc", "bits", "base", "entry", "func_count")})

        print("[2] functions")
        funcs = eng.call("functions", {})
        names = [(f["ea"], f["name"]) for f in funcs["functions"]]
        print("    count:", len(names), "truncated:", funcs["truncated"])
        for ea, name in names:
            if name in ("main", "verify") or "verify" in name or name == "main":
                print(f"    {hex(ea)} {name}")

        verify = next(f for f in funcs["functions"] if f["name"] == "verify")
        main_fn = next(f for f in funcs["functions"] if f["name"] == "main")

        print("[3] disasm verify")
        d = eng.call("disasm", {"ea": verify["ea"], "max": 80})
        print("    lines:", len(d["lines"]), "name:", d["name"])
        for line in d["lines"][:6]:
            print(f"    {line['ea']:#x}: {line['text']}")

        print("[4] decompile verify")
        dec = eng.call("decompile", {"ea": verify["ea"]})
        print("    name:", dec["name"], "chars:", len(dec["text"]))
        print("    first lines:", dec["text"].splitlines()[:6])

        print("[5] xrefs to verify")
        xr = eng.call("xrefs", {"ea": verify["ea"], "dir": "to"})
        print("    refs:", [(hex(x["ea"]), x["func"], x["text"][:40]) for x in xr["items"][:5]])

        print("[6] strings")
        st = eng.call("strings", {"min_len": 4, "max": 500})
        hits = [s for s in st["strings"] if "license" in s["text"] or "BAD" in s["text"]]
        print("    total:", len(st["strings"]), "hits:", [(hex(h["ea"]), h["text"]) for h in hits[:4]])

        print("[7] search KEY bytes")
        sr = eng.call("search", {"pattern": "54 41 4b 45 41 50 41 52 54", "max": 20})
        print("    results:", [hex(r) for r in sr["results"][:5]])

        print("[8] segments")
        sg = eng.call("segments", {})
        print("    segments:", [(s["name"], hex(s["start"]), hex(s["end"])) for s in sg["segments"]])

        print("[9] rename + comment + save")
        r = eng.call("rename", {"ea": verify["ea"], "name": "check_license"})
        print("    rename:", r)
        c = eng.call("comment", {"ea": verify["ea"], "text": "TakeApart smoke test comment"})
        print("    comment:", c)
        saved = eng.save_db()
        print("    saved:", saved)

        print("[10] hexdump entry")
        hx = eng.call("hex", {"ea": meta["entry"], "size": 32})
        print("    lines:", hx["lines"][:2])
        print("STATIC SMOKE: PASS")
    finally:
        eng.shutdown()

if __name__ == "__main__":
    main()
