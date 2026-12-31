"""Agent smoke test (mock provider, no LLM/network needed).

Run against a server already listening on 127.0.0.1:8721, started in test mode
so data/session.token is written:
    TAKEAPART_TEST=1 vendor/python/python.exe run.py --no-browser --port 8721
Then:
    vendor/python/python.exe tests/smoke_agent.py
"""

import json
import shutil
import time
import urllib.request
import urllib.error
from pathlib import Path

BASE = "http://127.0.0.1:8721"
ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "tests" / "_work_agent"
SAMPLE = ROOT / "samples" / "keygenme.exe"
CFG = ROOT / "data" / "config.json"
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


def collect(since, timeout, pred, label):
    """Poll /api/agent/state until pred(events, state) is true."""
    events = []
    t0 = time.time()
    while time.time() - t0 < timeout:
        st = req("GET", f"/api/agent/state?since={since}")
        events.extend(st.get("events") or [])
        since = st.get("seq") or since
        if pred(events, st):
            return events, st, since
        time.sleep(0.3)
    raise TimeoutError(f"agent timeout: {label}; events={[e.get('kind') for e in events]}")


def main():
    backup = CFG.read_text(encoding="utf-8") if CFG.exists() else None
    try:
        req("POST", "/api/agent/reset")
        print("[1] config masking")
        cfg = req("GET", "/api/agent/config")
        assert "api_key" not in cfg["config"], cfg
        print("    provider:", cfg["config"]["provider"], "| brain:", cfg["brain"]["label"])

        print("[1b] retired embedded local model endpoint")
        for method, path in (("GET", "/api/agent/local"),
                             ("POST", "/api/agent/local/prepare"),
                             ("POST", "/api/agent/local/stop")):
            try:
                req(method, path)
                raise AssertionError("retired local model endpoint unexpectedly succeeded: " + path)
            except urllib.error.HTTPError as exc:
                assert exc.code == 410, (path, exc)
        print("    embedded Qwen2.5-0.5B paths return 410")

        print("[2] switch to mock brain")
        r = req("POST", "/api/agent/config", {"provider": "mock"})
        assert r["config"]["provider"] == "mock"
        assert r["brain"]["configured"] is True
        print("    brain:", r["brain"]["label"])

        print("[2b] brain connection test endpoint")
        r = req("POST", "/api/agent/test", {"provider": "mock"})
        assert r["ok"] is True, r
        r = req("POST", "/api/agent/test", {"provider": "openai",
                                           "base_url": "http://127.0.0.1:9/v1",
                                           "model": "test", "api_key": "x"})
        assert r["ok"] is False and r.get("detail"), r
        print("    mock ok | unreachable:", r["detail"][:60])

        print("[3] open sample")
        shutil.rmtree(WORK, ignore_errors=True)
        WORK.mkdir(parents=True)
        sample = Path(shutil.copy2(SAMPLE, WORK / "keygenme.exe"))
        req("POST", "/api/static/open", {"path": str(sample)})
        st = wait_job()
        assert st["job"]["state"] == "done", st["job"]
        print("    opened:", st["meta"]["proc"], st["meta"]["bits"], "bit")

        print("[4] chat: recon -> decompile -> final")
        req("POST", "/api/agent/reset")
        req("POST", "/api/agent/chat", {"text": "请先总览这个程序"})

        def done(evs, s):
            kinds = [e.get("kind") for e in evs]
            return (not s["running"]) and "assistant" in kinds and "tool" in kinds

        evs, st, since = collect(0, 120, done, "chat round")
        tools = [e for e in evs if e.get("kind") == "tool"]
        names = [e.get("name") for e in tools]
        assert "recon" in names and "decompile" in names, names
        assert any(e.get("kind") == "assistant" and "侦察" in (e.get("text") or "") for e in evs)
        recon = next(e for e in tools if e.get("name") == "recon")
        assert recon["ok"], recon.get("text")
        print("    tools:", names, "| steps:", st["steps"])

        print("[5] write approval: dbg_run waits -> approve -> finishes")
        req("POST", "/api/agent/chat", {"text": "写测试一下"})

        def pending(evs, s):
            return s.get("pending") is not None

        evs2, st2, since = collect(since, 60, pending, "approval pending")
        p = st2["pending"]
        assert p["name"] == "dbg_run", p
        assert p.get("reason") == "写操作", p
        print("    pending:", p["name"], p["args"], "| reason:", p.get("reason"))
        req("POST", "/api/agent/approve", {"id": p["id"], "approve": True})

        def finished(evs, s):
            return (not s["running"]) and any(
                e.get("kind") == "assistant" and "写测试流程结束" in (e.get("text") or "")
                for e in evs)

        evs2, st2, since = collect(since, 60, finished, "approval finish")
        runs = [e for e in evs2 if e.get("kind") == "tool" and e.get("name") == "dbg_run"]
        assert runs and runs[0].get("write") is True, runs
        print("    dbg_run tool event ok:", runs[0]["ok"], "| write:", runs[0]["write"])

        print("[5b] write approval: deny path")
        req("POST", "/api/agent/chat", {"text": "写测试再来一次"})
        evs4, st4, since = collect(since, 60, pending, "approval pending 2")
        p4 = st4["pending"]
        assert p4["name"] == "dbg_run", p4
        req("POST", "/api/agent/approve", {"id": p4["id"], "approve": False})
        evs4, st4, since = collect(since, 60, finished, "deny finish")
        denied = [e for e in evs4 if e.get("kind") == "tool" and e.get("denied")]
        assert denied and "拒绝" in (denied[0].get("text") or ""), evs4
        assert denied[0].get("reason") == "写操作" and denied[0].get("write") is True, denied[0]
        print("    denied event present:", denied[0]["name"], "| reason:", denied[0].get("reason"))

        print("[6] quick overview (offline, no model)")
        q = req("POST", "/api/agent/quick", timeout=180)
        assert Path(q["path"]).exists(), q
        text = q["text"]
        assert "TakeApart 快速剖析" in text and "保护属性" in text, text[:200]
        print("    report:", q["path"], f"({q['size']} bytes)")
        evs3, _, since = collect(since, 30, lambda evs, s: any(
            e.get("kind") == "assistant" and e.get("source") == "quick" for e in evs),
            "quick event")
        print("    quick assistant event present")

        print("[6b] export markdown transcript")
        ex = req("POST", "/api/agent/export")
        ex_path = Path(ex["path"])
        assert ex_path.exists() and ex["size"] > 0 and ex["lines"] > 10, ex
        ex_text = ex_path.read_text(encoding="utf-8")
        assert ex_text.startswith("# TakeApart 分析助手对话记录") and "## 用户" in ex_text and "## 助手" in ex_text, ex_text[:200]
        print("    exported:", ex_path.name, f"({ex['size']} bytes, {ex['lines']} lines)")

        print("[6c] clear session transcripts")
        sess_dir = ROOT / "data" / "agent_sessions"
        before = list(sess_dir.glob("chat_*.md")) if sess_dir.exists() else []
        assert before, "auto-saved session transcripts should exist after chats"
        r = req("POST", "/api/agent/sessions/clear")
        assert r["removed"] >= len(before), (r, len(before))
        left = list(sess_dir.glob("chat_*.md")) if sess_dir.exists() else []
        assert not left, left
        print("    removed:", r["removed"], "| left:", len(left))

        print("[7] reset")
        req("POST", "/api/agent/reset")
        st = req("GET", "/api/agent/state")
        assert st["events"] == [] and not st["running"], st
        assert "api_key" not in st["config"]
        print("    cleared")

        print("AGENT SMOKE: PASS")
    finally:
        try:
            req("POST", "/api/agent/reset")
        except Exception:
            pass
        try:
            req("POST", "/api/static/close", timeout=20)
        except Exception:
            pass
        if backup is not None:
            CFG.write_text(backup, encoding="utf-8")
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
