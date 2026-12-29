"""Smoke test for the generic MCP stdio client and REA preset."""

import json
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from takeapart.mcp_client import McpError, McpManager, MAX_MCP_CONCURRENT_CALLS, MAX_RPC_LINE_BYTES

_vendor_py = BASE / "vendor" / "python" / "python.exe"
PY = str(_vendor_py if _vendor_py.exists() else sys.executable)
MOCK = str(BASE / "tests" / "mock_mcp.py")

print("[1] default config includes REA presets")
with tempfile.TemporaryDirectory() as td:
    tmp = Path(td)
    mgr = McpManager(tmp, BASE)
    cfg = json.loads((tmp / "mcp.json").read_text(encoding="utf-8"))
    names = [s["name"] for s in cfg.get("servers") or []]
    assert "rea" in names and "rea-npx" in names, names
    print("    servers:", names)

print("[2] local REA availability hint (not built)")
st = mgr.status()
rea = next(s for s in st["servers"] if s["name"] == "rea")
print("    available:", rea["available"], "| hint:", (rea["hint"] or "")[:90])
assert rea["enabled"] is False
assert not Path(rea["cwd"]).is_absolute()
assert not Path(st["config"]).is_absolute()

print("[3] mock MCP server start / list / call / stop")
with tempfile.TemporaryDirectory() as td:
    tmp = Path(td)
    (tmp / "mcp.json").write_text(json.dumps({
        "servers": [{
            "name": "mock", "command": PY,
            "args": [MOCK], "cwd": str(BASE), "requires": [],
        }]
    }), encoding="utf-8")
    mgr = McpManager(tmp, BASE)
    srv = mgr.start("mock")
    assert srv["status"] == "ready", srv
    names = [t["name"] for t in srv["tools"]]
    print("    tools:", names)
    assert names == ["echo", "write_demo"], names
    echo = mgr.tool_info("mock", "echo")
    write = mgr.tool_info("mock", "write_demo")
    assert echo["read_only"] is True and write["read_only"] is False
    res = mgr.call("mock", "echo", {"text": "hello", "n": 2})
    text = res["content"][0]["text"]
    print("    echo:", text)
    assert json.loads(text)["text"] == "hello"
    res2 = mgr.call("mock", "write_demo", {})
    print("    write_demo:", res2["content"][0]["text"])
    assert res2["content"][0]["text"] == "write-demo-ok"
    print("    outbound RPC line cap and per-server call gate")
    try:
        mgr.call("mock", "echo", {"text": "x" * MAX_RPC_LINE_BYTES})
    except McpError as exc:
        assert "8 MiB" in str(exc), exc
    else:
        raise AssertionError("oversized outbound MCP request was accepted")
    server_obj = mgr.get("mock")
    held = [server_obj._call_gate.acquire(blocking=False) for _ in range(MAX_MCP_CONCURRENT_CALLS)]
    assert all(held), held
    try:
        try:
            mgr.call("mock", "echo", {"text": "gate"})
        except McpError as exc:
            assert "并发" in str(exc), exc
        else:
            raise AssertionError("MCP call gate was bypassed")
    finally:
        for ok in held:
            if ok:
                server_obj._call_gate.release()
    stopped = mgr.stop("mock")
    print("    stopped:", stopped["status"])
    assert stopped["status"] == "stopped"

print("[4] unavailable server fails fast")
with tempfile.TemporaryDirectory() as td:
    tmp = Path(td)
    (tmp / "mcp.json").write_text(json.dumps({
        "servers": [{
            "name": "broken", "command": "node",
            "args": ["no-such-file.js"], "cwd": str(tmp),
            "requires": ["dist/mcp/main.js"],
        }]
    }), encoding="utf-8")
    mgr = McpManager(tmp, BASE)
    try:
        mgr.start("broken")
    except Exception as e:
        print("    hint:", str(e)[:100])
    else:
        raise AssertionError("broken server should not start")
    mgr.stop_all()

print("MCP SMOKE: PASS")
