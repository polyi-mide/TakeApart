"""REA（可选 MCP 逆向桥）冒烟测试。

REA 是 MIT 许可的外部组件，不随 TakeApart 分发；本测试只在同级目录
存在已构建的 rea 检出时运行，否则直接跳过。测试内容：
  - 通过 stdio MCP 启动 REA，列出工具（284 个左右）
  - 调用一个不依赖分析引擎的离线工具 inspect_pe_imports
  - 确认 REA 自己标注的只读工具被识别
"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REA = Path(os.environ.get("TAKEAPART_REA") or (ROOT.parent / "rea"))
SAMPLE = ROOT / "samples" / "keygenme.exe"
NODE = ROOT / "vendor" / "node" / "node.exe"

sys.path.insert(0, str(ROOT))

from takeapart.mcp_client import McpServer


def skip(msg):
    print("REA SMOKE: SKIP -", msg)
    return 0


def main():
    if not (REA / "package.json").is_file():
        return skip("同级目录没有 rea 源码（可用 scripts\\fetch-rea.ps1 拉取）")
    if not (REA / "dist" / "mcp" / "main.js").is_file():
        return skip("REA 尚未编译（在 rea 目录执行 npm install && npm run compile）")
    if not (REA / "node_modules").is_dir():
        return skip("REA 缺少 node_modules（在 rea 目录执行 npm install）")
    if not SAMPLE.is_file():
        return skip("缺少 samples/keygenme.exe")

    cmd = str(NODE) if NODE.is_file() else "node"
    srv = McpServer({
        "name": "rea",
        "command": cmd,
        "args": ["scripts/rea.mjs", "mcp"],
        "cwd": str(REA),
        "requires": ["dist/mcp/main.js", "node_modules"],
        "timeout": 300,
        "_base_dir": str(ROOT),
    })
    try:
        payload = srv.start()
        count = payload.get("tool_count") or 0
        print("tools:", count)
        if count < 200:
            raise AssertionError("REA 工具数量异常：%s" % count)

        annotated_ro = [t["name"] for t in srv.tools if t.get("read_only")]
        print("annotated read-only:", len(annotated_ro), annotated_ro[:8])
        if "gdb_session_status" not in annotated_ro:
            raise AssertionError("没有识别到 REA 自带的只读标注")

        res = srv.call("inspect_pe_imports", {"path": str(SAMPLE)}, timeout=120)
        text = "\n".join(str(x.get("text") or "") for x in (res.get("content") or [])
                         if isinstance(x, dict))
        if "KERNEL32.dll" not in text and "kernel32.dll" not in text.lower():
            raise AssertionError("inspect_pe_imports 没有返回 KERNEL32 导入")
        print("inspect_pe_imports: ok")

        fw = os.environ.get("TAKEAPART_FW_SAMPLE", "").strip()
        if fw and Path(fw).is_file():
            res = srv.call("inspect_firmware_architecture_candidates",
                           {"path": fw}, timeout=120)
            text = "\n".join(str(x.get("text") or "") for x in (res.get("content") or [])
                             if isinstance(x, dict))
            print("inspect_firmware_architecture_candidates:", len(text), "chars")
        else:
            print("firmware probe: skipped (set TAKEAPART_FW_SAMPLE to a firmware path)")

        print("REA SMOKE: PASS")
        return 0
    finally:
        try:
            srv.stop()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
