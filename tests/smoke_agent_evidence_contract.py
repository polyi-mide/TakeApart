"""Bounded assistant evidence contract checks."""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart.agent import (AgentManager, _attach_evidence_contract,
                             _normalize_model_tool_call, _wrap_tool_content,
                             _cloud_tool_summary, _safe_text,
                             SYSTEM_PROMPT, LOCAL_SYSTEM)  # noqa: E402


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    check("evidence_id" in SYSTEM_PROMPT and "provenance=unknown" in SYSTEM_PROMPT,
          "remote assistant prompt must require evidence IDs and uncertainty labels")
    check("evidence_id" in LOCAL_SYSTEM and "潜在风险" in LOCAL_SYSTEM,
          "local assistant prompt must require bounded evidence and red-team caveats")

    # Large JSON results put evidence_refs at the tail. Both the tool wrapper
    # and local-model context must retain that tail while staying bounded.
    long_result = ('{"payload":"' + ("x" * 20000) +
                   '","evidence_refs":[{"evidence_id":"ev-tail-123",'
                   '"provenance":"observed"}]}')
    wrapped = _wrap_tool_content("fw_scan", long_result)
    check(len(wrapped) <= 15000 + 80 and "ev-tail-123" in wrapped,
          "wrapped tool result must preserve tail evidence within its budget")
    check("中间内容已截断" in wrapped and "<tool_result name=\"fw_scan\">" in wrapped,
          "wrapped tool result must expose a visible bounded truncation marker")
    cloud = _cloud_tool_summary(_wrap_tool_content(
        "decompile", json.dumps({
            "path": "C:/private/secret/sample.elf",
            "code": "PRIVATE_CODE_SHOULD_NOT_LEAVE_BY_DEFAULT",
            "evidence_refs": [{"evidence_id": "ev-cloud-1", "source": "C:/private/secret/sample.elf",
                               "address": "0x401000", "confidence": 0.91,
                               "provenance": "observed"}],
            "stats": {"functions": 3},
        }, ensure_ascii=False)))
    check("ev-cloud-1" in cloud and "sample.elf" in cloud,
          "cloud summary must preserve bounded evidence locators")
    check("PRIVATE_CODE_SHOULD_NOT_LEAVE_BY_DEFAULT" not in cloud and "C:/private/secret" not in cloud,
          "cloud summary must omit raw code and absolute local paths")
    hostile_summary = _cloud_tool_summary(_wrap_tool_content(
        "cfg", json.dumps({
            "error": "failed to open C:/Users/alice/private/a.bin",
            "evidence_refs": [{
                "evidence_id": "C:/Users/alice/private/ev-1",
                "source": "C:/Users/alice/private/a.bin",
                "address": "C:/Users/alice/private/a.bin",
                "offset": "/home/alice/private/a.bin",
                "unknown_reason": "provider echoed /home/alice/private/a.bin",
            }],
        }, ensure_ascii=False)))
    check("C:/Users" not in hostile_summary and "/home/alice" not in hostile_summary,
          "cloud summary must redact paths echoed by provider fields")
    check('"address":null' in hostile_summary and '"offset":null' in hostile_summary,
          "path-shaped address and offset values must not cross the cloud boundary")
    private_diag = _cloud_tool_summary(_wrap_tool_content(
        "cfg", json.dumps({
            "error": "open failed C:/private/secret/sample.elf",
            "evidence_refs": [{"evidence_id": "ev-private-diag",
                               "unknown_reason": "read /home/user/private.bin"}],
        }, ensure_ascii=False)))
    check('"error":"tool_error"' in private_diag
          and "C:/private/secret" not in private_diag
          and "/home/user/private.bin" not in private_diag
          and "[LOCAL_PATH]" in private_diag,
          "cloud summary must redact diagnostic paths and raw error text")
    # Provider payloads may contain non-finite numbers from an upstream parser.
    # The remote summary must remain strict JSON and must not leak NaN/Infinity.
    nonfinite = _cloud_tool_summary(_wrap_tool_content(
        "cfg", json.dumps({
            "evidence_refs": [{"evidence_id": "ev-finite-guard",
                               "address": float("nan"),
                               "offset": float("inf"),
                               "confidence": float("-inf")}],
            "stats": {"blocks": float("nan")},
        })))
    check("ev-finite-guard" in nonfinite and "NaN" not in nonfinite
          and "Infinity" not in nonfinite,
          "cloud summary must reject non-finite locator metadata")
    json.loads(nonfinite[nonfinite.find(">\n") + 2:nonfinite.rfind("\n</tool_result>")])

    # A long transcript may be sliced in the middle of an assistant/tool turn.
    # The wire representation must begin at a user boundary so providers do
    # not reject an orphaned tool result or tool call.
    with tempfile.TemporaryDirectory() as td:
        class Dummy:
            meta = None
            path = ""
        mgr = AgentManager(Path(td), Path(td) / "config.json", Dummy(), Dummy(), Dummy())
        mgr.msgs = []
        for i in range(38):
            mgr.msgs.extend([
                {"role": "user", "content": f"u{i}"},
                {"role": "assistant", "content": "查证",
                 "tool_calls": [{"id": f"call{i}", "type": "function",
                                 "function": {"name": "recon", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": f"call{i}", "name": "recon",
                 "content": "<tool_result name=\"recon\">{}</tool_result>"},
            ])
        wire = mgr._wire_messages()
        check(wire[0]["role"] == "system", "system prompt must remain first")
        payload = wire[1:]
        check(payload and payload[0]["role"] == "user", "history must start at a user boundary")
        check(not any(m.get("role") == "tool" for m in payload[:2]),
              "history must not begin with an orphaned tool result")
        for pos, message in enumerate(payload):
            if message.get("role") == "assistant" and message.get("tool_calls"):
                call_id = message["tool_calls"][0]["id"]
                following = payload[pos + 1] if pos + 1 < len(payload) else {}
                check(following.get("role") == "tool" and following.get("tool_call_id") == call_id,
                      "assistant tool call must retain its matching tool result")
        mgr.msgs = [{"role": "user", "content": "审计"},
                    {"role": "tool", "name": "fw_scan", "tool_call_id": "scan",
                     "content": wrapped}]
        local_prompt = mgr._local_prompt()
        check("ev-tail-123" in local_prompt,
              "local model context must retain tail evidence IDs")
        class HostileContent:
            called = False

            def __str__(self):
                HostileContent.called = True
                return "X" * 10_000_000
        mgr.msgs = [{"role": "user", "content": HostileContent()}]
        mgr._local_prompt()
        check(not HostileContent.called,
              "local prompt must not format hostile message objects")
        mgr.msgs = [{"role": "user", "content": "审计"},
                    {"role": "tool", "name": "decompile", "tool_call_id": "dec",
                     "content": _wrap_tool_content("decompile", json.dumps({
                         "path": "C:/private/secret/sample.elf", "code": "PRIVATE_CODE",
                         "evidence_refs": [{"evidence_id": "ev-wire-1", "source": "C:/private/secret/sample.elf"}],
                     }, ensure_ascii=False))}]
        remote_wire = mgr._wire_messages(summarize_tools=True)
        remote_content = remote_wire[-1]["content"]
        check("ev-wire-1" in remote_content and "PRIVATE_CODE" not in remote_content
              and "C:/private/secret" not in remote_content,
              "remote wire must use the summary policy")

    graph = _attach_evidence_contract(
        "reverse_graph",
        {"nodes": [{"evidence_id": "ev-a", "source_path": "sample.elf",
                    "address": "0x401000", "confidence": 0.91,
                    "provenance": "observed"}]},
        {}, {"path": "sample.elf"})
    refs = graph["evidence_refs"]
    check(len(refs) == 1 and refs[0]["evidence_id"] == "ev-a", "graph IDs must be preserved")
    check(refs[0]["address"] == "0x401000" and refs[0]["confidence"] == 0.91,
          "graph locator fields must be preserved")
    check(graph["evidence_contract"]["version"] == 1, "contract version missing")

    scan = _attach_evidence_contract(
        "fw_scan", {"path": "update.img", "hits": [{"offset": 4096, "type": "squashfs"}]}, {}, {})
    check(scan["evidence_refs"][0]["offset"] == 4096, "firmware offset missing")

    class HostileInt(int):
        def __ge__(self, _other):
            raise AssertionError("comparison override called")

        def __le__(self, _other):
            raise AssertionError("comparison override called")

    supplied = {"path": "sample.elf", "evidence_refs": [
        {"evidence_id": f"ev-{i}", "source": "sample.elf",
         "address": HostileInt(i), "confidence": HostileInt(1)}
        for i in range(1000)
    ]}
    normalized = _attach_evidence_contract("fw_scan", supplied, {}, {})
    check(len(normalized["evidence_refs"]) == 64,
          "pre-filled evidence refs must respect the contract budget")
    check(normalized["evidence_contract"]["truncated"] is True,
          "pre-filled evidence refs must report truncation")
    check(all(set(row) == {"evidence_id", "source", "address", "offset",
                           "confidence", "provenance", "unknown_reason"}
              for row in normalized["evidence_refs"]),
          "pre-filled evidence refs must be normalized")

    class EndlessRows:
        def __iter__(self):
            while True:
                yield {"designator": "J1", "source_path": "board.kicad_sch"}
    bounded_graph = _attach_evidence_contract(
        "reverse_graph", {"nodes": EndlessRows()}, {}, {})
    check(len(bounded_graph["evidence_refs"]) == 64,
          "hostile graph iterables must be capped by the evidence contract")
    check(bounded_graph["evidence_contract"]["truncated"] is True,
          "hostile graph iterables must set the truncation marker")

    unknown = _attach_evidence_contract("cfg", {"function": {}}, {}, {"path": "a.bin"})
    check(unknown["evidence_refs"][0]["unknown_reason"], "unknown reason must be explicit")
    check(all(set(r) == {"evidence_id", "source", "address", "offset", "confidence",
                    "provenance", "unknown_reason"} for r in unknown["evidence_refs"]),
          "contract fields drifted")
    forged = _attach_evidence_contract(
        "reverse_graph", {"nodes": [{"provenance": "forged", "label": "x"}]}, {}, {})
    check(forged["evidence_refs"][0]["provenance"] == "unknown",
          "contract must keep a fixed provenance vocabulary")
    json.dumps(unknown, ensure_ascii=False, allow_nan=False)

    passthrough = {"plain": True}
    check(_attach_evidence_contract("dbg_status", passthrough) is passthrough,
          "non-analysis tools must not be changed")
    class HostileText:
        def __str__(self):
            raise RuntimeError("synthetic __str__ failure")
    class HostileCallText:
        called = False
        def __str__(self):
            HostileCallText.called = True
            raise RuntimeError("call argument formatter must not run")
    with tempfile.TemporaryDirectory() as td:
        class Dummy:
            meta = None
            path = ""
        parser_mgr = AgentManager(Path(td), Path(td) / "config.json", Dummy(), Dummy(), Dummy())
        parsed = parser_mgr._parse_call({"function": {"name": "recon", "arguments": HostileCallText()}})
        check(parsed["args"] == {} and not HostileCallText.called,
              "hostile model argument scalars must be rejected without formatting")
    hostile = _attach_evidence_contract(
        "fw_scan", {"path": HostileText(), "hits": [{"offset": HostileText(),
                                                       "type": HostileText()}]}, {}, {})
    check(isinstance(hostile.get("evidence_refs"), list),
          "hostile tool scalars must degrade to a bounded contract")
    class HugeError:
        def __str__(self):
            return "E" * 1000000
    check(len(_safe_text(HugeError(), 4096)) <= 4096 and "E" not in _safe_text(HugeError(), 4096),
          "hostile exception text must not invoke an untrusted formatter")
    nested = {}
    cursor = nested
    for _ in range(10000):
        cursor["x"] = {}
        cursor = cursor["x"]
    try:
        _normalize_model_tool_call("fw_scan", nested, "nested")
    except RuntimeError:
        pass
    else:
        raise AssertionError("recursive model arguments must be rejected safely")
    print("assistant evidence contract smoke: PASS")


if __name__ == "__main__":
    main()
