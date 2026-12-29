"""Offline tests for the independent instruction IR and bounded CFG builder."""

from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import cfg_core


def main():
    if cfg_core.capstone is None:
        print("CFG CORE SMOKE: SKIP (capstone unavailable)")
        return

    # push rbp; mov rbp,rsp; cmp eax,0; je +2; ret; ret
    x86 = bytes.fromhex("554889e583f8007402c3c3")
    graph = cfg_core.analyze_bytes(x86, arch="x86-64", base=0x1000,
                                   source=r"C:\samples\a.exe")
    assert graph["decoder_available"] is True
    assert graph["stats"]["instructions"] >= 5, graph
    assert graph["stats"]["blocks"] >= 2, graph
    assert graph["stats"]["edges"] >= 1, graph
    assert all(item["evidence_id"].startswith("ir-") for item in graph["instructions"])
    assert all(edge["confidence"] <= 1 for edge in graph["edges"])
    assert any(item["kind"] == "conditional" and item["target"] is not None
               for item in graph["instructions"]), graph["instructions"]
    assert any(edge["kind"] == "fallthrough" for edge in graph["edges"])
    assert graph["dataflow"]["method"] == "bounded-reaching-definitions-v1"
    assert graph["dataflow"]["unknown"], graph["dataflow"]

    # A straight-line definition/use pair produces a stable use-def fact.
    dataflow_graph = cfg_core.analyze_bytes(
        bytes.fromhex("b80100000083c002c3"), arch="x86-64", base=0x1800,
        source=r"C:samplesdataflow.exe")
    links = dataflow_graph["dataflow"]["links"]
    assert links and links[0]["register"] == "eax", dataflow_graph["dataflow"]
    assert links[0]["confidence"] == 0.78
    assert all(item["evidence_id"].startswith("ir-") for item in links)

    branch_graph = cfg_core.analyze_bytes(
        bytes.fromhex("b80100000083f9007405b802000000c3"),
        arch="x86-64", base=0x1A00, source="branch.exe")
    assert sum(1 for edge in branch_graph["edges"] if edge["kind"] == "fallthrough") >= 2

    # Recursive path recovery must skip bytes behind an unconditional jump.
    # The skipped six-byte region stands in for an inline literal pool and is
    # intentionally not valid code. A linear decoder would falsely expose it
    # as instructions in the same function.
    jump_over_data = cfg_core.analyze_bytes(
        bytes.fromhex("eb06ffffffffffffb82a000000c3"),
        arch="x86-64", base=0x1C00, source="literal-pool.exe")
    addresses = [row["address"] for row in jump_over_data["instructions"]]
    assert addresses == [0x1C00, 0x1C08, 0x1C0D], jump_over_data
    assert all(not (0x1C02 <= address < 0x1C08) for address in addresses)
    assert any(edge["kind"] == "branch" for edge in jump_over_data["edges"])

    # AArch64 b + ret checks the second decoder path and direct branch target.
    arm = cfg_core.analyze_bytes(bytes.fromhex("0000001400035fd6"), arch="arm64",
                                 base=0x2000, source="board.bin")
    assert arm["decoder_available"] is True
    assert arm["instructions"][0]["kind"] == "unconditional"
    assert arm["instructions"][0]["target"] == 0x2000
    arm_id = cfg_core.analyze_bytes(bytes.fromhex("000380d2c0035fd6"),
                                    arch="AARCH64:LE:64:v8A", base=0x2100)
    assert arm_id["decoder_available"] is True

    # Capstone 5 omits operand.access on RISC-V operands. The core should
    # retain conservative read/write facts instead of returning an empty
    # register set for a valid instruction.
    rv = cfg_core.analyze_bytes(bytes.fromhex("1305150067800000"),
                                arch="riscv64", base=0x2200, source="rv.bin")
    if rv["decoder_available"]:
        assert rv["instructions"][0]["reads"] == ["a0"], rv
        assert rv["instructions"][0]["writes"] == ["a0"], rv
        store = cfg_core.analyze_bytes(bytes.fromhex("2330a10067000000"),
                                       arch="riscv64", base=0x2300, source="rv-store.bin")
        if store["decoder_available"]:
            assert store["instructions"][0]["reads"] == ["a0", "sp"], store
            assert store["instructions"][0]["writes"] == ["[memory]"], store

    # Indirect control flow remains explicit unknown evidence.
    indirect = cfg_core.analyze_bytes(bytes.fromhex("ffe0c3"), arch="x86-64",
                                      base=0x3000, source="sample")
    assert indirect["unknown"], indirect
    assert any(row["kind"] == "indirect_branch" for row in indirect["unknown"])

    # A straight-line register-immediate assignment yields a reviewable
    # candidate edge for an indirect jump. It remains marked candidate with a
    # lower confidence score, while an unresolved register stays unknown.
    candidate = cfg_core.analyze_bytes(
        bytes.fromhex("48c7c009300000ffe0c3"), arch="x86-64",
        base=0x3000, source="candidate.bin")
    assert any(row.get("target_status") == "candidate"
               for row in candidate["instructions"]), candidate
    assert any(edge["kind"] == "candidate" and edge["confidence"] < 0.8
               for edge in candidate["edges"]), candidate
    assert not any(row["kind"] == "indirect_branch"
                   for row in candidate["unknown"]), candidate
    # The public result must remain JSON-safe and deterministic across runs.
    assert json.loads(json.dumps(graph, ensure_ascii=False))["stats"] == graph["stats"]
    repeated = cfg_core.analyze_bytes(x86, arch="x86-64", base=0x1000,
                                      source=r"C:\samples\a.exe")
    assert graph["instructions"] == repeated["instructions"]
    assert graph["blocks"] == repeated["blocks"]
    assert graph["edges"] == repeated["edges"]
    assert graph["dataflow"] == repeated["dataflow"]

    # The native header boundary discovers ELF32/64 entry points without
    # loading segments or invoking an external reverse-engineering engine.
    elf64 = bytearray(64)
    elf64[:4] = b"\x7fELF"
    elf64[4] = 2
    elf64[5] = 1
    elf64[18:20] = (62).to_bytes(2, "little")
    elf64[24:32] = (0x401000).to_bytes(8, "little")
    native = cfg_core.discover_entry_points(elf64, base=0x100000)
    assert native["valid"] and native["arch"] == "x86-64"
    assert native["entry"] == 0x401000 and native["runtime_entry"] == 0x501000
    assert cfg_core.discover_entry_points(b"MZ" )["valid"] is False

    # Unsupported architecture and bad entry are bounded, serializable failures.
    unsupported = cfg_core.analyze_bytes(b"\x00" * 64, arch="mystery", base=0x4000)
    assert unsupported["decoder_available"] is False
    bad_entry = cfg_core.analyze_bytes(b"\x90", arch="x86-64", base=0x4000, entry=0x5000)
    assert bad_entry["decoder_available"] is False and "entry" in bad_entry["unknown"]
    overflow = cfg_core.analyze_bytes(b"\x90\x90", arch="x86-64",
                                      base=(1 << 64) - 1)
    assert overflow["decoder_available"] is False and "address" in overflow["unknown"]

    # Input limits are enforced before decoding and never expand the result.
    bounded = cfg_core.analyze_bytes(b"\x90" * 256, arch="x86-64", base=0,
                                     max_bytes=32, max_instructions=4)
    assert bounded["truncated"] is True
    assert len(bounded["instructions"]) <= 4
    # Iterable input is consumed only through the byte budget.  This guards
    # the public helper when a caller supplies a large generator instead of a
    # pre-built bytes object.
    streamed = cfg_core.analyze_bytes((i & 0xff for i in range(8 * 1024 * 1024)),
                                      arch="x86-64", base=0, max_bytes=64)
    assert streamed["truncated"] is True

    # Fractional addresses are malformed input, not silently truncated EAs.
    fractional = cfg_core.analyze_bytes(b"\x90", arch="x86-64", base=0x4000,
                                        entry=0x4000 + 0.5)
    assert fractional["decoder_available"] is False and "entry" in fractional["unknown"]
    print("CFG CORE SMOKE: PASS")


if __name__ == "__main__":
    main()

