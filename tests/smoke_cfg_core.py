"""Offline tests for the independent instruction IR and bounded CFG builder."""

from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import cfg_core


def main():
    for machine, bits, order, arch in [
            (8, 32, "little", "mipsel"), (8, 64, "big", "mips64"),
            (20, 32, "big", "ppc"), (21, 64, "big", "ppc64"),
            (22, 64, "big", "s390x"), (42, 32, "big", "sh2eb"),
            (189, 32, "big", "microblaze"), (40, 32, "little", "thumb")]:
        data = bytearray(64)
        data[:6] = b"\x7fELF" + bytes([bits//32, 1 if order == "little" else 2])
        data[18:20] = machine.to_bytes(2, order)
        data[24:28] = (0x1001).to_bytes(4, order)
        assert cfg_core.discover_entry_points(data)["arch"] == arch
    mips = cfg_core.analyze_bytes(bytes.fromhex("03e0000827bd001000000000"), arch="mips")
    assert len(mips["instructions"]) == 2 and mips["instructions"][1]["delay_slot_of"] == 0

    class FakeInstruction:
        def __init__(self, mnemonic, op_str=""):
            self.mnemonic = mnemonic
            self.op_str = op_str

        def group(self, _group):
            return False

    assert cfg_core._branch_kind(FakeInstruction("ret", "x30"), "arm64") == "return"
    assert cfg_core._branch_kind(FakeInstruction("ret", "x0"), "arm64") != "return"
    assert cfg_core._branch_kind(FakeInstruction("jal", "zero, 4"), "riscv") == "unconditional"
    assert cfg_core._branch_kind(FakeInstruction("jal", "ra, -4"), "riscv") == "call"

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

        # RISC-V JAL/JALR use PC-relative signed offsets and Capstone places
        # them in the CALL group even for x0-link jumps. Keep plain jumps out
        # of the call set, resolve negative JAL offsets, and leave register
        # targets as explicit indirect control flow.
        rv_jump = cfg_core.analyze_bytes(bytes.fromhex("6f000000"), arch="riscv64",
                                         base=0x2400, source="rv-jump.bin")
        assert rv_jump["instructions"][0]["kind"] == "unconditional", rv_jump
        assert rv_jump["instructions"][0]["target"] == 0x2400, rv_jump
        rv_call_back = cfg_core.analyze_bytes(bytes.fromhex("eff0dfff"), arch="riscv64",
                                              base=0x2400, source="rv-call.bin")
        assert rv_call_back["instructions"][0]["kind"] == "call", rv_call_back
        assert rv_call_back["instructions"][0]["target"] == 0x23FC, rv_call_back
        rv_jump_indirect = cfg_core.analyze_bytes(bytes.fromhex("67000000"), arch="riscv64",
                                                  base=0x2400, source="rv-jr.bin")
        assert rv_jump_indirect["instructions"][0]["kind"] == "unconditional", rv_jump_indirect
        assert any(row["kind"] == "indirect_branch" for row in rv_jump_indirect["unknown"]), rv_jump_indirect

    # Indirect control flow remains explicit unknown evidence.
    indirect = cfg_core.analyze_bytes(bytes.fromhex("ffe0c3"), arch="x86-64",
                                      base=0x3000, source="sample")
    assert indirect["unknown"], indirect
    assert any(row["kind"] == "indirect_branch" for row in indirect["unknown"])

    # ARM/Thumb BX is only a return when it targets the link register. A
    # register target such as r0 must remain explicit indirect control flow.
    thumb_return = cfg_core.analyze_bytes(bytes.fromhex("7047"), arch="thumb",
                                          base=0x3400, source="thumb-return")
    assert thumb_return["instructions"][0]["kind"] == "return", thumb_return
    thumb_indirect = cfg_core.analyze_bytes(bytes.fromhex("0047"), arch="thumb",
                                            base=0x3500, source="thumb-indirect")
    assert thumb_indirect["instructions"][0]["kind"] == "unconditional", thumb_indirect
    assert any(row["kind"] == "indirect_branch" for row in thumb_indirect["unknown"]), thumb_indirect

    # Function pointers and vector-table entries use bit 0 as the Thumb mode
    # tag.  The decoder must clear that tag before choosing the byte window.
    thumb_tagged = cfg_core.analyze_bytes(bytes.fromhex("00bf7047"), arch="thumb",
                                          base=0x3550, entry=0x3551,
                                          source="thumb-tagged-entry")
    assert thumb_tagged["entry"] == 0x3550, thumb_tagged
    assert [row["mnemonic"] for row in thumb_tagged["instructions"]] == ["nop", "bx"], thumb_tagged

    # The Thumb wide encoding suffix is a width marker, not a condition code.
    # B.W must not create a fall-through edge like BNE.W would.
    thumb_wide_branch = cfg_core.analyze_bytes(bytes.fromhex("00f000b87047"), arch="thumb",
                                               base=0x3600, source="thumb-wide-branch")
    assert thumb_wide_branch["instructions"][0]["mnemonic"] == "b.w", thumb_wide_branch
    assert thumb_wide_branch["instructions"][0]["kind"] == "unconditional", thumb_wide_branch
    assert any(edge["kind"] == "branch" for edge in thumb_wide_branch["edges"]), thumb_wide_branch
    assert not any(edge["kind"] == "fallthrough" for edge in thumb_wide_branch["edges"]), thumb_wide_branch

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
    direct_call = cfg_core.analyze_bytes(bytes.fromhex("e800000000c3"), arch="x86-64",
                                      base=0x3100, source="call.bin")
    assert direct_call["calls"] and direct_call["calls"][0]["address"] == 0x3100, direct_call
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
    class HostileText:
        def __str__(self):
            raise RuntimeError("bad text")

    hostile_text = cfg_core.analyze_bytes(b"\x90", arch=HostileText(), source=HostileText())
    assert hostile_text["decoder_available"] is False and hostile_text["unknown"] == ["decoder"], hostile_text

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
    exact_block_cap = cfg_core.analyze_bytes(b"\xc3", arch="x86-64", base=0x4200,
                                             max_blocks=1, max_edges=1)
    assert exact_block_cap["truncated"] is False, exact_block_cap
    # Iterable input is consumed only through the byte budget.  This guards
    # the public helper when a caller supplies a large generator instead of a
    # pre-built bytes object.
    streamed = cfg_core.analyze_bytes((i & 0xff for i in range(8 * 1024 * 1024)),
                                      arch="x86-64", base=0, max_bytes=64)
    assert streamed["truncated"] is True

    def broken_bytes():
        yield 0x90
        yield 0xC3
        raise RuntimeError("provider disconnected")

    partial = cfg_core.analyze_bytes(broken_bytes(), arch="x86-64", base=0,
                                     max_bytes=64)
    assert partial["truncated"] is True and partial["instructions"], partial
    invalid = cfg_core.analyze_bytes("not bytes", arch="x86-64", base=0)
    assert invalid["decoder_available"] is False and invalid["unknown"] == ["input"]
    header_partial = cfg_core.discover_entry_points(broken_bytes(), max_bytes=64)
    assert header_partial["truncated"] is True and header_partial["valid"] is False

    # SuperH: bf direct target comes from op_str (CS_OP_MEM), trapa is NOT return,
    # and delayed transfers (rts) execute one 2-byte delay slot.
    sh_code = bytes.fromhex("2888" "8b02" "c31f" "0009" "000b" "0009")
    sh_cfg = cfg_core.analyze_bytes(sh_code, arch="sh2eb", base=0x400180, entry=0x400180, source="sh-test")
    assert sh_cfg["decoder_available"] is True, sh_cfg
    sh_by_addr = {row["address"]: row for row in sh_cfg["instructions"]}
    assert sh_by_addr[0x400182]["kind"] == "conditional" and sh_by_addr[0x400182]["target"] == 0x40018a, sh_by_addr
    assert sh_by_addr[0x400184]["kind"] == "normal", sh_by_addr[0x400184]
    assert sh_by_addr[0x400188]["kind"] == "return" and 0x40018a in sh_by_addr, sh_by_addr
    assert not sh_cfg["unknown"], sh_cfg["unknown"]

    # SystemZ: bcr 0, %r7 (0x0707) is a NOP, never an unconditional branch to 0x0.
    s390_code = bytes.fromhex("0707" "07fe")
    s390_cfg = cfg_core.analyze_bytes(s390_code, arch="s390x", base=0x800000, entry=0x800000, source="s390-test")
    assert s390_cfg["decoder_available"] is True, s390_cfg
    assert s390_cfg["instructions"][0]["kind"] == "normal", s390_cfg["instructions"]
    assert s390_cfg["instructions"][1]["kind"] == "return", s390_cfg["instructions"]
    assert not s390_cfg["unknown"], s390_cfg["unknown"]

    # Fractional addresses are malformed input, not silently truncated EAs.
    fractional = cfg_core.analyze_bytes(b"\x90", arch="x86-64", base=0x4000,
                                        entry=0x4000 + 0.5)
    assert fractional["decoder_available"] is False and "entry" in fractional["unknown"]
    print("CFG CORE SMOKE: PASS")


if __name__ == "__main__":
    main()

