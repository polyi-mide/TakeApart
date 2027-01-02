"""Regression checks for SVD x schematic multi-hop write-side-effect guards (API + Agent)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import agent as agent_mod
from takeapart import board_connectivity, debug_guards


def _synthetic_se_reset_board() -> dict:
    """Schematic where U1(STM32F103).PB3 -> PB3_DEBUG_EN -> R12 (0R) -> SE_NRST -> U2(ATECC608B).NRST & J1.3."""
    return {
        "kind": "sch",
        "components": [
            {"designator": "U1", "comment": "STM32F103C8T6", "pattern": "LQFP48"},
            {"designator": "R12", "comment": "0R", "pattern": "R0402"},
            {"designator": "U2", "comment": "ATECC608B", "pattern": "SOIC8"},
            {"designator": "J1", "comment": "DEBUG_HDR", "pattern": "HDR_1x3"},
        ],
        "sch_netlist": {
            "nets": [
                {
                    "name": "PB3_DEBUG_EN",
                    "pins": [
                        {"designator": "U1", "pin": "39", "name": "PB3"},
                        {"designator": "R12", "pin": "1", "name": "1"},
                    ],
                },
                {
                    "name": "SE_NRST",
                    "pins": [
                        {"designator": "R12", "pin": "2", "name": "2"},
                        {"designator": "U2", "pin": "1", "name": "NRST"},
                        {"designator": "J1", "pin": "3", "name": "Pin_3"},
                    ],
                },
            ],
        },
    }


def main():
    hwmap = {
        "kind": "svd",
        "peripherals": [{
            "name": "GPIOB",
            "category": "gpio",
            "regs": [{
                "addr": 0x40010C10,
                "name": "GPIOB_BSRR",
                "field_name": "BSRR",
                "size": 4,
                "access": "WO",
                "modified_write": "oneToSet",
            }],
        }],
    }
    board = _synthetic_se_reset_board()

    # 1. Multi-hop BoardConnectivityIndex traces PB3 across R12 (series resistor) to ATECC608B NRST + J1.3!
    conn = board_connectivity.build_connectivity_index(board)
    traces = conn.trace_peripheral_write("GPIOB", bits=[3])
    assert traces, "Expected multi-hop physical traces for GPIOB bit 3"
    assert any(
        t["target_designator"] == "U2" and t["target_role"] == "secure_element"
        and t["kind"] == "reset" and t["hops"] == 1
        and "R12(resistor)" in t["trace_text"]
        for t in traces
    ), traces

    # 2. find_write_side_effects decodes 0x00000008 (little-endian "08000000") -> bit 3 -> PB3 -> U2.NRST
    hits = debug_guards.find_write_side_effects(
        hwmap, "0x40010C10", 4,
        write_data="08000000",
        hw_model=board,
    )
    assert hits and hits[0]["reason"] == "modifiedWriteValues", hits
    assert hits[0]["affected_bits"] == [3], hits[0]
    assert hits[0]["affected_pins"] == ["PB3"], hits[0]
    assert "ATECC608B" in hits[0]["physical_summary"] and "R12" in hits[0]["physical_summary"], hits[0]

    assert debug_guards.find_write_side_effects(hwmap, "0x40010C14", 4) == []
    assert debug_guards.parse_address("0x40010C10") == 0x40010C10
    assert debug_guards.parse_address("$40010C10") is None
    assert debug_guards.register_name_requires_confirmation("pc")
    assert not debug_guards.register_name_requires_confirmation("r0")

    # 3. Route-level check: HTTP 409 carries physical trace before GDB callback runs.
    from takeapart import server
    previous_hwmap = server._hwmap_state.get("data")
    prev_hw_path, prev_hw_model = server.hw.path, server.hw.model
    original_write = server.gdb.mem_write
    calls = []
    server._hwmap_state["data"] = hwmap
    server.hw.path = "synthetic_board.kicad_sch"
    server.hw.model = board
    server.gdb.mem_write = lambda *args: calls.append(args) or {"size": 4}
    try:
        blocked = server.debug_mem_write(server.MemWriteReq(
            addr="0x40010C10", data="08000000",
        ))
        assert getattr(blocked, "status_code", None) == 409, blocked
        body = json.loads(blocked.body.decode("utf-8"))
        assert body["error_code"] == "TA_WRITE_SIDE_EFFECT", body
        assert "ATECC608B" in body["detail"] and "R12" in body["detail"], body
        assert not calls
        allowed = server.debug_mem_write(server.MemWriteReq(
            addr="0x40010C10", data="08000000", confirm_side_effect=True,
        ))
        assert allowed["size"] == 4 and calls, allowed
        assert allowed.get("side_effect_warnings"), allowed
    finally:
        server.gdb.mem_write = original_write
        server._hwmap_state["data"] = previous_hwmap
        server.hw.path = prev_hw_path
        server.hw.model = prev_hw_model

    # 4. Agent tool_dbg_mem_write cannot bypass write-side physical guard!
    class _FakeGdb:
        def __init__(self):
            self.active = True
            self.stopped = True
            self.writes = []
        def mem_write(self, a, d):
            self.writes.append((a, d))
            return {"ok": True, "size": 4}

    class _FakeHw:
        path = "synthetic_board.kicad_sch"
        model = board

    fgdb = _FakeGdb()
    mgr = agent_mod.AgentManager(
        Path("."), Path("data/config.json"),
        static=None, gdb=fgdb, delta={"value": 0},
        hw=_FakeHw(), hwmap=lambda: hwmap,
    )
    mgr._require_debug = lambda: None
    try:
        mgr.tool_dbg_mem_write({"addr": "0x40010C10", "data": "08000000"})
        raise AssertionError("Agent tool_dbg_mem_write must block physical side-effect write without confirmation")
    except RuntimeError as exc:
        assert "TA_WRITE_SIDE_EFFECT" in str(exc) and "ATECC608B" in str(exc), exc
    assert not fgdb.writes
    ok_res = mgr.tool_dbg_mem_write({"addr": "0x40010C10", "data": "08000000", "confirm_side_effect": True})
    assert ok_res["ok"] and fgdb.writes and ok_res.get("side_effect_warnings"), ok_res

    print("WRITE SIDE-EFFECT GUARD: PASS")


if __name__ == "__main__":
    main()
