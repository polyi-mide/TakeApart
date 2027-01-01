"""Regression checks for dynamic-debug write-side-effect policy."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import debug_guards


def main():
    hwmap = {
        "kind": "svd",
        "peripherals": [{
            "name": "GPIOA",
            "category": "gpio",
            "regs": [{
                "addr": 0x40020010,
                "name": "GPIOA_BSRR",
                "field_name": "BSRR",
                "size": 4,
                "access": "RW",
                "modified_write": "oneToSet",
            }],
        }],
    }
    hits = debug_guards.find_write_side_effects(
        hwmap, "0x40020010", 4,
        board_pins={"GPIOA": ["RESET_SE_ENABLE (J3.4)"]},
    )
    assert hits and hits[0]["reason"] == "modifiedWriteValues", hits
    assert debug_guards.find_write_side_effects(hwmap, "0x40020014", 4) == []
    assert debug_guards.parse_address("0x40020010") == 0x40020010
    assert debug_guards.parse_address("$40020010") is None
    assert debug_guards.register_name_requires_confirmation("pc")
    assert not debug_guards.register_name_requires_confirmation("r0")

    # Route-level check.  The guard must run before the GDB write callback.
    from takeapart import server
    previous = server._hwmap_state.get("data")
    original_write = server.gdb.mem_write
    calls = []
    server._hwmap_state["data"] = hwmap
    server.gdb.mem_write = lambda *args: calls.append(args) or {"size": 4}
    try:
        blocked = server.debug_mem_write(server.MemWriteReq(
            addr="0x40020010", data="00000000",
        ))
        assert getattr(blocked, "status_code", None) == 409, blocked
        assert not calls
        allowed = server.debug_mem_write(server.MemWriteReq(
            addr="0x40020010", data="00000000", confirm_side_effect=True,
        ))
        assert allowed["size"] == 4 and calls, allowed
    finally:
        server.gdb.mem_write = original_write
        server._hwmap_state["data"] = previous
    print("WRITE SIDE-EFFECT GUARD: PASS")


if __name__ == "__main__":
    main()
