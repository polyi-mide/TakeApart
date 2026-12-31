"""Context-aware assistant tool advertisement regression checks."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from takeapart.agent import TOOL_SPECS, _tool_surface_for


def main():
    all_names = {item["name"] for item in TOOL_SPECS}
    fresh = _tool_surface_for()
    static = _tool_surface_for(has_static=True)
    hardware = _tool_surface_for(has_hardware=True)
    combined = _tool_surface_for(has_static=True, has_hardware=True,
                                 has_firmware=True, has_model=True,
                                 has_hwmap=True, has_mcp=True)
    assert len(fresh) < len(TOOL_SPECS), (len(fresh), len(TOOL_SPECS))
    assert {item["name"] for item in fresh} <= all_names
    assert {"decompile", "cfg", "dbg_status"} <= {item["name"] for item in static}
    assert {"hw_info", "hw_layers", "hw_audit"} <= {item["name"] for item in hardware}
    assert {item["name"] for item in combined} == all_names
    print(f"AGENT TOOL SURFACE SMOKE: PASS fresh={len(fresh)} all={len(TOOL_SPECS)}")


if __name__ == "__main__":
    main()
