"""Context-aware model tool advertisement.

Keeping this policy outside ``agent.py`` makes the large agent runtime easier
to review.  The compatibility wrapper in ``agent.py`` still exposes the old
private names and preserves tool ordering.
"""

from __future__ import annotations


TOOL_SURFACE_ALWAYS = frozenset({
    "recon", "list_functions", "strings_search", "imports_info",
    "segments_info", "read_hex", "search_bytes", "find_gadgets",
    "native_scan", "reverse_skill_plan", "hw_open", "fw_scan", "fw_deep",
    "fw_health", "fw_diff", "full_chain_audit", "model_open", "hwmap_load",
    "mcp_status", "save_report",
})
TOOL_SURFACE_GROUPS = {
    "static": frozenset({
        "recon", "list_functions", "decompile", "disasm", "pseudo", "xrefs",
        "relations", "reverse_graph", "cfg", "native_scan", "reverse_skill_plan",
        "strings_search", "imports_info", "segments_info", "read_hex",
        "search_bytes", "find_gadgets",
    }),
    "debug": frozenset({
        "dbg_status", "dbg_eval", "dbg_mem", "dbg_break", "dbg_run",
        "dbg_continue", "dbg_step", "dbg_mem_write", "rename_symbol",
        "add_comment", "patch_bytes", "mmio_xrefs",
    }),
    "firmware": frozenset({
        "fw_scan", "fw_deep", "fw_health", "fw_diff", "cross_analyze",
        "full_chain_audit",
    }),
    "hardware": frozenset({
        "hw_open", "hw_info", "hw_components", "hw_nets", "hw_locate",
        "hw_layers", "hw_query", "hw_debug", "hw_audit", "hw_threat",
        "cross_analyze", "full_chain_audit",
    }),
    "model": frozenset({
        "model_open", "model_info", "model_tensors", "model_security",
        "model_strings", "model_hex", "full_chain_audit",
    }),
    "hwmap": frozenset({
        "hwmap_load", "hwmap_info", "mmio_xrefs", "full_chain_audit",
    }),
    "mcp": frozenset({"mcp_status", "mcp_tools", "mcp_call"}),
}


def tool_surface_for(tool_specs, *, has_static=False, has_hardware=False,
                     has_model=False, has_firmware=False, has_hwmap=False,
                     has_mcp=False):
    """Return a stable, context-aware subset of a complete tool specification."""
    names = set(TOOL_SURFACE_ALWAYS)
    if has_static:
        names.update(TOOL_SURFACE_GROUPS["static"])
        names.update(TOOL_SURFACE_GROUPS["debug"])
    if has_hardware:
        names.update(TOOL_SURFACE_GROUPS["hardware"])
    if has_model:
        names.update(TOOL_SURFACE_GROUPS["model"])
    if has_firmware:
        names.update(TOOL_SURFACE_GROUPS["firmware"])
    if has_hwmap:
        names.update(TOOL_SURFACE_GROUPS["hwmap"])
    if has_mcp:
        names.update(TOOL_SURFACE_GROUPS["mcp"])
    return [item for item in tool_specs if isinstance(item, dict) and item.get("name") in names]
