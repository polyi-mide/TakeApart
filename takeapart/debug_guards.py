"""Side-effect guards shared by the dynamic-debug API.

The web server owns HTTP response formatting and session state.  This module
keeps the hardware policy in a small, testable unit so future debug transports
(serial probe and GDB alike) cannot accidentally bypass it.
"""

from __future__ import annotations

import re


_WRITE_ACTIONS = frozenset({
    "onetoClear", "onetoSet", "onetoToggle", "zerotoClear", "zerotoSet",
    "zerotoToggle", "oneToClear", "oneToSet", "oneToToggle", "zeroToClear",
    "zeroToSet", "zeroToToggle",
})
_PHYSICAL_NET_RE = re.compile(
    r"(?:\bRESET\b|\bRST\b|\bPOWER\b|\bPWR\b|\bVDD\b|\bVCC\b|"
    r"\bPMIC\b|\bSEC(?:URE)?\b|\bSE\b|\bBOOT\b|\bSHUTDOWN\b|"
    r"\bENABLE\b|\bEN_[A-Z0-9_]+|\bCS[0-9_]*\b)", re.IGNORECASE,
)
_RISK_WORD_RE = re.compile(
    r"(?:WATCHDOG|\bWDT\b|\bIWDG\b|\bWWDG\b|\bEGR\b|\bRQR\b|"
    r"\bBSRR\b|\bBRR\b|\bICR\b|\bIFCR\b|\bKR\b|\bKEY\b|"
    r"\bCTRL\b|\bCONTROL\b|\bPOWER\b|\bRESET\b|\bBOOT\b)", re.IGNORECASE,
)


def parse_address(value) -> int | None:
    """Parse a decimal/hex address without evaluating expressions."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value if value >= 0 else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|\d+)", text):
        return None
    try:
        parsed = int(text, 0)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


def _register_write_risk(reg: dict, *, board_nets: list[str]) -> tuple[bool, str, str]:
    name = str(reg.get("name") or reg.get("field_name") or "")
    desc = str(reg.get("desc") or "")
    category = str(reg.get("category") or "")
    modified = str(reg.get("modified_write") or "")
    access = str(reg.get("access") or "").upper()
    if modified in _WRITE_ACTIONS or modified.lower() in {x.lower() for x in _WRITE_ACTIONS}:
        return True, "modifiedWriteValues", f"写入会触发 SVD modifiedWriteValues={modified}"
    if access == "WO":
        return True, "write_only", "目标寄存器标记为 write-only，写入不可逆地触发硬件动作"
    if _RISK_WORD_RE.search(name) or _RISK_WORD_RE.search(desc) or category.lower() in {
        "watchdog", "clock", "security", "syscon",
    }:
        return True, "register_semantics", "寄存器名称或说明包含复位、电源、看门狗或控制动作语义"
    physical = [n for n in board_nets if _PHYSICAL_NET_RE.search(str(n))]
    if physical and category.lower() in {"gpio", "syscon", "clock", "security", "periph"}:
        return True, "board_net", "对应板图网络包含复位、电源、启动或安全器件控制信号"
    return False, "", ""


def find_write_side_effects(
    hwmap: dict | None,
    addr,
    length: int = 1,
    *,
    family: str = "",
    board_pins: dict | None = None,
) -> list[dict]:
    """Return write-side hardware effects overlapping an address range.

    Only explicit metadata or conservative register/net heuristics produce a
    hit.  Unknown addresses are left to the caller's normal debug policy and
    are never labeled as a physical side effect.
    """
    parsed = parse_address(addr)
    if parsed is None:
        return []
    span = max(1, min(int(length or 1), 65536))
    end = parsed + span
    pin_map = {str(k).upper(): [str(x) for x in (v or [])] for k, v in (board_pins or {}).items()}
    hits: list[dict] = []
    seen: set[tuple[int, str]] = set()
    if isinstance(hwmap, dict):
        for periph in (hwmap.get("peripherals") or ()):
            if not isinstance(periph, dict):
                continue
            pname = str(periph.get("name") or periph.get("label") or "")
            category = str(periph.get("category") or "periph")
            nets = pin_map.get(pname.upper(), [])
            for reg in (periph.get("regs") or ()):
                if not isinstance(reg, dict) or not isinstance(reg.get("addr"), int):
                    continue
                raddr = reg["addr"]
                rsize = max(1, int(reg.get("size") or 4))
                if raddr >= end or raddr + rsize <= parsed:
                    continue
                enriched = dict(reg)
                enriched.setdefault("name", f"{pname}_{reg.get('field_name') or ''}")
                enriched.setdefault("category", category)
                risky, reason, detail = _register_write_risk(enriched, board_nets=nets)
                if not risky:
                    continue
                key = (raddr, str(enriched.get("name") or ""))
                if key in seen:
                    continue
                seen.add(key)
                hits.append({
                    "addr": raddr,
                    "addr_hex": f"0x{raddr:08x}",
                    "name": str(enriched.get("name") or ""),
                    "peripheral": pname,
                    "category": category,
                    "size": rsize,
                    "reason": reason,
                    "detail": detail,
                    "board_nets": nets[:8],
                    "source": enriched.get("side_effect_source") or hwmap.get("kind") or "hwmap",
                })

    # ChipKB has stable register semantics even when a DTS/SVD map is absent.
    # It is intentionally limited to known risky names.  This supplements the
    # active map without turning arbitrary MMIO writes into false positives.
    if family:
        from . import mmio_db
        profile = mmio_db.profile_for(family)
        for reg in (profile or {}).get("reg_details") or ():
            if not isinstance(reg, dict) or not isinstance(reg.get("addr"), int):
                continue
            raddr = reg["addr"]
            rsize = max(1, int(reg.get("size") or 4))
            if raddr >= end or raddr + rsize <= parsed:
                continue
            risky, reason, detail = _register_write_risk(reg, board_nets=[])
            if not risky:
                continue
            key = (raddr, str(reg.get("name") or ""))
            if key in seen:
                continue
            seen.add(key)
            hits.append({
                "addr": raddr,
                "addr_hex": f"0x{raddr:08x}",
                "name": str(reg.get("name") or ""),
                "peripheral": str(reg.get("peripheral") or ""),
                "category": str(reg.get("category") or "periph"),
                "size": rsize,
                "reason": reason,
                "detail": detail,
                "board_nets": [],
                "source": "chip_kb",
            })
    hits.sort(key=lambda row: row["addr"])
    return hits[:32]


def register_name_requires_confirmation(name: str) -> bool:
    """Guard CPU control-register writes that can change execution state."""
    return bool(re.fullmatch(r"(?i)(?:pc|sp|lr|cpsr|xpsr|apsr|ipsr|control|primask|basepri|faultmask)", str(name or "").strip()))
