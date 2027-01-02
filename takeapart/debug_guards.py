"""Side-effect guards shared by the dynamic-debug API and AgentManager.

Combines three sources of hardware truth into one physical write-consequence guard:
  1. CMSIS-SVD register semantics (``modifiedWriteValues``, ``write-only``,
     watchdog/reset/power/clock/security register classes).
  2. ChipKB profile register semantics (when no SVD is loaded).
  3. Schematic netlist multi-hop physical connectivity (``BoardConnectivityIndex``,
     <=3 hops through resistors / ferrite beads / level shifters) fused with
     GPIO bit decoding of the actual written value (e.g. ``BSRR`` / ``ODR``).
"""

from __future__ import annotations

import re
import struct

from . import board_connectivity

_WRITE_ACTIONS = frozenset({
    "onetoClear", "onetoSet", "onetoToggle", "zerotoClear", "zerotoSet",
    "zerotoToggle", "oneToClear", "oneToSet", "oneToToggle", "zeroToClear",
    "zeroToSet", "zeroToToggle",
})
_PHYSICAL_NET_RE = re.compile(
    r"(?:\bRESET\b|\bRST\b|\bPOWER\b|\bPWR\b|\bVDD\b|\bVCC\b|"
    r"\bPMIC\b|\bSEC(?:URE)?\b|\bSE\b|\bBOOT\b|\bSHUTDOWN\b|"
    r"\bENABLE\b|\bEN_[A-Z0-9_]+|\bCS[0-9_]*\b|DEBUG_?EN|DBG_?EN)", re.IGNORECASE,
)
_RISK_WORD_RE = re.compile(
    r"(?:WATCHDOG|\bWDT\b|\bIWDG\b|\bWWDG\b|\bEGR\b|\bRQR\b|"
    r"\bBSRR\b|\bBRR\b|\bICR\b|\bIFCR\b|\bKR\b|\bKEY\b|"
    r"\bCTRL\b|\bCONTROL\b|\bPOWER\b|\bRESET\b|\bBOOT\b|\bOPTCR\b|\bFLASH_CR\b)", re.IGNORECASE,
)
_GPIO_PORT_RE = re.compile(r"^GPIO([A-K]|\d+)$", re.IGNORECASE)
_GPIO_DATA_REGS = frozenset({"BSRR", "BRR", "ODR", "OUT", "OUTSET", "OUTCLR", "DR", "SWPORTA_DR"})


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


def decode_write_u32(write_data: str | bytes | bytearray | int | None,
                     endian: str = "little") -> int | None:
    """Decode the first 32-bit word from hex string or raw write payload."""
    if isinstance(write_data, int) and not isinstance(write_data, bool):
        return write_data & 0xFFFFFFFF
    if isinstance(write_data, (bytes, bytearray)):
        raw = bytes(write_data)
    elif isinstance(write_data, str):
        cleaned = re.sub(r"[^0-9a-fA-F]", "", write_data.strip().removeprefix("0x").removeprefix("0X"))
        if len(cleaned) < 2 or len(cleaned) % 2 != 0:
            return None
        try:
            raw = bytes.fromhex(cleaned[:8])
        except ValueError:
            return None
    else:
        return None
    if not raw:
        return None
    if len(raw) < 4:
        raw = raw + b"\x00" * (4 - len(raw))
    fmt = ">I" if endian == "big" else "<I"
    return struct.unpack_from(fmt, raw, 0)[0]


def decode_gpio_write_bits(reg_name: str, peripheral: str,
                           write_data: str | bytes | bytearray | int | None,
                           endian: str = "little") -> list[int]:
    """Decode which GPIO pin bit(s) a register write affects."""
    word = decode_write_u32(write_data, endian=endian)
    if word is None:
        return []
    pname = str(peripheral or "").strip().upper()
    if not (_GPIO_PORT_RE.match(pname) or "GPIO" in pname or re.fullmatch(r"P[01]", pname)):
        return []
    rname = str(reg_name or "").strip().upper()
    short = rname.split("->")[-1].split("_")[-1]
    if short not in _GPIO_DATA_REGS and rname not in _GPIO_DATA_REGS:
        return []
    bits: list[int] = []
    if short == "BSRR":
        low = word & 0xFFFF
        high = (word >> 16) & 0xFFFF
        mask = low | high
    else:
        mask = word & 0xFFFFFFFF
    max_b = 16 if re.fullmatch(r"GPIO[A-K]", pname) else 32
    for b in range(max_b):
        if mask & (1 << b):
            bits.append(b)
    return bits[:16]


def _pin_label_for_bit(peripheral: str, bit: int) -> str:
    p = str(peripheral or "").strip().upper()
    m = re.fullmatch(r"GPIO([A-K])", p)
    if m:
        return f"P{m.group(1)}{bit}"
    if re.fullmatch(r"P([01])", p):
        return f"{p}.{bit:02d}"
    return f"{p}.{bit}"


def _register_write_risk(reg: dict, *, board_nets: list[str],
                         physical_traces: list[dict] | None = None) -> tuple[bool, str, str]:
    name = str(reg.get("name") or reg.get("field_name") or "")
    desc = str(reg.get("desc") or "")
    category = str(reg.get("category") or "")
    modified = str(reg.get("modified_write") or "")
    access = str(reg.get("access") or "").upper()
    traces = physical_traces or []
    high_traces = [t for t in traces if t.get("risk") == "high"]

    if modified in _WRITE_ACTIONS or modified.lower() in {x.lower() for x in _WRITE_ACTIONS}:
        if traces:
            return (
                True, "modifiedWriteValues",
                f"写入会触发 SVD modifiedWriteValues={modified}，且板图追踪显示：{traces[0]['trace_text']}（{traces[0]['reason']}）",
            )
        return True, "modifiedWriteValues", f"写入会触发 SVD modifiedWriteValues={modified}"
    if high_traces:
        return (
            True, "board_physical_consequence",
            f"原理图网表追踪命中高风险物理去向：{high_traces[0]['trace_text']}（{high_traces[0]['reason']}）",
        )
    if access == "WO":
        return True, "write_only", "目标寄存器标记为 write-only，写入不可逆地触发硬件动作"
    if _RISK_WORD_RE.search(name) or _RISK_WORD_RE.search(desc) or category.lower() in {
        "watchdog", "clock", "security", "syscon",
    }:
        if traces:
            return (
                True, "register_semantics",
                f"寄存器具有控制/复位/看门狗语义，且关联物理路径：{traces[0]['trace_text']}",
            )
        return True, "register_semantics", "寄存器名称或说明包含复位、电源、看门狗或控制动作语义"
    if traces and category.lower() in {"gpio", "syscon", "clock", "security", "periph"}:
        return (
            True, "board_physical_consequence",
            f"原理图网表追踪显示写入将影响外部引脚或器件：{traces[0]['trace_text']}（{traces[0]['reason']}）",
        )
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
    write_data: str | bytes | bytearray | int | None = None,
    hw_model: dict | None = None,
    connectivity: board_connectivity.BoardConnectivityIndex | None = None,
) -> list[dict]:
    """Return write-side hardware & schematic physical effects overlapping an address range.

    Only explicit metadata, conservative register/net heuristics, or verified
    schematic connectivity traces produce a hit.  Unknown addresses are left
    to the caller's normal debug policy and are never labeled as a physical
    side effect.
    """
    parsed = parse_address(addr)
    if parsed is None:
        return []
    span = max(1, min(int(length or 1), 65536))
    end = parsed + span
    conn = connectivity
    if conn is None and isinstance(hw_model, dict) and hw_model:
        conn = board_connectivity.build_connectivity_index(hw_model)
    pin_map: dict[str, list[str]] = {}
    if conn is not None and conn.available:
        for k, v in conn.board_pins_map().items():
            pin_map[str(k).upper()] = list(v)
    for k, v in (board_pins or {}).items():
        uk = str(k).upper()
        bucket = pin_map.setdefault(uk, [])
        for x in (v or ()):
            sx = str(x)
            if sx and sx not in bucket:
                bucket.append(sx)

    hits: list[dict] = []
    seen: set[tuple[int, str]] = set()

    def _inspect_reg(pname: str, category: str, reg: dict, source: str):
        raddr = reg.get("addr")
        if not isinstance(raddr, int):
            return
        rsize = max(1, int(reg.get("size") or 4))
        if raddr >= end or raddr + rsize <= parsed:
            return
        enriched = dict(reg)
        rname = str(enriched.get("name") or f"{pname}_{enriched.get('field_name') or ''}").strip("_")
        enriched["name"] = rname
        enriched.setdefault("category", category)
        nets = list(pin_map.get(pname.upper(), []))
        affected_bits = decode_gpio_write_bits(
            str(enriched.get("field_name") or rname), pname, write_data,
        )
        affected_pins = [_pin_label_for_bit(pname, b) for b in affected_bits]
        traces = []
        if conn is not None and conn.available and pname:
            traces = conn.trace_peripheral_write(pname, bits=affected_bits or None)
        risky, reason, detail = _register_write_risk(
            enriched, board_nets=nets, physical_traces=traces,
        )
        if not risky:
            return
        key = (raddr, rname)
        if key in seen:
            return
        seen.add(key)
        physical_summary = ""
        if traces:
            pin_tag = f" ({', '.join(affected_pins)})" if affected_pins else ""
            physical_summary = f"{rname}{pin_tag}: {traces[0]['trace_text']} ({traces[0]['reason']})"
        elif affected_pins and nets:
            physical_summary = f"{rname} ({', '.join(affected_pins)}) -> {nets[0]}"
        hits.append({
            "addr": raddr,
            "addr_hex": f"0x{raddr:08x}",
            "name": rname,
            "peripheral": pname,
            "category": category,
            "size": rsize,
            "reason": reason,
            "detail": detail,
            "affected_bits": affected_bits,
            "affected_pins": affected_pins,
            "board_nets": nets[:8],
            "physical_traces": traces[:6],
            "physical_summary": physical_summary,
            "source": enriched.get("side_effect_source") or source,
        })

    if isinstance(hwmap, dict):
        hkind = str(hwmap.get("kind") or "hwmap")
        for periph in (hwmap.get("peripherals") or ()):
            if not isinstance(periph, dict):
                continue
            pname = str(periph.get("name") or periph.get("label") or "")
            category = str(periph.get("category") or "periph")
            for reg in (periph.get("regs") or ()):
                if isinstance(reg, dict):
                    _inspect_reg(pname, category, reg, hkind)

    if family:
        from . import mmio_db
        profile = mmio_db.profile_for(family)
        for reg in (profile or {}).get("reg_details") or ():
            if isinstance(reg, dict):
                _inspect_reg(
                    str(reg.get("peripheral") or ""),
                    str(reg.get("category") or "periph"),
                    reg,
                    "chip_kb",
                )

    hits.sort(key=lambda row: row["addr"])
    return hits[:32]


def register_name_requires_confirmation(name: str) -> bool:
    """Guard CPU control-register writes that can change execution state."""
    return bool(re.fullmatch(
        r"(?i)(?:pc|sp|lr|cpsr|xpsr|apsr|ipsr|control|primask|basepri|faultmask)",
        str(name or "").strip(),
    ))
