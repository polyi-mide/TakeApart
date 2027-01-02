"""Peripheral Access Fingerprint Bidirectional Index (Function <-> Peripheral/Register).

Connects three already-present TakeApart capabilities into one auditable index:
  1. CMSIS-SVD / DeviceTree / ChipKB peripheral & register maps (including
     ``read_sensitive`` / ``readAction`` side-effect metadata).
  2. Bounded CFG + reaching-definition constant/base+offset recovery over
     ``cfg_core.analyze_bytes`` (works with zero Ghidra dependency across
     ARM/Thumb, ARM64, RISC-V, and x86/x86-64).
  3. Ghidra MMIO xref summaries & schematic/PCB board net mappings.

Every cross-layer MMIO -> SVD/peripheral join respects the active
``address_space`` assumption: until the load base is verified by an analyst or
runtime debugger, join confidence is explicitly capped and never promoted to
``confirmed``.
"""

from __future__ import annotations

import re
import struct

from . import chip_kb
from .safe_text import safe_text, safe_int, safe_float

SCHEMA_VERSION = "1.0"
MAX_ACCESSES = 1024
MAX_UNRESOLVED = 256
MAX_PROP_ITERS = 8
MAX_REG_VALS = 4

# Stack/frame/zero registers excluded from ``base_unresolved`` escalation noise.
_STACK_OR_ZERO_REGS = frozenset({
    "sp", "fp", "lr", "pc", "rsp", "rbp", "esp", "ebp", "rip",
    "x29", "x30", "x31", "w29", "w30", "xzr", "wzr",
    "zero", "x0_zero", "s0", "ra", "tp",
})
_PARAM_REGS = frozenset({
    "r0", "r1", "r2", "r3",
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
    "w0", "w1", "w2", "w3",
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
    "rdi", "rsi", "rdx", "rcx", "r8", "r9", "edi", "esi", "edx", "ecx",
})
_GOT_REGS = frozenset({"gp", "r9", "sb", "ebx", "rbx", "r12"})


def _is_plausible_mmio_addr(addr: int) -> bool:
    if not isinstance(addr, int) or addr < 0:
        return False
    return (
        0x40000000 <= addr < 0x70000000
        or 0xE0000000 <= addr < 0xE0100000
        or 0xF0000000 <= addr <= 0xFFFFFFFF
        or 0x10000000 <= addr < 0x18000000
    )

# Confidence caps enforced by address-space verification status.
CAP_CONFIRMED_RUNTIME = 1.0
CAP_ANALYST_VERIFIED = 0.96
CAP_UNVERIFIED_STATIC = 0.65
CAP_UNSPECIFIED_BASE = 0.45
CAP_REFUTED = 0.20

_LOAD_MNEMONICS = frozenset({
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd", "ldr.w", "ldrb.w", "ldrh.w",
    "ldur", "ldurb", "ldurh",
    "lw", "lh", "lb", "lhu", "lbu", "ld", "lwu", "c.lw", "c.ld", "c.lwsp", "c.ldsp",
})
_STORE_MNEMONICS = frozenset({
    "str", "strb", "strh", "strd", "str.w", "strb.w", "strh.w",
    "stur", "sturb", "sturh",
    "sw", "sh", "sb", "sd", "c.sw", "c.sd", "c.swsp", "c.sdsp",
})

_RE_BRACKET_MEM = re.compile(
    r"\[\s*([A-Za-z][A-Za-z0-9_]*)(?:\s*,\s*#?\s*([+-]?(?:0x[0-9a-fA-F]+|\d+)))?\s*\]"
)
_RE_X86_MEM = re.compile(
    r"\[\s*([A-Za-z][A-Za-z0-9_]*)\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]"
)
_RE_X86_ABS_MEM = re.compile(r"\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]")
_RE_RISCV_MEM = re.compile(r"([+-]?(?:0x[0-9a-fA-F]+|\d+))\s*\(\s*([A-Za-z][A-Za-z0-9_]*)\s*\)")
_RE_IMM = re.compile(r"^#?([+-]?(?:0x[0-9a-fA-F]+|\d+))$")
_RE_REG = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_GPIO_PORT_RE = re.compile(r"^GPIO([A-K])$", re.IGNORECASE)


def address_space_confidence_cap(address_space: dict | None) -> tuple[float, str, str]:
    """Return ``(max_confidence, cap_reason, normalized_status)`` for an address space."""
    if not isinstance(address_space, dict) or not address_space:
        return (
            CAP_UNSPECIFIED_BASE,
            "未提供地址空间假设，MMIO→外设关联置信度已封顶（不可标为 confirmed）",
            "unspecified",
        )
    ver = safe_text(address_space.get("verification_status"), 48, strip=True).lower() or "unverified"
    src = safe_text(address_space.get("mapping_source"), 64, strip=True).lower()
    load_base = safe_text(address_space.get("load_base") or address_space.get("link_address"), 64, strip=True)
    if ver == "confirmed_by_runtime":
        return CAP_CONFIRMED_RUNTIME, "", "confirmed_by_runtime"
    if ver == "analyst_verified":
        return CAP_ANALYST_VERIFIED, "", "analyst_verified"
    if ver == "refuted":
        return CAP_REFUTED, "地址空间基址假设已被反驳，相关 MMIO 归属置信度已降级", "refuted"
    if src == "unspecified" or not load_base:
        return (
            CAP_UNSPECIFIED_BASE,
            "未确认静态加载基址，MMIO→外设关联置信度已封顶至 0.45",
            "unspecified",
        )
    return (
        CAP_UNVERIFIED_STATIC,
        f"加载基址 {load_base} 尚未经分析师或运行时确认，MMIO→外设关联置信度封顶至 {CAP_UNVERIFIED_STATIC:.2f}",
        "unverified",
    )


def cap_confidence(raw_confidence: float, address_space: dict | None) -> tuple[float, bool, str, str]:
    """Apply address-space verification cap to a raw confidence score."""
    raw = safe_float(raw_confidence, 0.65, minimum=0.0, maximum=1.0)
    if raw is None:
        raw = 0.65
    cap, reason, status = address_space_confidence_cap(address_space)
    capped = raw > cap or status in ("unverified", "unspecified", "refuted")
    effective = round(min(raw, cap), 3)
    return effective, bool(capped and cap < 0.95), reason if cap < 0.95 else "", status


class RegisterCatalog:
    """Fast physical MMIO address -> Peripheral / Register lookup table."""

    def __init__(self, *, hwmap: dict | None = None, mmio_profile: dict | None = None,
                 board_pins: dict | None = None):
        self.exact: dict[int, dict] = {}
        self.peripherals: list[dict] = []
        self.peripherals_by_name: dict[str, dict] = {}
        self.board_pins: dict[str, list[str]] = {}
        if isinstance(board_pins, dict):
            for k, v in board_pins.items():
                key = safe_text(k, 128, strip=True).upper()
                if key and isinstance(v, (list, tuple)):
                    self.board_pins[key] = [safe_text(x, 160, strip=True) for x in v[:8] if safe_text(x, 160, strip=True)]
        if isinstance(hwmap, dict):
            self._load_hwmap(hwmap)
        if isinstance(mmio_profile, dict):
            self._load_profile(mmio_profile)
        self.peripherals.sort(key=lambda p: (p["base"], -p["size"]))

    def _load_hwmap(self, hwmap: dict):
        kind = safe_text(hwmap.get("kind"), 32, strip=True).lower() or "svd"
        is_svd = kind == "svd"
        for p in (hwmap.get("peripherals") or ()):
            if not isinstance(p, dict):
                continue
            base = p.get("base")
            if not isinstance(base, int) or base < 0:
                continue
            size = max(0x10, int(p.get("size") or 0x400))
            pname = safe_text(p.get("name") or p.get("label"), 128, strip=True)
            if not pname:
                continue
            cat = safe_text(p.get("category"), 48, strip=True) or "periph"
            pentry = {
                "name": pname,
                "base": base,
                "base_hex": f"0x{base:08x}",
                "size": size,
                "category": cat,
                "is_console": bool(p.get("is_console")),
                "svd_defined": is_svd,
                "pins": [safe_text(x, 80, strip=True) for x in (p.get("pins") or ())[:16]],
            }
            self.peripherals.append(pentry)
            self.peripherals_by_name[pname.upper()] = pentry
            for r in (p.get("regs") or ()):
                if not isinstance(r, dict):
                    continue
                raddr = r.get("addr")
                if not isinstance(raddr, int) or raddr < 0:
                    continue
                fname = safe_text(r.get("field_name") or r.get("name"), 128, strip=True)
                sym = safe_text(r.get("name") or f"{pname}_{fname}", 160, strip=True)
                off = int(r.get("offset") if isinstance(r.get("offset"), int) else (raddr - base))
                rsens = bool(r.get("read_sensitive"))
                ract = safe_text(r.get("read_action"), 48, strip=True)
                rse = safe_text(r.get("read_side_effect"), 240, strip=True)
                if not rsens:
                    se = chip_kb.classify_read_sensitive(
                        fname, category=cat, svd_read_action=ract, desc=safe_text(r.get("desc"), 240)
                    )
                    rsens, ract, rse = se["read_sensitive"], se["read_action"], se["read_side_effect"]
                self.exact[raddr] = {
                    "peripheral": pname,
                    "peripheral_base": base,
                    "peripheral_base_hex": f"0x{base:08x}",
                    "register": f"{pname}->{fname}" if fname and not fname.upper().startswith(pname.upper() + "_") else f"{pname}->{fname.split('_', 1)[-1]}",
                    "register_symbol": sym,
                    "field_name": fname,
                    "offset": off,
                    "size": max(1, int(r.get("size") or 4)),
                    "access": safe_text(r.get("access"), 16, strip=True) or "RW",
                    "category": cat,
                    "desc": safe_text(r.get("desc"), 200, strip=True),
                    "svd_defined": is_svd,
                    "catalog_source": "vendor_svd" if is_svd else "dts_template",
                    "read_sensitive": rsens,
                    "read_action": ract,
                    "read_side_effect": rse,
                    "is_console": bool(p.get("is_console")),
                }

    def _load_profile(self, prof: dict):
        prof_source = safe_text(prof.get("catalog_source"), 48, strip=True)
        if not prof_source:
            prof_source = "raw_candidate" if prof.get("inferred_only") else "chip_kb_profile"
        reg_rows = prof.get("reg_details")
        if not reg_rows:
            reg_rows = [
                {"addr": a, "name": n, "peripheral": p, "category": c, "desc": d}
                for a, n, p, c, d in (prof.get("regs") or ())
            ]
        grouped: dict[str, list[dict]] = {}
        for r in reg_rows:
            if not isinstance(r, dict) or not isinstance(r.get("addr"), int):
                continue
            pname = safe_text(r.get("peripheral"), 80, strip=True) or safe_text(r.get("name"), 80).split("_", 1)[0]
            grouped.setdefault(pname, []).append(r)

        for pname, rows in grouped.items():
            min_base = min(r["addr"] for r in rows) & ~0xFF
            if pname.upper() not in self.peripherals_by_name:
                max_addr = max(r["addr"] for r in rows)
                span = max(0x400, ((max_addr - min_base + 0x100) & ~0xFF))
                pentry = {
                    "name": pname,
                    "base": min_base,
                    "base_hex": f"0x{min_base:08x}",
                    "size": span,
                    "category": safe_text(rows[0].get("category"), 48, strip=True) or "periph",
                    "is_console": False,
                    "svd_defined": False,
                    "pins": [],
                }
                self.peripherals.append(pentry)
                self.peripherals_by_name[pname.upper()] = pentry
            base_ref = self.peripherals_by_name[pname.upper()]["base"]
            for r in rows:
                raddr = r["addr"]
                if raddr in self.exact:
                    continue
                sym = safe_text(r.get("name"), 128, strip=True)
                short = sym[len(pname) + 1:] if sym.upper().startswith(pname.upper() + "_") else sym
                cat = safe_text(r.get("category"), 48, strip=True) or "periph"
                rsens = bool(r.get("read_sensitive"))
                ract = safe_text(r.get("read_action"), 48, strip=True)
                rse = safe_text(r.get("read_side_effect"), 240, strip=True)
                if not rsens:
                    se = chip_kb.classify_read_sensitive(
                        short, category=cat, svd_read_action=ract, desc=safe_text(r.get("desc"), 240)
                    )
                    rsens, ract, rse = se["read_sensitive"], se["read_action"], se["read_side_effect"]
                self.exact[raddr] = {
                    "peripheral": pname,
                    "peripheral_base": base_ref,
                    "peripheral_base_hex": f"0x{base_ref:08x}",
                    "register": f"{pname}->{short}",
                    "register_symbol": sym,
                    "field_name": short,
                    "offset": max(0, raddr - base_ref),
                    "size": 4,
                    "access": "RW",
                    "category": cat,
                    "desc": safe_text(r.get("desc"), 200, strip=True),
                    "svd_defined": False,
                    "catalog_source": safe_text(r.get("catalog_source"), 48, strip=True) or prof_source,
                    "read_sensitive": rsens,
                    "read_action": ract,
                    "read_side_effect": rse,
                    "is_console": False,
                }

    def resolve(self, addr: int) -> dict | None:
        if not isinstance(addr, int) or addr < 0:
            return None
        hit = self.exact.get(addr)
        if hit is not None:
            return dict(hit)
        for p in self.peripherals:
            base = p["base"]
            if base <= addr < base + p["size"]:
                off = addr - base
                return {
                    "peripheral": p["name"],
                    "peripheral_base": base,
                    "peripheral_base_hex": p["base_hex"],
                    "register": f"{p['name']}+0x{off:x}",
                    "register_symbol": f"{p['name']}_0x{off:x}",
                    "field_name": f"0x{off:x}",
                    "offset": off,
                    "size": 4,
                    "access": "RW",
                    "category": p["category"],
                    "desc": "",
                    "svd_defined": False,
                    "catalog_source": "vendor_svd" if p.get("svd_defined") else "dts_template",
                    "read_sensitive": False,
                    "read_action": "",
                    "read_side_effect": "",
                    "is_console": p["is_console"],
                }
        return None

    def nets_for(self, peripheral_name: str, gpio_bits: list[int] | None = None) -> list[str]:
        pname = safe_text(peripheral_name, 128, strip=True).upper()
        nets = list(self.board_pins.get(pname) or [])
        if gpio_bits:
            m = _GPIO_PORT_RE.match(pname)
            if m:
                port = m.group(1).upper()
                pin_tags = [f"P{port}{b}" for b in gpio_bits if 0 <= b <= 31]
                # Promote board nets mentioning exact pin (e.g. PB3) to the front.
                prioritized = [n for n in nets if any(tag in n.upper() for tag in pin_tags)]
                rest = [n for n in nets if n not in prioritized]
                nets = prioritized + rest
        return nets[:8]


def _parse_int_tok(tok: str) -> int | None:
    s = tok.strip().lstrip("#").strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _split_operands(op_str: str) -> list[str]:
    out = []
    cur = []
    depth = 0
    for ch in op_str or "":
        if ch in "[({":
            depth += 1
        elif ch in "])}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                out.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _read_u32(raw_bytes: bytes, raw_base: int, target_addr: int, endian: str = "little") -> int | None:
    if not raw_bytes or target_addr < raw_base:
        return None
    off = target_addr - raw_base
    if off < 0 or off + 4 > len(raw_bytes):
        return None
    fmt = ">I" if endian == "big" else "<I"
    return struct.unpack_from(fmt, raw_bytes, off)[0]


def _decode_gpio_bits(reg_field: str, value: int | None, peripheral: str) -> list[int]:
    if value is None or not isinstance(value, int):
        return []
    fname = safe_text(reg_field, 48, strip=True).upper()
    if not _GPIO_PORT_RE.match(safe_text(peripheral, 48, strip=True)) and "GPIO" not in peripheral.upper():
        return []
    if fname not in {"BSRR", "BRR", "ODR", "OUT", "OUTSET", "OUTCLR"}:
        return []
    bits = []
    mask = value & 0xFFFF
    if fname == "BSRR" and mask == 0:
        # Upper 16 bits of STM32 BSRR reset pins 0..15.
        mask = (value >> 16) & 0xFFFF
    for b in range(16):
        if mask & (1 << b):
            bits.append(b)
    return bits[:8]


def _step_insn_env(insn: dict, env: dict[str, set[int]], *, raw_bytes: bytes, raw_base: int,
                   arch: str, endian: str) -> list[dict]:
    """Update register constant map for one instruction and return any MMIO accesses observed."""
    mn = safe_text(insn.get("mnemonic"), 40, strip=True).lower()
    op_str = safe_text(insn.get("op_str"), 240, strip=True)
    ops = _split_operands(op_str)
    addr = safe_int(insn.get("address"), 0, minimum=0) or 0
    size = safe_int(insn.get("size"), 2, minimum=1, maximum=16) or 2
    arch_low = safe_text(arch, 48, strip=True).lower()
    is_thumb = "thumb" in arch_low or "v7-m" in arch_low or "cortex" in arch_low
    is_arm32 = arch_low in {"arm", "arm32"}
    is_x86 = "x86" in arch_low or "amd64" in arch_low or "x64" in arch_low
    is_riscv = "riscv" in arch_low or "rv32" in arch_low or "rv64" in arch_low
    is_arm64 = "arm64" in arch_low or "aarch64" in arch_low

    mem_ops: list[dict] = []

    def _get_vals(reg_name: str) -> set[int]:
        r = reg_name.strip().lower()
        return set(env.get(r) or ())

    def _set_vals(reg_name: str, vals: set[int]):
        r = reg_name.strip().lower()
        if not r:
            return
        clean = {v & 0xFFFFFFFFFFFFFFFF for v in vals if isinstance(v, int)}
        if clean and len(clean) <= MAX_REG_VALS:
            env[r] = clean
        else:
            env.pop(r, None)

    def _clear_written():
        for w in (insn.get("writes") or ()):
            wn = safe_text(w, 40, strip=True).lower()
            if wn and wn != "[memory]":
                env.pop(wn, None)

    # 1. Detect memory loads & stores and resolve [base + offset] via reaching-def constants.
    if mn in _LOAD_MNEMONICS or mn in _STORE_MNEMONICS or (is_x86 and mn.startswith("mov") and "[" in op_str):
        is_load = mn in _LOAD_MNEMONICS
        is_store = mn in _STORE_MNEMONICS
        dest_or_src_reg = ""
        mem_text = ""
        if is_x86 and len(ops) >= 2:
            if "[" in ops[0]:
                is_store, is_load = True, False
                mem_text, dest_or_src_reg = ops[0], ops[1]
            elif "[" in ops[1]:
                is_load, is_store = True, False
                dest_or_src_reg, mem_text = ops[0], ops[1]
        elif len(ops) >= 2:
            dest_or_src_reg = ops[0].strip().lower()
            mem_text = ops[1].strip()

        # (a) ARM/Thumb PC-relative literal pool load: ldr r0, [pc, #0x14]
        if is_load and (is_thumb or is_arm32) and mem_text:
            m_lit = _RE_BRACKET_MEM.search(mem_text)
            if m_lit and m_lit.group(1).lower() == "pc":
                disp = _parse_int_tok(m_lit.group(2) or "0") or 0
                pc_base = ((addr + 4) & ~3) if is_thumb else (addr + 8)
                pool_addr = pc_base + disp
                word = _read_u32(raw_bytes, raw_base, pool_addr, endian)
                if word is not None and _RE_REG.match(dest_or_src_reg):
                    _set_vals(dest_or_src_reg, {word})
                    # Also record as address_ref if this literal itself points to MMIO.
                    mem_ops.append({
                        "target_addr": word,
                        "access_type": "address_ref",
                        "base_register": "pc",
                        "disp": disp,
                        "written_value": None,
                    })
                    return mem_ops
            elif mem_text.startswith("#") or _RE_IMM.match(mem_text):
                # Capstone sometimes formats Thumb literal pool loads as ``ldr r0, #0x8000020``
                pool_addr = _parse_int_tok(mem_text)
                if pool_addr is not None:
                    word = _read_u32(raw_bytes, raw_base, pool_addr, endian)
                    if word is not None and _RE_REG.match(dest_or_src_reg):
                        _set_vals(dest_or_src_reg, {word})
                        mem_ops.append({
                            "target_addr": word,
                            "access_type": "address_ref",
                            "base_register": "pc",
                            "disp": 0,
                            "written_value": None,
                        })
                        return mem_ops

        # (b) General [base, #disp] / disp(base) / [base + disp] / [abs]
        base_reg = ""
        disp = 0
        abs_addr = None
        if mem_text:
            m_rv = _RE_RISCV_MEM.search(mem_text) if is_riscv else None
            m_x86 = _RE_X86_MEM.search(mem_text) if is_x86 else None
            m_x86_abs = _RE_X86_ABS_MEM.search(mem_text) if is_x86 else None
            m_arm = _RE_BRACKET_MEM.search(mem_text)
            if m_rv:
                disp = _parse_int_tok(m_rv.group(1)) or 0
                base_reg = m_rv.group(2).lower()
            elif m_x86:
                base_reg = m_x86.group(1).lower()
                if m_x86.group(3):
                    dval = _parse_int_tok(m_x86.group(3)) or 0
                    disp = -dval if m_x86.group(2) == "-" else dval
            elif m_x86_abs:
                abs_addr = _parse_int_tok(m_x86_abs.group(1))
            elif m_arm:
                base_reg = m_arm.group(1).lower()
                disp = _parse_int_tok(m_arm.group(2) or "0") or 0

        written_val = None
        if is_store and dest_or_src_reg:
            imm_w = _parse_int_tok(dest_or_src_reg)
            if imm_w is not None:
                written_val = imm_w
            else:
                src_vals = _get_vals(dest_or_src_reg)
                if len(src_vals) == 1:
                    written_val = next(iter(src_vals))

        if abs_addr is not None:
            mem_ops.append({
                "target_addr": abs_addr,
                "access_type": "write" if is_store else "read",
                "base_register": "abs",
                "disp": 0,
                "written_value": written_val,
            })
        elif base_reg:
            bvals = sorted(_get_vals(base_reg))
            if bvals:
                for bval in bvals:
                    taddr = (bval + disp) & 0xFFFFFFFFFFFFFFFF
                    mem_ops.append({
                        "target_addr": taddr,
                        "access_type": "write" if is_store else "read",
                        "base_register": base_reg,
                        "disp": disp,
                        "written_value": written_val,
                    })
            elif base_reg not in _STACK_OR_ZERO_REGS:
                reason = (
                    "param_base" if base_reg in _PARAM_REGS else (
                        "got_indirect" if base_reg in _GOT_REGS else "base_unresolved"
                    )
                )
                expr = f"[{base_reg} + 0x{disp:x}]" if disp >= 0 else f"[{base_reg} - 0x{-disp:x}]"
                mem_ops.append({
                    "unresolved": True,
                    "access_type": "write" if is_store else "read",
                    "base_register": base_reg,
                    "disp": disp,
                    "expression": expr,
                    "reason": reason,
                    "written_value": written_val,
                })

        if is_load and dest_or_src_reg:
            env.pop(dest_or_src_reg.strip().lower(), None)
        return mem_ops

    # 2. Constant formation & arithmetic propagation
    cw = insn.get("constant_write")
    if isinstance(cw, dict) and cw.get("register") is not None and cw.get("value") is not None:
        reg = safe_text(cw.get("register"), 40, strip=True).lower()
        val = safe_int(cw.get("value"), None, minimum=0)
        if reg and val is not None:
            if mn == "lui" and is_riscv and val < 0x100000:
                val = (val << 12) & 0xFFFFFFFF
            elif mn in {"movt", "movt.w"}:
                prev = _get_vals(reg)
                if prev:
                    _set_vals(reg, {((val & 0xFFFF) << 16) | (pv & 0xFFFF) for pv in prev})
                    return mem_ops
            _set_vals(reg, {val})
            return mem_ops

    if mn in {"movt", "movt.w"} and len(ops) >= 2:
        reg = ops[0].strip().lower()
        hi = _parse_int_tok(ops[1])
        prev = _get_vals(reg)
        if hi is not None and prev:
            _set_vals(reg, {((hi & 0xFFFF) << 16) | (pv & 0xFFFF) for pv in prev})
            return mem_ops

    if mn in {"movk"} and len(ops) >= 2:
        reg = ops[0].strip().lower()
        imm = _parse_int_tok(ops[1])
        shift = 0
        if len(ops) >= 3:
            m_sh = re.search(r"lsl\s+#?(\d+)", ops[2], re.IGNORECASE)
            if m_sh:
                shift = int(m_sh.group(1))
        prev = _get_vals(reg)
        if imm is not None and prev and shift in (0, 16, 32, 48):
            mask = ~(0xFFFF << shift) & 0xFFFFFFFFFFFFFFFF
            _set_vals(reg, {(pv & mask) | ((imm & 0xFFFF) << shift) for pv in prev})
            return mem_ops

    if mn in {"movw", "movw.w", "mov", "movs", "movz", "li", "lui", "adrp", "adr"} and len(ops) >= 2:
        dst = ops[0].strip().lower()
        imm = _parse_int_tok(ops[1])
        if imm is not None and _RE_REG.match(dst):
            if mn == "lui" and is_riscv and imm < 0x100000:
                imm = (imm << 12) & 0xFFFFFFFF
            elif mn == "adrp" and is_arm64:
                # Capstone formats resolved ADRP target as an absolute page address
                # when base is set, or as a small page-aligned relative delta when
                # base is 0; synthesize against the instruction's PC page if relative.
                if (imm & 0xFFF) == 0 and imm >= 0x1000:
                    imm = imm & ~0xFFF
                else:
                    imm = ((addr & ~0xFFF) + (imm << 12)) & 0xFFFFFFFFFFFFFFFF
            elif mn == "adr" and is_arm64:
                if abs(imm) < 0x100000 and addr >= 0x100000:
                    imm = (addr + imm) & 0xFFFFFFFFFFFFFFFF
            _set_vals(dst, {imm})
            return mem_ops
        src_r = ops[1].strip().lower()
        if _RE_REG.match(dst) and _RE_REG.match(src_r) and mn in {"mov", "movs", "mv", "c.mv"}:
            vals = _get_vals(src_r)
            if vals:
                _set_vals(dst, vals)
            else:
                env.pop(dst, None)
            return mem_ops

    if mn in {"add", "adds", "addi", "add.w", "addw", "c.addi", "sub", "subs", "sub.w", "orr", "orrs", "ori", "or"}:
        is_sub = mn.startswith("sub")
        is_or = mn.startswith("or")
        dst = ops[0].strip().lower() if ops else ""
        if len(ops) == 3:
            src_r = ops[1].strip().lower()
            rhs_tok = ops[2].strip()
        elif len(ops) == 2:
            src_r = dst
            rhs_tok = ops[1].strip()
        else:
            src_r, rhs_tok = "", ""
        imm = _parse_int_tok(rhs_tok)
        if _RE_REG.match(dst) and _RE_REG.match(src_r) and imm is not None:
            svals = _get_vals(src_r)
            if svals:
                if is_sub:
                    _set_vals(dst, {(v - imm) & 0xFFFFFFFFFFFFFFFF for v in svals})
                elif is_or:
                    _set_vals(dst, {(v | imm) & 0xFFFFFFFFFFFFFFFF for v in svals})
                else:
                    _set_vals(dst, {(v + imm) & 0xFFFFFFFFFFFFFFFF for v in svals})
                return mem_ops
        elif _RE_REG.match(dst) and _RE_REG.match(src_r) and _RE_REG.match(rhs_tok):
            # Support known-constant reg + reg / reg - reg / reg | reg (e.g. ``adds r0, r0, r1``).
            svals = _get_vals(src_r)
            rvals = _get_vals(rhs_tok.lower())
            if svals and rvals:
                combined = set()
                for v1 in svals:
                    for v2 in rvals:
                        if is_sub:
                            combined.add((v1 - v2) & 0xFFFFFFFFFFFFFFFF)
                        elif is_or:
                            combined.add((v1 | v2) & 0xFFFFFFFFFFFFFFFF)
                        else:
                            combined.add((v1 + v2) & 0xFFFFFFFFFFFFFFFF)
                _set_vals(dst, combined)
                return mem_ops

    if mn in {"lsl", "lsls", "slli", "shl"} and len(ops) >= 2:
        dst = ops[0].strip().lower()
        src_r = ops[1].strip().lower() if len(ops) == 3 else dst
        sh = _parse_int_tok(ops[-1])
        svals = _get_vals(src_r) if _RE_REG.match(src_r) else set()
        if _RE_REG.match(dst) and sh is not None and 0 <= sh < 64 and svals:
            _set_vals(dst, {(v << sh) & 0xFFFFFFFFFFFFFFFF for v in svals})
            return mem_ops

    # Calls clobber caller-saved state conservatively.
    if insn.get("kind") == "call":
        for clob in ("r0", "r1", "r2", "r3", "x0", "x1", "x2", "x3", "a0", "a1", "eax", "rax"):
            env.pop(clob, None)
        return mem_ops

    _clear_written()
    return mem_ops


def analyze_cfg_mmio_accesses(
    cfg_graph: dict,
    *,
    catalog: RegisterCatalog,
    function_name: str = "subroutine",
    function_ea: int | None = None,
    raw_bytes: bytes = b"",
    raw_base: int | None = None,
    address_space: dict | None = None,
    endian: str = "little",
    unresolved_out: list[dict] | None = None,
) -> list[dict]:
    """Recover normalized peripheral/register accesses from one ``cfg_core`` graph."""
    if not isinstance(cfg_graph, dict) or not cfg_graph.get("decoder_available"):
        return []
    instructions = cfg_graph.get("instructions") or []
    blocks = cfg_graph.get("blocks") or []
    edges = cfg_graph.get("edges") or []
    if not instructions or not blocks:
        return []

    arch = safe_text(cfg_graph.get("arch"), 64, strip=True)
    fn_ea = function_ea if function_ea is not None else safe_int(cfg_graph.get("entry"), 0, minimum=0)
    rbase = raw_base if raw_base is not None else (safe_int(cfg_graph.get("base"), 0, minimum=0) or 0)
    by_iid = {row.get("evidence_id"): row for row in instructions if isinstance(row, dict) and row.get("evidence_id")}
    block_by_id = {b.get("evidence_id"): b for b in blocks if isinstance(b, dict) and b.get("evidence_id")}
    preds: dict[str, list[str]] = {bid: [] for bid in block_by_id}
    for e in edges:
        if isinstance(e, dict) and e.get("source") in block_by_id and e.get("target") in block_by_id:
            if e["source"] not in preds[e["target"]]:
                preds[e["target"]].append(e["source"])

    def merge_envs(envs: list[dict[str, set[int]]]) -> dict[str, set[int]]:
        merged: dict[str, set[int]] = {}
        for env in envs:
            for reg, vals in env.items():
                bucket = merged.setdefault(reg, set())
                bucket.update(vals)
                if len(bucket) > MAX_REG_VALS:
                    merged[reg] = set()
        return {k: v for k, v in merged.items() if v}

    # Bounded fixed-point propagation of known register constants over the CFG.
    in_env: dict[str, dict[str, set[int]]] = {bid: {} for bid in block_by_id}
    out_env: dict[str, dict[str, set[int]]] = {bid: {} for bid in block_by_id}
    for _ in range(MAX_PROP_ITERS):
        changed = False
        for blk in blocks:
            bid = blk.get("evidence_id")
            if bid not in block_by_id:
                continue
            cur_in = merge_envs([out_env[p] for p in preds.get(bid, ())])
            if cur_in != in_env[bid]:
                in_env[bid] = cur_in
                changed = True
            env = {k: set(v) for k, v in cur_in.items()}
            for iid in blk.get("instructions") or ():
                insn = by_iid.get(iid)
                if insn:
                    _step_insn_env(insn, env, raw_bytes=raw_bytes, raw_base=rbase, arch=arch, endian=endian)
            if env != out_env[bid]:
                out_env[bid] = env
                changed = True
        if not changed:
            break

    # Final pass: collect normalized MMIO register accesses AND explicit unresolved
    # base/catalog candidates so nothing is silently dropped on optimized/bare-metal code.
    hits: list[dict] = []
    seen: set[tuple[int, int, str]] = set()
    seen_unresolved: set[tuple[int, str, str]] = set()
    fn_disp = safe_text(function_name, 160, strip=True) or "subroutine"
    fn_hex = f"0x{fn_ea:x}" if fn_ea is not None else ""
    for blk in blocks:
        bid = blk.get("evidence_id")
        env = {k: set(v) for k, v in in_env.get(bid, {}).items()}
        for iid in blk.get("instructions") or ():
            insn = by_iid.get(iid)
            if not insn:
                continue
            insn_ea = safe_int(insn.get("address"), 0, minimum=0) or 0
            events = _step_insn_env(insn, env, raw_bytes=raw_bytes, raw_base=rbase, arch=arch, endian=endian)
            for ev in events:
                if ev.get("unresolved"):
                    if unresolved_out is not None and len(unresolved_out) < MAX_UNRESOLVED:
                        ukey = (insn_ea, str(ev.get("base_register") or ""), str(ev.get("reason") or ""))
                        if ukey not in seen_unresolved:
                            seen_unresolved.add(ukey)
                            unresolved_out.append({
                                "function_name": fn_disp,
                                "function_ea": fn_ea,
                                "function_ea_hex": fn_hex,
                                "insn_ea": insn_ea,
                                "insn_ea_hex": f"0x{insn_ea:x}",
                                "insn_text": safe_text(insn.get("text"), 160, strip=True),
                                "access_type": ev.get("access_type") or "read",
                                "base_register": ev.get("base_register") or "",
                                "disp": int(ev.get("disp") or 0),
                                "expression": ev.get("expression") or "",
                                "candidate_mmio": "",
                                "reason": ev.get("reason") or "base_unresolved",
                                "decoder": "bounded_cfg",
                                "next_provider": "ghidra_pcode",
                                "status": "pending",
                                "provenance": "unknown",
                            })
                    continue
                taddr = ev["target_addr"]
                resolved = catalog.resolve(taddr)
                if not resolved:
                    if (unresolved_out is not None and len(unresolved_out) < MAX_UNRESOLVED
                            and ev.get("access_type") in ("read", "write")
                            and _is_plausible_mmio_addr(taddr)):
                        ukey = (insn_ea, f"0x{taddr:08x}", "catalog_unmapped")
                        if ukey not in seen_unresolved:
                            seen_unresolved.add(ukey)
                            unresolved_out.append({
                                "function_name": fn_disp,
                                "function_ea": fn_ea,
                                "function_ea_hex": fn_hex,
                                "insn_ea": insn_ea,
                                "insn_ea_hex": f"0x{insn_ea:x}",
                                "insn_text": safe_text(insn.get("text"), 160, strip=True),
                                "access_type": ev.get("access_type") or "read",
                                "base_register": ev.get("base_register") or "",
                                "disp": int(ev.get("disp") or 0),
                                "expression": f"0x{taddr:08x}",
                                "candidate_mmio": f"0x{taddr:08x}",
                                "reason": "catalog_unmapped",
                                "decoder": "bounded_cfg",
                                "next_provider": "chip_kb_or_user_reg_table",
                                "status": "pending",
                                "provenance": "inferred",
                            })
                    continue
                atype = ev["access_type"]
                key = (insn_ea, taddr, atype)
                if key in seen:
                    continue
                seen.add(key)
                cat_src = safe_text(resolved.get("catalog_source"), 48, strip=True) or (
                    "vendor_svd" if resolved["svd_defined"] else "chip_kb_profile"
                )
                if cat_src == "raw_candidate":
                    raw_conf = 0.36
                elif cat_src == "ip_template_inferred":
                    raw_conf = 0.54
                elif resolved["svd_defined"] and atype in ("read", "write"):
                    raw_conf = 0.86
                elif cat_src == "user_reg_table" and atype in ("read", "write"):
                    raw_conf = 0.80
                else:
                    raw_conf = 0.76 if atype in ("read", "write") else 0.62
                eff_conf, capped, cap_reason, as_status = cap_confidence(raw_conf, address_space)
                gpio_bits = _decode_gpio_bits(resolved["field_name"], ev.get("written_value"), resolved["peripheral"])
                ver_status = "unverified"
                if as_status == "refuted":
                    ver_status = "refuted"
                hits.append({
                    "function_name": fn_disp,
                    "function_ea": fn_ea,
                    "function_ea_hex": fn_hex,
                    "insn_ea": insn_ea,
                    "insn_ea_hex": f"0x{insn_ea:x}",
                    "insn_text": safe_text(insn.get("text"), 160, strip=True),
                    "peripheral": resolved["peripheral"],
                    "peripheral_base_hex": resolved["peripheral_base_hex"],
                    "register": resolved["register"],
                    "register_symbol": resolved["register_symbol"],
                    "field_name": resolved["field_name"],
                    "offset": resolved["offset"],
                    "offset_hex": f"0x{resolved['offset']:x}",
                    "mmio_addr": taddr,
                    "mmio_hex": f"0x{taddr:08x}",
                    "access_type": atype,
                    "base_register": ev["base_register"],
                    "written_value": f"0x{ev['written_value']:x}" if isinstance(ev.get("written_value"), int) else "",
                    "gpio_bits": gpio_bits,
                    "category": resolved["category"],
                    "svd_defined": bool(resolved["svd_defined"]),
                    "catalog_source": cat_src,
                    "read_sensitive": bool(resolved["read_sensitive"]),
                    "read_action": resolved["read_action"],
                    "read_side_effect": resolved["read_side_effect"],
                    "board_nets": catalog.nets_for(resolved["peripheral"], gpio_bits),
                    "source": "cfg_reaching_def",
                    "provenance": "inferred",
                    "confidence": eff_conf,
                    "raw_confidence": raw_conf,
                    "confidence_capped": capped,
                    "confidence_cap_reason": cap_reason,
                    "verification_status": ver_status,
                    "address_space_status": as_status,
                })
                if len(hits) >= MAX_ACCESSES:
                    return hits
    return hits


def _project_bidirectional(accesses: list[dict], unresolved: list[dict], *,
                           as_status: str, cap: float, cap_reason: str,
                           sources_used: set[str], truncated: bool) -> dict:
    fn_map: dict[str, dict] = {}
    periph_map: dict[str, dict] = {}

    for acc in accesses:
        fkey = acc["function_ea_hex"] or acc["function_name"]
        f_bucket = fn_map.setdefault(fkey, {
            "function_name": acc["function_name"],
            "function_ea": acc["function_ea"],
            "function_ea_hex": acc["function_ea_hex"],
            "peripherals": [],
            "access_count": 0,
            "read_sensitive_count": 0,
            "accesses": [],
        })
        if acc["peripheral"] and acc["peripheral"] not in f_bucket["peripherals"]:
            f_bucket["peripherals"].append(acc["peripheral"])
        f_bucket["access_count"] += 1
        if acc["read_sensitive"]:
            f_bucket["read_sensitive_count"] += 1
        f_bucket["accesses"].append(acc)

        pkey = acc["peripheral"] or "MMIO"
        p_bucket = periph_map.setdefault(pkey, {
            "peripheral": pkey,
            "base_hex": acc["peripheral_base_hex"],
            "category": acc["category"],
            "board_nets": list(acc["board_nets"]),
            "function_keys": set(),
            "access_count": 0,
            "read_sensitive_count": 0,
            "registers": {},
        })
        for bn in acc["board_nets"]:
            if bn not in p_bucket["board_nets"] and len(p_bucket["board_nets"]) < 8:
                p_bucket["board_nets"].append(bn)
        p_bucket["function_keys"].add(fkey)
        p_bucket["access_count"] += 1
        if acc["read_sensitive"]:
            p_bucket["read_sensitive_count"] += 1
        rkey = acc["register"] or acc["mmio_hex"]
        r_bucket = p_bucket["registers"].setdefault(rkey, {
            "register": acc["register"],
            "register_symbol": acc["register_symbol"],
            "offset": acc["offset"],
            "offset_hex": acc["offset_hex"],
            "mmio_hex": acc["mmio_hex"],
            "svd_defined": acc["svd_defined"],
            "catalog_source": acc.get("catalog_source") or "",
            "read_sensitive": acc["read_sensitive"],
            "read_action": acc["read_action"],
            "read_side_effect": acc["read_side_effect"],
            "access_types": [],
            "functions": [],
        })
        if acc["access_type"] not in r_bucket["access_types"]:
            r_bucket["access_types"].append(acc["access_type"])
        r_bucket["functions"].append({
            "function_name": acc["function_name"],
            "function_ea": acc["function_ea"],
            "function_ea_hex": acc["function_ea_hex"],
            "insn_ea_hex": acc["insn_ea_hex"],
            "insn_text": acc["insn_text"],
            "access_type": acc["access_type"],
            "written_value": acc["written_value"],
            "gpio_bits": acc["gpio_bits"],
            "source": acc["source"],
            "catalog_source": acc.get("catalog_source") or "",
            "provenance": acc["provenance"],
            "confidence": acc["confidence"],
            "confidence_capped": acc["confidence_capped"],
            "verification_status": acc["verification_status"],
        })

    by_function = sorted(
        fn_map.values(),
        key=lambda x: (-(x["access_count"]), x["function_ea"] if isinstance(x["function_ea"], int) else 0, x["function_name"]),
    )
    by_peripheral = []
    for p in sorted(periph_map.values(), key=lambda x: (x["base_hex"], x["peripheral"])):
        regs_list = sorted(p["registers"].values(), key=lambda r: (r["offset"], r["register"]))
        by_peripheral.append({
            "peripheral": p["peripheral"],
            "base_hex": p["base_hex"],
            "category": p["category"],
            "board_nets": p["board_nets"],
            "function_count": len(p["function_keys"]),
            "access_count": p["access_count"],
            "read_sensitive_count": p["read_sensitive_count"],
            "registers": regs_list,
        })

    reg_keys = {(a["peripheral"], a["register"]) for a in accesses}
    cat_sources = sorted({str(a.get("catalog_source") or "") for a in accesses if a.get("catalog_source")})
    return {
        "schema_version": SCHEMA_VERSION,
        "address_space_status": as_status,
        "confidence_cap": cap,
        "confidence_cap_reason": cap_reason,
        "summary": {
            "accesses_total": len(accesses),
            "functions_total": len(by_function),
            "peripherals_total": len(by_peripheral),
            "registers_total": len(reg_keys),
            "read_sensitive_hits": sum(1 for a in accesses if a["read_sensitive"]),
            "svd_defined_hits": sum(1 for a in accesses if a["svd_defined"]),
            "unresolved_total": len(unresolved),
            "pending_escalation_functions": len({
                u.get("function_ea_hex") or u.get("function_name")
                for u in unresolved if u.get("status") == "pending" and u.get("next_provider") == "ghidra_pcode"
            }),
            "sources": sorted(sources_used),
            "catalog_sources": cat_sources,
        },
        "by_function": by_function,
        "by_peripheral": by_peripheral,
        "accesses": accesses,
        "unresolved_accesses": unresolved[:MAX_UNRESOLVED],
        "truncated": truncated,
    }


def build_mmio_index(
    *,
    hwmap: dict | None = None,
    mmio_profile: dict | None = None,
    board_pins: dict | None = None,
    static_mmio: dict | None = None,
    cfg_functions: list[dict] | None = None,
    address_space: dict | None = None,
    escalated_pcode: list[dict] | None = None,
) -> dict:
    """Build the bidirectional Function <-> Peripheral/Register access fingerprint index."""
    catalog = RegisterCatalog(hwmap=hwmap, mmio_profile=mmio_profile, board_pins=board_pins)
    cap, cap_reason, as_status = address_space_confidence_cap(address_space)
    accesses: list[dict] = []
    unresolved: list[dict] = []
    truncated = False
    sources_used: set[str] = set()

    # 1. Native CFG + reaching-definition normalized base+offset accesses.
    for fn_item in (cfg_functions or ()):
        if not isinstance(fn_item, dict):
            continue
        graph = fn_item.get("graph")
        if not isinstance(graph, dict):
            continue
        fn_hits = analyze_cfg_mmio_accesses(
            graph,
            catalog=catalog,
            function_name=fn_item.get("function_name") or "subroutine",
            function_ea=fn_item.get("function_ea"),
            raw_bytes=fn_item.get("raw_bytes") or b"",
            raw_base=fn_item.get("raw_base"),
            address_space=address_space,
            endian=fn_item.get("endian") or "little",
            unresolved_out=unresolved,
        )
        for h in fn_hits:
            if len(accesses) >= MAX_ACCESSES:
                truncated = True
                break
            accesses.append(h)
            sources_used.add("cfg_reaching_def")

    # 2. Merge Ghidra / static_mmio provider xrefs (avoiding duplicate (fn_ea, mmio_addr)).
    existing_keys = {
        (a.get("function_ea"), a.get("mmio_addr"))
        for a in accesses if a.get("access_type") in ("read", "write")
    }
    if isinstance(static_mmio, dict):
        for item in (static_mmio.get("items") or ()):
            if not isinstance(item, dict):
                continue
            mmio_addr = safe_int(item.get("mmio"), None, minimum=0)
            if mmio_addr is None:
                hex_str = safe_text(item.get("mmio_hex"), 64, strip=True)
                try:
                    mmio_addr = int(hex_str, 0) if hex_str else None
                except ValueError:
                    mmio_addr = None
            resolved = catalog.resolve(mmio_addr) if mmio_addr is not None else None
            pname = safe_text(
                (resolved or {}).get("peripheral") or item.get("peripheral"), 128, strip=True
            ) or safe_text(item.get("register"), 128, strip=True).split("_", 1)[0]
            reg_sym = safe_text(
                (resolved or {}).get("register_symbol") or item.get("register"), 160, strip=True
            )
            reg_disp = safe_text(
                (resolved or {}).get("register") or (f"{pname}->{reg_sym}" if pname and reg_sym else reg_sym),
                160, strip=True,
            )
            cat = safe_text((resolved or {}).get("category") or item.get("category"), 48, strip=True) or "periph"
            rsens = bool((resolved or {}).get("read_sensitive"))
            ract = safe_text((resolved or {}).get("read_action"), 48, strip=True)
            rse = safe_text((resolved or {}).get("read_side_effect"), 240, strip=True)
            if not rsens and reg_sym:
                se = chip_kb.classify_read_sensitive(reg_sym, category=cat, desc=safe_text(item.get("desc"), 240))
                rsens, ract, rse = se["read_sensitive"], se["read_action"], se["read_side_effect"]
            bnets = list(item.get("board_nets") or []) or catalog.nets_for(pname)
            cat_src = (resolved or {}).get("catalog_source") or (
                "vendor_svd" if (resolved or {}).get("svd_defined") else "chip_kb_profile"
            )
            for fn in (item.get("functions") or ())[:16]:
                if not isinstance(fn, dict):
                    continue
                fn_ea = safe_int(fn.get("ea"), None, minimum=0)
                if fn_ea is not None and mmio_addr is not None and (fn_ea, mmio_addr) in existing_keys:
                    continue
                if len(accesses) >= MAX_ACCESSES:
                    truncated = True
                    break
                raw_conf = 0.88 if (resolved and resolved.get("svd_defined")) else 0.80
                eff_conf, capped, c_reason, cur_as = cap_confidence(raw_conf, address_space)
                ver_status = "refuted" if cur_as == "refuted" else "unverified"
                accesses.append({
                    "function_name": safe_text(fn.get("name"), 160, strip=True) or "subroutine",
                    "function_ea": fn_ea,
                    "function_ea_hex": f"0x{fn_ea:x}" if fn_ea is not None else "",
                    "insn_ea": fn_ea,
                    "insn_ea_hex": f"0x{fn_ea:x}" if fn_ea is not None else "",
                    "insn_text": "",
                    "peripheral": pname,
                    "peripheral_base_hex": (resolved or {}).get("peripheral_base_hex") or "",
                    "register": reg_disp,
                    "register_symbol": reg_sym,
                    "field_name": (resolved or {}).get("field_name") or reg_sym,
                    "offset": (resolved or {}).get("offset", 0),
                    "offset_hex": f"0x{(resolved or {}).get('offset', 0):x}",
                    "mmio_addr": mmio_addr,
                    "mmio_hex": f"0x{mmio_addr:08x}" if mmio_addr is not None else safe_text(item.get("mmio_hex"), 64),
                    "access_type": "xref",
                    "base_register": "",
                    "written_value": "",
                    "gpio_bits": [],
                    "category": cat,
                    "svd_defined": bool((resolved or {}).get("svd_defined")),
                    "catalog_source": cat_src,
                    "read_sensitive": rsens,
                    "read_action": ract,
                    "read_side_effect": rse,
                    "board_nets": bnets[:8],
                    "source": "ghidra_xref",
                    "provenance": "provider",
                    "confidence": eff_conf,
                    "raw_confidence": raw_conf,
                    "confidence_capped": capped,
                    "confidence_cap_reason": c_reason,
                    "verification_status": ver_status,
                    "address_space_status": cur_as,
                })
                sources_used.add("ghidra_xref")

    index = _project_bidirectional(
        accesses, unresolved,
        as_status=as_status, cap=cap, cap_reason=cap_reason,
        sources_used=sources_used, truncated=truncated,
    )
    if escalated_pcode:
        index = merge_escalated_accesses(
            index, escalated_pcode, catalog=catalog, address_space=address_space,
        )
    return index


def merge_escalated_accesses(
    index: dict,
    escalated_rows: list[dict],
    *,
    catalog: RegisterCatalog,
    address_space: dict | None = None,
) -> dict:
    """Merge per-function Ghidra PCode escalation results back into ``index``."""
    if not isinstance(index, dict) or not escalated_rows:
        return index
    cap, cap_reason, as_status = address_space_confidence_cap(address_space)
    accesses = list(index.get("accesses") or [])
    unresolved = [dict(u) for u in (index.get("unresolved_accesses") or [])]
    sources_used = set((index.get("summary") or {}).get("sources") or [])
    truncated = bool(index.get("truncated"))
    existing = {
        (a.get("function_ea"), a.get("insn_ea"), a.get("mmio_addr"), a.get("access_type"))
        for a in accesses
    }
    resolved_fn_eas: set[int] = set()
    resolved_insn_eas: set[int] = set()

    for row in escalated_rows:
        if not isinstance(row, dict):
            continue
        taddr = safe_int(row.get("mmio_addr"), None, minimum=0)
        if taddr is None:
            continue
        resolved = catalog.resolve(taddr)
        if not resolved:
            continue
        fn_ea = safe_int(row.get("function_ea"), None, minimum=0)
        insn_ea = safe_int(row.get("insn_ea"), fn_ea, minimum=0)
        atype = safe_text(row.get("access_type"), 24, strip=True) or "read"
        key = (fn_ea, insn_ea, taddr, atype)
        if key in existing:
            if fn_ea is not None:
                resolved_fn_eas.add(fn_ea)
            if insn_ea is not None:
                resolved_insn_eas.add(insn_ea)
            continue
        if len(accesses) >= MAX_ACCESSES:
            truncated = True
            break
        existing.add(key)
        if fn_ea is not None:
            resolved_fn_eas.add(fn_ea)
        if insn_ea is not None:
            resolved_insn_eas.add(insn_ea)
        cat_src = safe_text(resolved.get("catalog_source"), 48, strip=True) or (
            "vendor_svd" if resolved["svd_defined"] else "chip_kb_profile"
        )
        raw_conf = 0.90 if resolved["svd_defined"] else 0.82
        eff_conf, capped, c_reason, cur_as = cap_confidence(raw_conf, address_space)
        wval = safe_int(row.get("written_value"), None, minimum=0)
        gpio_bits = _decode_gpio_bits(resolved["field_name"], wval, resolved["peripheral"])
        accesses.append({
            "function_name": safe_text(row.get("function_name"), 160, strip=True) or "subroutine",
            "function_ea": fn_ea,
            "function_ea_hex": f"0x{fn_ea:x}" if fn_ea is not None else "",
            "insn_ea": insn_ea,
            "insn_ea_hex": f"0x{insn_ea:x}" if insn_ea is not None else "",
            "insn_text": safe_text(row.get("insn_text"), 160, strip=True),
            "peripheral": resolved["peripheral"],
            "peripheral_base_hex": resolved["peripheral_base_hex"],
            "register": resolved["register"],
            "register_symbol": resolved["register_symbol"],
            "field_name": resolved["field_name"],
            "offset": resolved["offset"],
            "offset_hex": f"0x{resolved['offset']:x}",
            "mmio_addr": taddr,
            "mmio_hex": f"0x{taddr:08x}",
            "access_type": atype,
            "base_register": safe_text(row.get("base_register"), 32, strip=True),
            "written_value": f"0x{wval:x}" if wval is not None else "",
            "gpio_bits": gpio_bits,
            "category": resolved["category"],
            "svd_defined": bool(resolved["svd_defined"]),
            "catalog_source": cat_src,
            "read_sensitive": bool(resolved["read_sensitive"]),
            "read_action": resolved["read_action"],
            "read_side_effect": resolved["read_side_effect"],
            "board_nets": catalog.nets_for(resolved["peripheral"], gpio_bits),
            "source": "ghidra_pcode_escalated",
            "provenance": "provider",
            "confidence": eff_conf,
            "raw_confidence": raw_conf,
            "confidence_capped": capped,
            "confidence_cap_reason": c_reason,
            "verification_status": "refuted" if cur_as == "refuted" else "unverified",
            "address_space_status": cur_as,
        })
        sources_used.add("ghidra_pcode_escalated")

    escalated_fn_set = {safe_int(r.get("function_ea"), None, minimum=0) for r in escalated_rows if isinstance(r, dict)}
    for u in unresolved:
        if u.get("status") != "pending":
            continue
        if u.get("insn_ea") in resolved_insn_eas or u.get("function_ea") in resolved_fn_eas:
            u["status"] = "resolved_by_ghidra"
        elif u.get("function_ea") in escalated_fn_set:
            u["status"] = "unresolved_after_escalation"

    return _project_bidirectional(
        accesses, unresolved,
        as_status=as_status, cap=cap, cap_reason=cap_reason,
        sources_used=sources_used, truncated=truncated,
    )
