"""MCU 内存映射与外设 MMIO 寄存器档案（从版本化可插拔芯片家族知识库加载）。

用途：
1. Ghidra 载入裸机固件（.bin）时自动补齐未初始化的 SRAM 段与 volatile 外设 MMIO 段，
   并为常见外设寄存器打上符号名（如 IWDG_KR、USART1_DR、GPIOB_BSRR），避免反编译器
   把外设轮询当死循环优化掉或只显示裸十六进制常量。
2. 软硬联动（cross.py）与双向外设访问指纹索引（mmio_index.py）在无符号、零字符串的裸机
   固件里直接按常量池/外设基址命中定位看门狗喂狗、串口通信、GPIO 控制、Flash 读保护
   （RDP/APPROTECT）与反调试（DHCSR）线索，同时保留 read_sensitive 副作用元数据。
"""

import re
import struct

from . import chip_kb

# Compatibility SCS export backed by the built-in Chip KB pack.
_CORTEX_M_SCS_REGS = tuple(
    (r["addr"], r["name"], r["peripheral"], r["category"], r["desc"])
    for r in chip_kb.scs_registers()
)


def profile_for(family_or_proc: str, lang_id: str = "", base: int = 0):
    """根据芯片家族名或 Ghidra 语言 ID 选择对应的内存段与 MMIO 寄存器清单。"""
    return chip_kb.mmio_profile_for(family_or_proc, lang_id, base)


def infer_ip_template_profile(addresses: list[int], *, arch: str = "") -> dict | None:
    """Infer an explicitly-degraded MMIO catalog by matching offset clusters to ChipKB IP templates.

    Used when neither SVD nor DTS nor a concrete ChipKB MCU profile exists
    (e.g. domestic RISC-V bare-metal firmware).  Requires >=2 distinct register
    offsets matching the same IP template within one 4 KiB peripheral block so
    random constants do not fabricate peripheral matches.  Every emitted
    register carries ``catalog_source="ip_template_inferred"``.
    """
    valid = sorted({int(a) for a in (addresses or ()) if isinstance(a, int) and a >= 0x10000000})
    if len(valid) < 2:
        return None
    templates = chip_kb.all_ip_templates()
    if not templates:
        return None

    # Group observed addresses into 1 KiB candidate peripheral blocks.
    blocks: dict[int, set[int]] = {}
    for addr in valid[:512]:
        blk = addr & ~0x3FF
        blocks.setdefault(blk, set()).add(addr - blk)

    reg_details: list[dict] = []
    matched_templates: list[dict] = []
    seen_addrs: set[int] = set()
    block_idx = 0
    for blk, obs_offs in sorted(blocks.items()):
        if len(obs_offs) < 2:
            continue
        best_key = ""
        best_rows: list[dict] = []
        best_score = (0, 0.0)
        for tkey, trows in sorted(templates.items()):
            toffs = {int(r["offset"]) for r in trows if isinstance(r.get("offset"), int)}
            overlap = obs_offs & toffs
            if len(overlap) < 2:
                continue
            # Prefer more matched offsets, then tighter template ratio.
            ratio = len(overlap) / max(1, len(toffs))
            score = (len(overlap), round(ratio, 4))
            if score > best_score:
                best_score = score
                best_key = tkey
                best_rows = trows
        if not best_key:
            continue
        block_idx += 1
        cat = "uart" if "uart" in best_key else (
            "gpio" if "gpio" in best_key else (
                "watchdog" if "wdt" in best_key else (
                    "spi" if "spi" in best_key or "sfc" in best_key else (
                        "i2c" if "i2c" in best_key else "periph"
                    )
                )
            )
        )
        pname = f"{best_key.upper()}_0x{blk:08x}"
        matched_templates.append({
            "peripheral": pname,
            "template": best_key,
            "base_hex": f"0x{blk:08x}",
            "matched_offsets": sorted(f"0x{o:x}" for o in (obs_offs & {r["offset"] for r in best_rows})),
        })
        for r in best_rows:
            raddr = blk + int(r["offset"])
            if raddr in seen_addrs:
                continue
            seen_addrs.add(raddr)
            reg_details.append({
                "addr": raddr,
                "name": f"{pname}_{r['name']}",
                "peripheral": pname,
                "category": cat,
                "desc": (r.get("desc") or "") + f" [由 ChipKB IP 模板 {best_key} 偏移聚类推断，非厂商 SVD]",
                "read_sensitive": bool(r.get("read_sensitive")),
                "read_action": r.get("read_action") or "",
                "read_side_effect": r.get("read_side_effect") or "",
                "catalog_source": "ip_template_inferred",
                "template_key": best_key,
            })
        if len(matched_templates) >= 16:
            break

    if not reg_details:
        return None
    return {
        "id": "ip_template_inferred",
        "family": f"ip-template-inferred ({arch or 'generic'})",
        "pack_id": "chip-kb-templates",
        "pack_version": chip_kb.SCHEMA_VERSION,
        "catalog_source": "ip_template_inferred",
        "inferred_only": True,
        "matched_templates": matched_templates,
        "regions": tuple(),
        "regs": tuple(
            (r["addr"], r["name"], r["peripheral"], r["category"], r["desc"])
            for r in reg_details
        ),
        "reg_details": reg_details,
    }


def pin_to_gpio_periph(pin_name: str):
    """把原理图引脚名（如 PA9、PB5/TIM3_CH2、P0.13、GPIO12）映射为外设组与引脚号。"""
    s = str(pin_name or "").strip().upper()
    m = re.match(r"^P([A-I])(\d{1,2})(?:\b|[_/-])", s)
    if m:
        return "GPIO" + m.group(1), int(m.group(2))
    m = re.match(r"^P0[._](\d{1,2})\b", s)
    if m:
        return "P0", int(m.group(1))
    m = re.match(r"^GPIO[_]?(\d{1,2})\b", s)
    if m:
        return "SIO", int(m.group(1))
    return "", -1


def find_read_sensitive_in_profile(addr: int, length: int = 4, *, family_or_proc: str = "", base: int = 0) -> list[dict]:
    """Check whether ``[addr, addr + length)`` hits any read-sensitive register in Chip KB."""
    if not isinstance(addr, int) or addr < 0:
        return []
    span = max(1, min(int(length or 4), 65536))
    end = addr + span
    profiles = []
    if family_or_proc or base:
        prof = profile_for(family_or_proc, "", base)
        if prof:
            profiles.append(prof)
    if not profiles:
        # When no chip family is specified, check shared Cortex-M SCS only so we
        # do not fabricate false side-effect warnings for unrelated RAM addresses.
        regs = chip_kb.scs_registers()
    else:
        regs = profiles[0].get("reg_details") or []
    hits = []
    seen = set()
    for r in regs:
        raddr = r.get("addr")
        if not isinstance(raddr, int):
            continue
        rsize = int(r.get("size") or 4)
        if raddr < end and (raddr + rsize) > addr and r.get("read_sensitive"):
            key = (raddr, r.get("name"))
            if key in seen:
                continue
            seen.add(key)
            hits.append({
                "addr": raddr,
                "addr_hex": f"0x{raddr:08x}",
                "name": r.get("name") or "",
                "peripheral": r.get("peripheral") or "",
                "category": r.get("category") or "",
                "read_sensitive": True,
                "read_action": r.get("read_action") or "clear",
                "read_side_effect": r.get("read_side_effect") or "读取该寄存器可能产生硬件副作用",
                "source": "chip_kb",
            })
    return hits


def scan_raw_mmio(data: bytes, family_or_proc: str = "", base: int | None = None):
    """在无符号裸机固件（.bin）中快速扫描 32 位小端外设基址/寄存器常量池与 Cortex-M 向量表。

    即使固件没有任何 ASCII 字符串，也能定位看门狗（IWDG/WWDG/WDT）、UART、SPI、I2C、
    Flash 读保护（OPT/APPROTECT）与反调试（DHCSR）引用偏移。
    """
    if not data or len(data) < 16 or data[:4] == b"\x7fELF" or data[:2] == b"MZ":
        return None
    # Keep the historical STM32 default when a family hint is supplied, but do
    # not apply it to an otherwise unknown raw image.  An unconditional
    # 0x08000000 used to mask the RP2040 vector-table inference below and made
    # every hit look as if it lived in the STM32 flash window.
    key = str(family_or_proc or "").upper()
    explicit_base = base is not None
    if explicit_base:
        try:
            base = int(base)
        except (TypeError, ValueError, OverflowError):
            base = 0
        base_source = "caller"
    elif "RP2040" in key or "RP2350" in key:
        base = 0x10000000
        base_source = "profile_default"
    elif key:
        prof_hint = profile_for(family_or_proc, "", 0)
        if prof_hint and prof_hint.get("default_base") is not None:
            base = int(prof_hint["default_base"])
            base_source = "profile_default"
        else:
            base = 0x08000000
            base_source = "legacy_default"
    else:
        base = 0
        base_source = "unspecified"
    prof = profile_for(family_or_proc, "", base)
    # 未指定芯片但像 Cortex-M 向量表（SP 落在 0x2000xxxx，Reset 落在 0x0800xxxx 或 0x0000xxxx 且奇数 Thumb）
    sp, reset = struct.unpack_from("<II", data, 0)
    cortex_vec = (0x20000000 <= sp <= 0x20100000) and ((reset & 1) == 1) and (
        0x08000000 <= (reset & ~1) <= 0x08200000
        or 0x00000040 <= (reset & ~1) <= 0x00200000
        or 0x10000000 <= (reset & ~1) <= 0x11000000
    )
    if prof is None and cortex_vec:
        inferred_base = (reset & 0xFF000000) if (reset & 0xFF000000) in (0x08000000, 0x10000000) else 0x00000000
        if inferred_base:
            base = inferred_base
            base_source = "vector_inferred"
            # Only claim a concrete family when the vector window supports it.
            # A reset vector in the generic 0x00000000 alias window is common
            # on vendor Cortex-M parts and must remain an unknown candidate,
            # rather than being mislabeled STM32F1.
            prof = profile_for("RP2040" if inferred_base == 0x10000000 else "STM32F1", "", base)
        elif base_source == "unspecified":
            base_source = "vector_alias"
    if prof is None:
        # Keep a raw Cortex-M image useful even when the chip family is absent
        # from ChipKB.  Previously this branch returned ``None`` after the
        # vector table had already proved that the input was a plausible
        # firmware image.  The caller consequently lost both the vector-table
        # evidence and every literal MMIO candidate.  Candidates are deliberately
        # unnamed and low-confidence.  They are evidence for follow-up, never a
        # fabricated SVD match.
        if not cortex_vec:
            return None
        limit = min(len(data) - 3, 2 * 1024 * 1024)
        generic_hits = []
        seen_values = set()
        periph_counts = {}
        for off in range(0, limit, 2):
            val = struct.unpack_from("<I", data, off)[0]
            in_mmio_window = (
                0x40000000 <= val < 0x60000000
                or 0xE0000000 <= val < 0xE0100000
                or 0x10000000 <= val < 0x20000000
            )
            if not in_mmio_window or (val & 0x3):
                continue
            block = val & 0xFFFFFC00
            if val in seen_values:
                continue
            seen_values.add(val)
            pname = f"MMIO_0x{block:08x}"
            if periph_counts.get(pname, 0) >= 4:
                continue
            periph_counts[pname] = periph_counts.get(pname, 0) + 1
            generic_hits.append({
                "offset": off,
                "ea": int(base or 0) + off,
                "mmio": val,
                "register": f"{pname}+0x{val - block:x}",
                "peripheral": pname,
                "category": "unknown_mmio",
                "desc": "未匹配 ChipKB/SVD 的裸机 MMIO 候选，需芯片资料或运行时确认",
                "read_sensitive": False,
                "read_action": "",
                "read_side_effect": "",
                "svd_defined": False,
                "provenance": "inferred",
                "confidence": 0.32,
            })
            if len(generic_hits) >= 64:
                break
        vec_info = {
            "initial_sp": "0x%08x" % sp,
            "reset_handler": "0x%08x" % (reset & ~1),
            "inferred_base": "0x%08x" % ((reset & 0xFF000000) if (reset & 0xFF000000) else 0),
            "base": "0x%08x" % int(base or 0),
            "base_source": base_source,
        }
        return {
            "family": "unknown-cortex-m",
            "kb_pack": "",
            "profile_defined": False,
            "base": "0x%08x" % int(base or 0),
            "base_source": base_source,
            "vector_table": vec_info,
            "iwdg_magic": False,
            "hits": generic_hits,
            "inference_note": "仅根据向量表和地址窗口提取 MMIO 候选，未声称具体芯片或寄存器语义",
        }

    # 建立按 1KB 外设块对齐的快速查找表 + 精确寄存器表（附带 read_sensitive 元数据）
    exact = {}
    block_map = {}
    for detail in (prof.get("reg_details") or ()):
        addr = detail["addr"]
        exact[addr] = detail
        blk = addr & 0xFFFFFC00
        block_map.setdefault(blk, detail)
    if not exact:
        for addr, name, periph, cat, desc in prof["regs"]:
            row = {"addr": addr, "name": name, "peripheral": periph,
                   "category": cat, "desc": desc, "read_sensitive": False,
                   "read_action": "", "read_side_effect": ""}
            exact[addr] = row
            block_map.setdefault(addr & 0xFFFFFC00, row)

    hits = []
    seen_periph = {}
    n = len(data) - 3
    # 4 字节与 2 字节对齐扫描常量池（Thumb-2 LDR Rt, [PC, #imm] 常量池为 4 字节对齐，部分紧凑编译器 2 字节对齐）
    limit = min(n, 2 * 1024 * 1024)
    for off in range(0, limit, 2):
        val = struct.unpack_from("<I", data, off)[0]
        top = val >> 28
        if top not in (0x1, 0x4, 0x5, 0xD, 0xE):
            continue
        info = exact.get(val)
        if info is not None:
            rname = info["name"]
            periph = info["peripheral"]
            cat = info["category"]
            desc = info["desc"]
            rsens = bool(info.get("read_sensitive"))
            ract = info.get("read_action") or ""
            rse = info.get("read_side_effect") or ""
        else:
            binfo = block_map.get(val & 0xFFFFFC00)
            if binfo is None or abs(val - binfo["addr"]) > 0x80:
                continue
            periph = binfo["peripheral"]
            cat = binfo["category"]
            desc = binfo["desc"]
            rname = "%s+0x%x" % (periph, val - (val & 0xFFFFFC00))
            rsens = False
            ract = ""
            rse = ""
        cnt = seen_periph.get(periph, 0)
        if cnt >= 4:
            continue
        seen_periph[periph] = cnt + 1
        hits.append({
            "offset": off,
            "ea": int(base or 0) + off,
            "mmio": val,
            "register": rname,
            "peripheral": periph,
            "category": cat,
            "desc": desc,
            "read_sensitive": rsens,
            "read_action": ract,
            "read_side_effect": rse,
        })
        if len(hits) >= 48:
            break

    # 检查是否存在 IWDG 特征解锁/喂狗魔数（0x0000AAAA / 0x0000CCCC / 0x00005555 或半字立即数）
    iwdg_feed_magic = (b"\xaa\xaa" in data[:limit]) and any(h["peripheral"] in ("IWDG", "WDT") for h in hits)
    vec_info = None
    if cortex_vec:
        vec_info = {
            "initial_sp": "0x%08x" % sp,
            "reset_handler": "0x%08x" % (reset & ~1),
            "inferred_base": "0x%08x" % ((reset & 0xFF000000) if (reset & 0xFF000000) else 0),
            "base": "0x%08x" % int(base or 0),
            "base_source": base_source,
        }
    return {
        "family": prof["family"],
        "kb_pack": f"{prof.get('pack_id', '')}@{prof.get('pack_version', '')}" if prof.get("pack_id") else "",
        "profile_defined": True,
        "base": "0x%08x" % int(base or 0),
        "base_source": base_source,
        "vector_table": vec_info,
        "iwdg_magic": iwdg_feed_magic,
        "hits": hits,
    }
