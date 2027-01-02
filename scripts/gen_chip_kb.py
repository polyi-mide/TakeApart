"""Generate schema-validated TakeApart ChipKB v1.0 packs from CMSIS-SVD or DeviceTree inputs.

Replaces hand-typing large register tables: machine-extract the base profile
from an official vendor CMSIS-SVD (`.svd`) or Linux DeviceTree (`.dts`/`.dtb`),
validate it against ``chip_kb.validate_pack``, and keep manual edits strictly
as small reviewable deltas.

Usage:
    python -B scripts/gen_chip_kb.py --from-svd MCU.svd --pack-id vendor-mcu \\
        --family MYMCU --match-token MYMCU --out my_pack.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import chip_kb, svd_dtb


def generate_pack_from_hwmap(
    hwmap_path: str | Path,
    *,
    pack_id: str,
    family: str,
    vendor: str = "Community",
    match_tokens: list[str] | None = None,
    default_base: str = "0x08000000",
    max_regs: int = 512,
) -> dict:
    """Convert an SVD or DTS/DTB file into a bounded, validated ChipKB v1.0 pack."""
    hmap = svd_dtb.load_hw_map(str(hwmap_path))
    tokens = [t.strip().upper() for t in (match_tokens or [family]) if t.strip()]
    registers: list[dict] = []
    seen_addrs: set[int] = set()
    for periph in (hmap.get("peripherals") or ()):
        if not isinstance(periph, dict):
            continue
        pname = str(periph.get("name") or periph.get("label") or "").strip()
        cat = str(periph.get("category") or "periph").strip()
        for reg in (periph.get("regs") or ()):
            if len(registers) >= min(int(max_regs), chip_kb.MAX_REGS_PER_PROFILE):
                break
            if not isinstance(reg, dict) or not isinstance(reg.get("addr"), int):
                continue
            raddr = reg["addr"]
            if raddr in seen_addrs:
                continue
            seen_addrs.add(raddr)
            entry = {
                "addr": f"0x{raddr:08x}",
                "name": str(reg.get("name") or f"{pname}_{reg.get('field_name') or ''}").strip("_"),
                "peripheral": pname,
                "category": cat,
                "desc": str(reg.get("desc") or "")[:180],
            }
            if reg.get("read_sensitive"):
                entry["read_sensitive"] = True
                if reg.get("read_action"):
                    entry["read_action"] = str(reg["read_action"])
                if reg.get("read_side_effect"):
                    entry["read_side_effect"] = str(reg["read_side_effect"])[:200]
            registers.append(entry)

    pack = {
        "schema_version": chip_kb.SCHEMA_VERSION,
        "pack_id": pack_id,
        "pack_version": "1.0.0",
        "vendor": vendor,
        "description": f"Generated from {Path(hwmap_path).name} ({hmap.get('kind', 'hwmap')})",
        "mcu_rules": [
            {
                "token": tokens[0],
                "priority": 180,
                "family": family,
                "vendor": vendor,
                "core": str(hmap.get("cpu") or "Embedded"),
                "arch_label": str(hmap.get("arch") or "ARM Cortex-M"),
                "proc": "ARM:ARMv7-M",
                "base": default_base,
                "debug": "SWD / JTAG",
            }
        ],
        "mmio_profiles": [
            {
                "id": pack_id.replace("-", "_").lower()[:48],
                "family": family,
                "priority": 170,
                "match_tokens": tokens,
                "default_base": default_base,
                "include_scs": False,
                "regions": [],
                "registers": registers,
            }
        ],
    }
    ok, errs = chip_kb.validate_pack(pack)
    if not ok:
        raise ValueError("生成的 ChipKB 包未通过 Schema 校验: " + "; ".join(errs))
    return pack


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate a validated TakeApart ChipKB v1.0 pack from SVD/DTS")
    ap.add_argument("--from-svd", "--from-hwmap", dest="src", required=True, help="Source .svd / .dts / .dtb file")
    ap.add_argument("--pack-id", required=True, help="Unique pack_id (letters/digits/._-)")
    ap.add_argument("--family", required=True, help="Chip family name (e.g. GD32E230)")
    ap.add_argument("--vendor", default="Community", help="Vendor name")
    ap.add_argument("--match-token", action="append", default=[], help="Match token(s) for profile selection")
    ap.add_argument("--default-base", default="0x08000000", help="Default flash/load base address")
    ap.add_argument("--max-regs", type=int, default=512, help="Max registers to emit")
    ap.add_argument("--out", required=True, help="Output JSON pack path")
    args = ap.parse_args(argv)

    pack = generate_pack_from_hwmap(
        args.src,
        pack_id=args.pack_id,
        family=args.family,
        vendor=args.vendor,
        match_tokens=args.match_token or [args.family],
        default_base=args.default_base,
        max_regs=args.max_regs,
    )
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(pack, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "out": str(out),
        "pack_id": pack["pack_id"],
        "registers": len(pack["mmio_profiles"][0]["registers"]),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
