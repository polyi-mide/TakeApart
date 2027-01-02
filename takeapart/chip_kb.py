"""Versioned, pluggable Chip Family Knowledge Base loader and validator.

Built-in packs live under ``takeapart/chip_kb/*.json``. Users or teams can add
extra community/vendor packs without editing Python source by setting
``TAKEAPART_CHIP_KB_DIRS`` (path-list separated by ``os.pathsep``) or placing
``*.json`` files in ``<app_data_dir>/chip_kb/``.

Every pack is schema-validated and size/entry-bounded so a malformed external
pack cannot break built-in chip support or exhaust memory.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import threading
from pathlib import Path

from .runtime_paths import app_data_dir
from .safe_text import safe_text, safe_int

SCHEMA_VERSION = "1.0"
MAX_KB_PACKS = 64
MAX_PACK_BYTES = 2 * 1024 * 1024
MAX_RULES_PER_PACK = 512
MAX_PROFILES_PER_PACK = 64
MAX_REGS_PER_PROFILE = 1024
MAX_ALIAS_RULES_PER_PACK = 128
MAX_READ_SENSITIVE_RULES_PER_PACK = 128
MAX_TEMPLATES_PER_PACK = 128

_BUILTIN_DIR = Path(__file__).resolve().parent / "chip_kb"
_BASE_DIR = Path(__file__).resolve().parent.parent
_NORM_RE = re.compile(r"[^A-Z0-9]+")
_LOCK = threading.RLock()
_CACHE = None

_SVD_READ_ACTION_DESC = {
    "clear": "SVD 声明 readAction=clear：读取该寄存器会自动清零标志/数据",
    "set": "SVD 声明 readAction=set：读取该寄存器会自动置位",
    "modify": "SVD 声明 readAction=modify：读取该寄存器会修改其内容",
    "modifyexternal": "SVD 声明 readAction=modifyExternal：读取该寄存器会触发外部硬件状态变化（如弹出 FIFO）",
}


def _norm_token(text) -> str:
    return _NORM_RE.sub("", safe_text(text, 256, strip=True, clean=True).upper())


def _parse_addr(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= (1 << 64) - 1 else None
    text = safe_text(value, 64, strip=True)
    if not text:
        return None
    try:
        parsed = int(text, 0)
        return parsed if 0 <= parsed <= (1 << 64) - 1 else None
    except (ValueError, TypeError):
        return None


def validate_pack(data) -> tuple[bool, list[str]]:
    """Validate a Chip KB pack dict against schema v1.0 without executing code."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return False, ["pack 顶层必须是 JSON 对象"]
    ver = safe_text(data.get("schema_version"), 32, strip=True)
    if ver != SCHEMA_VERSION:
        errors.append(f"不支持的 schema_version: {ver!r}（需要 {SCHEMA_VERSION!r}）")
    pack_id = safe_text(data.get("pack_id"), 128, strip=True)
    if not pack_id or not re.fullmatch(r"[A-Za-z0-9._-]+", pack_id):
        errors.append("缺少或非法的 pack_id（仅允许字母/数字/._-）")
    pack_ver = safe_text(data.get("pack_version"), 64, strip=True)
    if not pack_ver:
        errors.append("缺少 pack_version")

    for field, cap in (
        ("mcu_rules", MAX_RULES_PER_PACK),
        ("mmio_profiles", MAX_PROFILES_PER_PACK),
        ("scs_registers", MAX_REGS_PER_PROFILE),
        ("dts_alias_rules", MAX_ALIAS_RULES_PER_PACK),
        ("read_sensitive_rules", MAX_READ_SENSITIVE_RULES_PER_PACK),
    ):
        val = data.get(field)
        if val is not None and not isinstance(val, list):
            errors.append(f"{field} 必须是数组")
        elif isinstance(val, list) and len(val) > cap:
            errors.append(f"{field} 条目数超过上限 {cap}")

    templates = data.get("ip_templates")
    if templates is not None and not isinstance(templates, dict):
        errors.append("ip_templates 必须是对象")
    elif isinstance(templates, dict) and len(templates) > MAX_TEMPLATES_PER_PACK:
        errors.append(f"ip_templates 数量超过上限 {MAX_TEMPLATES_PER_PACK}")

    for idx, rule in enumerate((data.get("mcu_rules") or [])[:MAX_RULES_PER_PACK]):
        if not isinstance(rule, dict):
            errors.append(f"mcu_rules[{idx}] 必须是对象")
            continue
        if not _norm_token(rule.get("token")) or not safe_text(rule.get("family"), 128, strip=True):
            errors.append(f"mcu_rules[{idx}] 缺少 token 或 family")

    for idx, prof in enumerate((data.get("mmio_profiles") or [])[:MAX_PROFILES_PER_PACK]):
        if not isinstance(prof, dict):
            errors.append(f"mmio_profiles[{idx}] 必须是对象")
            continue
        if not safe_text(prof.get("id"), 64, strip=True) or not safe_text(prof.get("family"), 128, strip=True):
            errors.append(f"mmio_profiles[{idx}] 缺少 id 或 family")
        regs = prof.get("registers")
        if regs is not None and (not isinstance(regs, list) or len(regs) > MAX_REGS_PER_PROFILE):
            errors.append(f"mmio_profiles[{idx}].registers 非法或超限")

    for idx, rule in enumerate((data.get("dts_alias_rules") or [])[:MAX_ALIAS_RULES_PER_PACK]):
        if not isinstance(rule, dict):
            errors.append(f"dts_alias_rules[{idx}] 必须是对象")
            continue
        pat = safe_text(rule.get("dt_pattern"), 160, strip=True)
        if not pat:
            errors.append(f"dts_alias_rules[{idx}] 缺少 dt_pattern")
            continue
        try:
            re.compile(pat)
        except re.error as exc:
            errors.append(f"dts_alias_rules[{idx}] 正则无效: {exc}")

    return (len(errors) == 0), errors[:16]


def _search_dirs(extra_dirs=None) -> list[tuple[Path, str]]:
    dirs: list[tuple[Path, str]] = []
    if _BUILTIN_DIR.is_dir():
        dirs.append((_BUILTIN_DIR, "builtin"))
    user_dir = app_data_dir(_BASE_DIR) / "chip_kb"
    if user_dir.is_dir():
        dirs.append((user_dir, "user_data"))
    raw_env = os.environ.get("TAKEAPART_CHIP_KB_DIRS", "")
    for item in raw_env.split(os.pathsep):
        cleaned = item.strip().strip('"')
        if not cleaned:
            continue
        p = Path(cleaned).expanduser()
        if p.is_dir():
            dirs.append((p, "env"))
    for item in (extra_dirs or ()):
        p = Path(str(item)).expanduser()
        if p.is_dir():
            dirs.append((p, "extra"))
    return dirs


def _normalize_reg_entry(raw: dict) -> dict | None:
    if not isinstance(raw, dict):
        return None
    addr = _parse_addr(raw.get("addr"))
    name = safe_text(raw.get("name"), 128, strip=True)
    if addr is None or not name:
        return None
    read_action = safe_text(raw.get("read_action"), 48, strip=True).lower()
    read_sensitive = bool(raw.get("read_sensitive") or read_action)
    side_effect = safe_text(raw.get("read_side_effect"), 240, strip=True)
    if read_sensitive and not side_effect and read_action:
        side_effect = f"读取该寄存器会触发硬件副作用（{read_action}）"
    return {
        "addr": addr,
        "name": name,
        "peripheral": safe_text(raw.get("peripheral"), 80, strip=True) or name.split("_", 1)[0],
        "category": safe_text(raw.get("category"), 48, strip=True) or "periph",
        "desc": safe_text(raw.get("desc"), 240, strip=True),
        "read_sensitive": read_sensitive,
        "read_action": read_action,
        "read_side_effect": side_effect,
    }


def _load_all(extra_dirs=None) -> dict:
    packs: list[dict] = []
    errors: list[dict] = []
    seen_paths: set[str] = set()
    mcu_rules: list[dict] = []
    scs_regs: list[dict] = []
    raw_profiles: dict[str, dict] = {}
    dts_alias_rules: list[dict] = []
    read_sensitive_rules: list[dict] = []
    ip_templates: dict[str, list[dict]] = {}
    order = 0

    for folder, origin in _search_dirs(extra_dirs):
        try:
            files = sorted(folder.glob("*.json"), key=lambda x: x.name.casefold())
        except OSError:
            continue
        for fp in files:
            if len(packs) >= MAX_KB_PACKS:
                errors.append({"path": str(fp), "error": f"超过知识包数量上限 {MAX_KB_PACKS}"})
                break
            try:
                resolved = os.path.normcase(str(fp.resolve()))
            except OSError:
                resolved = os.path.normcase(str(fp))
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            try:
                size = fp.stat().st_size
                if size <= 0 or size > MAX_PACK_BYTES:
                    errors.append({"path": str(fp), "error": f"知识包大小超限 ({size} bytes)"})
                    continue
                data = json.loads(fp.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append({"path": str(fp), "error": f"JSON 解析失败: {safe_text(exc, 160)}"})
                continue
            ok, v_errors = validate_pack(data)
            if not ok:
                errors.append({"path": str(fp), "error": "; ".join(v_errors)})
                continue

            pack_id = safe_text(data.get("pack_id"), 128, strip=True)
            pack_ver = safe_text(data.get("pack_version"), 64, strip=True)
            packs.append({
                "pack_id": pack_id,
                "pack_version": pack_ver,
                "schema_version": SCHEMA_VERSION,
                "vendor": safe_text(data.get("vendor"), 128, strip=True),
                "description": safe_text(data.get("description"), 240, strip=True),
                "origin": origin,
                "file": fp.name,
                "mcu_rules": len(data.get("mcu_rules") or []),
                "mmio_profiles": len(data.get("mmio_profiles") or []),
                "dts_alias_rules": len(data.get("dts_alias_rules") or []),
                "ip_templates": len(data.get("ip_templates") or {}),
            })

            for row in (data.get("mcu_rules") or [])[:MAX_RULES_PER_PACK]:
                tok = _norm_token(row.get("token"))
                if not tok:
                    continue
                order += 1
                prio = safe_int(row.get("priority"), 100, minimum=0, maximum=10000) or 100
                # External user/env packs get a small tie-break boost so custom packs
                # can override or extend built-in chip rules cleanly.
                origin_boost = 1 if origin != "builtin" else 0
                mcu_rules.append({
                    "token": tok,
                    "priority": prio,
                    "origin_boost": origin_boost,
                    "order": order,
                    "pack_id": pack_id,
                    "pack_version": pack_ver,
                    "profile": {
                        "family": safe_text(row.get("family"), 128, strip=True),
                        "vendor": safe_text(row.get("vendor"), 128, strip=True),
                        "core": safe_text(row.get("core"), 128, strip=True),
                        "arch_label": safe_text(row.get("arch_label"), 64, strip=True),
                        "proc": safe_text(row.get("proc"), 64, strip=True),
                        "base": safe_text(row.get("base"), 32, strip=True),
                        "debug": safe_text(row.get("debug"), 128, strip=True),
                        "qemu": safe_text(row.get("qemu"), 32, strip=True),
                        "note": safe_text(row.get("note"), 240, strip=True),
                    },
                })

            for row in (data.get("scs_registers") or [])[:MAX_REGS_PER_PROFILE]:
                norm = _normalize_reg_entry(row)
                if norm is not None:
                    scs_regs.append(norm)

            for prof in (data.get("mmio_profiles") or [])[:MAX_PROFILES_PER_PACK]:
                pid = safe_text(prof.get("id"), 64, strip=True).lower()
                if not pid:
                    continue
                regions = []
                for rg in (prof.get("regions") or [])[:32]:
                    if not isinstance(rg, dict):
                        continue
                    rbase = _parse_addr(rg.get("base"))
                    rsize = _parse_addr(rg.get("size"))
                    rname = safe_text(rg.get("name"), 64, strip=True)
                    if rname and rbase is not None and rsize is not None:
                        regions.append((
                            rname, rbase, rsize,
                            bool(rg.get("r", True)), bool(rg.get("w", True)),
                            bool(rg.get("x", False)), bool(rg.get("volatile", False)),
                        ))
                regs = []
                for rrow in (prof.get("registers") or [])[:MAX_REGS_PER_PROFILE]:
                    norm = _normalize_reg_entry(rrow)
                    if norm is not None:
                        regs.append(norm)
                match_bases = []
                for mb in (prof.get("match_bases") or [])[:8]:
                    val = _parse_addr(mb)
                    if val is not None:
                        match_bases.append(val)
                raw_profiles[pid] = {
                    "id": pid,
                    "family": safe_text(prof.get("family"), 128, strip=True),
                    "priority": safe_int(prof.get("priority"), 100, minimum=0, maximum=10000) or 100,
                    "origin_boost": 1 if origin != "builtin" else 0,
                    "pack_id": pack_id,
                    "pack_version": pack_ver,
                    "match_tokens": [safe_text(t, 64, strip=True).upper()
                                     for t in (prof.get("match_tokens") or [])[:32] if safe_text(t, 64, strip=True)],
                    "match_bases": match_bases,
                    "default_base": _parse_addr(prof.get("default_base")),
                    "include_scs": bool(prof.get("include_scs", True)),
                    "inherit_registers_from": safe_text(prof.get("inherit_registers_from"), 64, strip=True).lower(),
                    "regions": tuple(regions),
                    "registers": regs,
                }

            for rule in (data.get("dts_alias_rules") or [])[:MAX_ALIAS_RULES_PER_PACK]:
                pat = safe_text(rule.get("dt_pattern"), 160, strip=True)
                if not pat:
                    continue
                try:
                    compiled = re.compile(pat, re.IGNORECASE)
                except re.error:
                    continue
                dts_alias_rules.append({
                    "pack_id": pack_id,
                    "chip_tokens": [safe_text(t, 64, strip=True).lower()
                                    for t in (rule.get("chip_tokens") or [])[:16] if safe_text(t, 64, strip=True)],
                    "regex": compiled,
                    "pattern": pat,
                    "svd_candidates": [safe_text(c, 64, strip=True)
                                       for c in (rule.get("svd_candidates") or [])[:16] if safe_text(c, 64, strip=True)],
                })

            for rule in (data.get("read_sensitive_rules") or [])[:MAX_READ_SENSITIVE_RULES_PER_PACK]:
                if not isinstance(rule, dict):
                    continue
                read_sensitive_rules.append({
                    "id": safe_text(rule.get("id"), 64, strip=True),
                    "pack_id": pack_id,
                    "categories": {safe_text(c, 48, strip=True).lower()
                                   for c in (rule.get("categories") or [])[:16] if safe_text(c, 48, strip=True)},
                    "reg_suffixes": {safe_text(s, 64, strip=True).upper()
                                     for s in (rule.get("reg_suffixes") or [])[:32] if safe_text(s, 64, strip=True)},
                    "read_action": safe_text(rule.get("read_action"), 48, strip=True).lower() or "clear",
                    "read_side_effect": safe_text(rule.get("read_side_effect"), 240, strip=True),
                })

            for tkey, rows in (data.get("ip_templates") or {}).items():
                key = safe_text(tkey, 64, strip=True)
                if not key or not isinstance(rows, list):
                    continue
                parsed_rows = []
                for item in rows[:256]:
                    if not isinstance(item, dict):
                        continue
                    off = _parse_addr(item.get("offset"))
                    rname = safe_text(item.get("name"), 80, strip=True)
                    rsz = safe_int(item.get("size"), 4, minimum=1, maximum=8) or 4
                    if off is None or not rname:
                        continue
                    ra = safe_text(item.get("read_action"), 48, strip=True).lower()
                    rs = bool(item.get("read_sensitive") or ra)
                    parsed_rows.append({
                        "offset": off,
                        "name": rname,
                        "size": rsz,
                        "desc": safe_text(item.get("desc"), 240, strip=True),
                        "read_sensitive": rs,
                        "read_action": ra,
                        "read_side_effect": safe_text(item.get("read_side_effect"), 240, strip=True),
                    })
                if parsed_rows:
                    ip_templates[key] = parsed_rows

    # Resolve profile inheritance and SCS inclusion once during load.
    profiles: list[dict] = []
    for pid, prof in raw_profiles.items():
        regs = list(prof["registers"])
        parent_id = prof.get("inherit_registers_from")
        if parent_id and parent_id in raw_profiles and parent_id != pid:
            seen_addrs = {r["addr"] for r in regs}
            for preg in raw_profiles[parent_id]["registers"]:
                if preg["addr"] not in seen_addrs:
                    regs.append(dict(preg))
                    seen_addrs.add(preg["addr"])
        if prof.get("include_scs"):
            seen_addrs = {r["addr"] for r in regs}
            for sreg in scs_regs:
                if sreg["addr"] not in seen_addrs:
                    regs.append(dict(sreg))
                    seen_addrs.add(sreg["addr"])
        entry = dict(prof)
        entry["registers"] = regs
        profiles.append(entry)

    # Sort MCU rules: highest priority first, then external packs, then longer token, then load order.
    mcu_rules.sort(key=lambda r: (-r["priority"], -r["origin_boost"], -len(r["token"]), r["order"]))
    profiles.sort(key=lambda p: (-p["priority"], -p["origin_boost"], p["id"]))

    return {
        "schema_version": SCHEMA_VERSION,
        "packs": packs,
        "errors": errors,
        "mcu_rules": mcu_rules,
        "scs_registers": scs_regs,
        "mmio_profiles": profiles,
        "dts_alias_rules": dts_alias_rules,
        "read_sensitive_rules": read_sensitive_rules,
        "ip_templates": ip_templates,
    }


def _kb() -> dict:
    global _CACHE
    with _LOCK:
        if _CACHE is None:
            _CACHE = _load_all()
        return _CACHE


def reload_kb(extra_dirs=None) -> dict:
    """Force reload of built-in and external Chip KB packs (e.g. after adding a pack)."""
    global _CACHE
    with _LOCK:
        _CACHE = _load_all(extra_dirs=extra_dirs)
        return kb_manifest()


def kb_manifest() -> dict:
    kb = _kb()
    return {
        "schema_version": kb["schema_version"],
        "digest": kb_digest(),
        "packs_count": len(kb["packs"]),
        "packs": [dict(p) for p in kb["packs"]],
        "mcu_rules_count": len(kb["mcu_rules"]),
        "mmio_profiles_count": len(kb["mmio_profiles"]),
        "dts_alias_rules_count": len(kb["dts_alias_rules"]),
        "read_sensitive_rules_count": len(kb["read_sensitive_rules"]),
        "ip_templates_count": len(kb["ip_templates"]),
        "errors": [dict(e) for e in kb["errors"]],
    }


def kb_digest() -> str:
    """Return a deterministic SHA-256 digest of all loaded ChipKB packs & rules."""
    kb = _kb()
    payload = {
        "schema_version": kb["schema_version"],
        "packs": [(p["pack_id"], p["pack_version"], p["origin"]) for p in kb["packs"]],
        "mcu_rules": [(r["token"], r["priority"], r["pack_id"]) for r in kb["mcu_rules"]],
        "profiles": [(p["id"], p["pack_id"], len(p["registers"])) for p in kb["mmio_profiles"]],
        "ip_templates": sorted((k, len(v)) for k, v in kb["ip_templates"].items()),
    }
    blob = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def all_ip_templates() -> dict[str, list[dict]]:
    return {k: [dict(r) for r in v] for k, v in _kb()["ip_templates"].items()}


def load_user_reg_table(path_or_rows) -> dict | None:
    """Load a user-supplied JSON or CSV custom register table into a bounded MMIO profile.

    Useful for domestic RISC-V or proprietary MCUs without CMSIS-SVD or DTS.
    Every entry is explicitly stamped with ``catalog_source="user_reg_table"``.
    """
    rows_raw = []
    source_label = "user_reg_table"
    if isinstance(path_or_rows, (str, Path)):
        p = Path(path_or_rows).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"自定义寄存器表不存在: {p}")
        if p.stat().st_size > MAX_PACK_BYTES:
            raise ValueError("自定义寄存器表超过 2 MiB 上限")
        source_label = p.name
        if p.suffix.lower() == ".csv":
            with p.open("r", encoding="utf-8-sig", newline="") as fh:
                reader = csv.DictReader(fh)
                for idx, r in enumerate(reader):
                    if idx >= MAX_REGS_PER_PROFILE:
                        break
                    rows_raw.append(dict(r))
        else:
            doc = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                rows_raw = list(doc.get("registers") or doc.get("regs") or [])[:MAX_REGS_PER_PROFILE]
            elif isinstance(doc, list):
                rows_raw = doc[:MAX_REGS_PER_PROFILE]
            else:
                raise ValueError("自定义寄存器表 JSON 必须是对象或数组")
    elif isinstance(path_or_rows, (list, tuple)):
        rows_raw = list(path_or_rows)[:MAX_REGS_PER_PROFILE]
    else:
        return None

    reg_details = []
    for raw in rows_raw:
        norm = _normalize_reg_entry(raw)
        if norm is not None:
            norm["catalog_source"] = "user_reg_table"
            reg_details.append(norm)
    if not reg_details:
        return None
    return {
        "id": "user_reg_table",
        "family": f"user-reg-table ({source_label})",
        "pack_id": "user-reg-table",
        "pack_version": "1.0",
        "catalog_source": "user_reg_table",
        "regions": tuple(),
        "regs": tuple(
            (r["addr"], r["name"], r["peripheral"], r["category"], r["desc"])
            for r in reg_details
        ),
        "reg_details": reg_details,
    }


def mcu_rules() -> list[tuple[str, dict]]:
    return [(row["token"], dict(row["profile"])) for row in _kb()["mcu_rules"]]


def lookup_mcu(text) -> dict | None:
    key = _norm_token(text)
    if not key:
        return None
    for row in _kb()["mcu_rules"]:
        if row["token"] in key:
            out = dict(row["profile"])
            out["matched_key"] = row["token"]
            out["kb_pack"] = f"{row['pack_id']}@{row['pack_version']}"
            return out
    return None


def scs_registers() -> list[dict]:
    return [dict(r) for r in _kb()["scs_registers"]]


def mmio_profile_for(family_or_proc: str, lang_id: str = "", base: int = 0) -> dict | None:
    key = (safe_text(family_or_proc, 128) + " " + safe_text(lang_id, 128)).upper()
    for prof in _kb()["mmio_profiles"]:
        token_hit = any(tok in key for tok in prof["match_tokens"])
        base_hit = bool(base and base in prof["match_bases"])
        if token_hit or base_hit:
            return {
                "id": prof["id"],
                "family": prof["family"],
                "pack_id": prof["pack_id"],
                "pack_version": prof["pack_version"],
                "default_base": prof.get("default_base"),
                "regions": prof["regions"],
                "regs": tuple(
                    (r["addr"], r["name"], r["peripheral"], r["category"], r["desc"])
                    for r in prof["registers"]
                ),
                "reg_details": [dict(r) for r in prof["registers"]],
            }
    return None


def all_mmio_profiles() -> list[dict]:
    return [dict(p) for p in _kb()["mmio_profiles"]]


def ip_template_registers(key: str) -> list[dict]:
    rows = _kb()["ip_templates"].get(safe_text(key, 64, strip=True)) or []
    return [dict(r) for r in rows]


def classify_read_sensitive(reg_name: str, *, category: str = "", svd_read_action: str = "",
                            svd_modified_write: str = "", desc: str = "") -> dict:
    """Determine if reading a peripheral register may trigger hardware side effects.

    Priority:
    1. Explicit CMSIS-SVD ``<readAction>`` (highest authority, ``source="svd"``).
    2. Chip KB ``read_sensitive_rules`` matching category + register suffix (``source="chip_kb"``).
    3. Description heuristics for read-to-clear / pop FIFO notes (``source="svd_desc"``).
    """
    ra = safe_text(svd_read_action, 48, strip=True)
    ra_low = ra.lower()
    if ra_low in _SVD_READ_ACTION_DESC:
        return {
            "read_sensitive": True,
            "read_action": ra,
            "read_side_effect": _SVD_READ_ACTION_DESC[ra_low],
            "side_effect_source": "svd",
        }
    cat = safe_text(category, 48, strip=True).lower()
    name_up = safe_text(reg_name, 128, strip=True).upper()
    parts = [p for p in re.split(r"[^A-Z0-9]+", name_up) if p]
    suffix = parts[-1] if parts else name_up
    tail2 = "_".join(parts[-2:]) if len(parts) >= 2 else suffix
    tail3 = "_".join(parts[-3:]) if len(parts) >= 3 else tail2

    for rule in _kb()["read_sensitive_rules"]:
        cats = rule["categories"]
        if "any" not in cats and cat not in cats:
            continue
        if (suffix in rule["reg_suffixes"] or tail2 in rule["reg_suffixes"]
                or tail3 in rule["reg_suffixes"] or name_up in rule["reg_suffixes"]):
            return {
                "read_sensitive": True,
                "read_action": rule["read_action"],
                "read_side_effect": rule["read_side_effect"] or "读取该寄存器可能存在硬件副作用",
                "side_effect_source": f"chip_kb:{rule['pack_id']}",
            }

    desc_low = safe_text(desc, 240, strip=True).lower()
    if any(k in desc_low for k in ("read-to-clear", "cleared by reading", "clear on read",
                                    "cleared on read", "pop fifo", "pops from fifo")):
        return {
            "read_sensitive": True,
            "read_action": "clear",
            "read_side_effect": "寄存器说明提示读取该寄存器可能清除状态位或弹出 FIFO",
            "side_effect_source": "svd_desc",
        }
    return {
        "read_sensitive": False,
        "read_action": "",
        "read_side_effect": "",
        "side_effect_source": "",
    }


def match_dts_alias_to_svd(dt_name: str, svd_names: list[str], chip_tokens=()) -> list[dict]:
    """Match a DTS peripheral/alias name to SVD peripheral instances using Chip KB rules."""
    cleaned = safe_text(dt_name, 128, strip=True).lower().split("@", 1)[0]
    if not cleaned or not svd_names:
        return []
    svd_by_up = {safe_text(n, 128, strip=True).upper(): n for n in svd_names if n}
    token_blob = " ".join(safe_text(t, 64, strip=True).lower() for t in (chip_tokens or ()))
    hits: list[dict] = []
    seen: set[str] = set()
    for rule in _kb()["dts_alias_rules"]:
        ctoks = rule["chip_tokens"]
        if ctoks and token_blob and not any(ct in token_blob for ct in ctoks):
            continue
        m = rule["regex"].match(cleaned)
        if not m:
            continue
        grp = m.group(1) if m.lastindex else ""
        n_int = int(grp) if grp.isdigit() else None
        for cand_tpl in rule["svd_candidates"]:
            cand = cand_tpl
            if "{n1}" in cand:
                if n_int is None:
                    continue
                cand = cand.replace("{n1}", str(n_int + 1))
            if "{n}" in cand:
                cand = cand.replace("{n}", grp)
            if "{U}" in cand:
                cand = cand.replace("{U}", grp.upper())
            cand_up = cand.upper()
            if cand_up in svd_by_up and cand_up not in seen:
                seen.add(cand_up)
                hits.append({
                    "svd_name": svd_by_up[cand_up],
                    "rule_pack": rule["pack_id"],
                    "pattern": rule["pattern"],
                })
    return hits
