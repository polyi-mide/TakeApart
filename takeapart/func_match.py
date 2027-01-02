"""Address-independent stripped function matching for cross-version firmware diff.

Compares functions across firmware revisions using semantic fingerprints rather
than raw addresses, so relinking, ASLR, segment shifts, or stripped symbols do
not produce 100% false-positive churn:
  - Stage 1: Exact semantic fingerprint match (normalized MMIO register +
    access-type set + CFG block/edge shape + GPIO bit pattern).
  - Stage 2: Bounded greedy bipartite similarity matching across MMIO
    register Jaccard, peripheral Jaccard, CFG shape similarity, and optional
    non-generic symbol names / string cues.

Every match records an explicit tier (``exact``, ``probable``, ``candidate``,
``unknown``), match rationale, whether the function was merely relocated
(``relocated_only``), and exact MMIO / GPIO-bit deltas.
"""

from __future__ import annotations

import re

from .safe_text import safe_text, safe_int

MAX_FUNCS_MATCH = 256

_GENERIC_FN_RE = re.compile(
    r"^(?:fun|sub|fn|func|loc|lab|thunk|subroutine)[_@]?[0-9a-fA-F]*$",
    re.IGNORECASE,
)


def _is_meaningful_name(name: str) -> bool:
    s = safe_text(name, 160, strip=True)
    if not s or _GENERIC_FN_RE.match(s):
        return False
    return True


def _extract_fingerprints(report: dict) -> list[dict]:
    """Build bounded address-independent function fingerprints from a pipeline report."""
    if not isinstance(report, dict):
        return []
    stages = report.get("stages") if isinstance(report.get("stages"), dict) else {}
    fw = stages.get("firmware") if isinstance(stages.get("firmware"), dict) else {}
    pidx = fw.get("peripheral_index") if isinstance(fw.get("peripheral_index"), dict) else {}
    cfg_anchors = fw.get("cfg_anchors") if isinstance(fw.get("cfg_anchors"), list) else []

    by_key: dict[str, dict] = {}

    def _slot(fkey: str, fname: str, ea_hex: str) -> dict:
        rec = by_key.get(fkey)
        if rec is None:
            rec = {
                "key": fkey,
                "function_name": fname or "subroutine",
                "function_ea_hex": ea_hex,
                "peripherals": set(),
                "mmio_ops": set(),
                "gpio_bits": {},
                "cfg_blocks": 0,
                "cfg_edges": 0,
                "cfg_insns": 0,
                "cfg_unknown": 0,
                "strings": set(),
            }
            by_key[fkey] = rec
        else:
            if not _is_meaningful_name(rec["function_name"]) and _is_meaningful_name(fname):
                rec["function_name"] = fname
            if not rec["function_ea_hex"] and ea_hex:
                rec["function_ea_hex"] = ea_hex
        return rec

    for fn in (pidx.get("by_function") or [])[:MAX_FUNCS_MATCH]:
        if not isinstance(fn, dict):
            continue
        ea_hex = safe_text(fn.get("function_ea_hex"), 64, strip=True).lower()
        fname = safe_text(fn.get("function_name"), 160, strip=True)
        fkey = ea_hex or fname
        if not fkey:
            continue
        slot = _slot(fkey, fname, ea_hex)
        for p in (fn.get("peripherals") or ()):
            sp = safe_text(p, 80, strip=True).upper()
            if sp:
                slot["peripherals"].add(sp)
        for acc in (fn.get("accesses") or ()):
            if not isinstance(acc, dict):
                continue
            reg = safe_text(acc.get("register"), 160, strip=True).upper()
            atype = safe_text(acc.get("access_type"), 24, strip=True).lower() or "access"
            if reg:
                slot["mmio_ops"].add(f"{reg}:{atype}")
            gbits = [int(b) for b in (acc.get("gpio_bits") or ()) if isinstance(b, int)]
            if reg and gbits:
                slot["gpio_bits"].setdefault(reg, set()).update(gbits)

    for anc in cfg_anchors[:MAX_FUNCS_MATCH]:
        if not isinstance(anc, dict):
            continue
        ea_raw = anc.get("function_ea")
        if isinstance(ea_raw, int):
            ea_hex = f"0x{ea_raw:x}"
        else:
            ea_str = safe_text(ea_raw, 64, strip=True).lower()
            try:
                ea_hex = f"0x{int(ea_str, 0):x}" if ea_str else ""
            except ValueError:
                ea_hex = ea_str
        fname = safe_text(anc.get("function_name"), 160, strip=True)
        fkey = ea_hex or fname
        if not fkey:
            continue
        slot = _slot(fkey, fname, ea_hex)
        stats = anc.get("stats") if isinstance(anc.get("stats"), dict) else {}
        slot["cfg_blocks"] = max(slot["cfg_blocks"], safe_int(stats.get("blocks"), 0, minimum=0) or 0)
        slot["cfg_edges"] = max(slot["cfg_edges"], safe_int(stats.get("edges"), 0, minimum=0) or 0)
        slot["cfg_insns"] = max(slot["cfg_insns"], safe_int(stats.get("instructions"), 0, minimum=0) or 0)
        unk = anc.get("unknown")
        if isinstance(unk, list):
            slot["cfg_unknown"] = max(slot["cfg_unknown"], len(unk))

    out = []
    for rec in by_key.values():
        out.append({
            "key": rec["key"],
            "function_name": rec["function_name"],
            "function_ea_hex": rec["function_ea_hex"],
            "peripherals": sorted(rec["peripherals"]),
            "mmio_ops": sorted(rec["mmio_ops"]),
            "gpio_bits": {k: sorted(v) for k, v in sorted(rec["gpio_bits"].items())},
            "cfg_shape": [rec["cfg_blocks"], rec["cfg_edges"], rec["cfg_insns"]],
            "cfg_unknown": rec["cfg_unknown"],
        })
    out.sort(key=lambda r: (r["function_ea_hex"], r["function_name"]))
    return out[:MAX_FUNCS_MATCH]


def _jaccard(a: list[str], b: list[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / float(len(sa | sb))


def _cfg_similarity(a: list[int], b: list[int]) -> float:
    if a == b:
        return 1.0 if any(a) else 0.5
    if not any(a) or not any(b):
        return 0.0
    sims = []
    for x, y in zip(a, b):
        hi = max(x, y)
        sims.append(1.0 if hi == 0 else (min(x, y) / float(hi)))
    return sum(sims) / len(sims)


def _pair_score(left: dict, right: dict) -> tuple[float, list[str]]:
    reasons: list[str] = []
    has_mmio = bool(left["mmio_ops"] or right["mmio_ops"])
    has_cfg = bool(any(left["cfg_shape"]) or any(right["cfg_shape"]))

    mmio_j = _jaccard(left["mmio_ops"], right["mmio_ops"]) if has_mmio else 0.0
    periph_j = _jaccard(left["peripherals"], right["peripherals"]) if has_mmio else 0.0
    cfg_s = _cfg_similarity(left["cfg_shape"], right["cfg_shape"]) if has_cfg else 0.0

    same_name = (
        _is_meaningful_name(left["function_name"])
        and left["function_name"] == right["function_name"]
    )
    if same_name:
        reasons.append("symbol_name")
    if has_mmio and mmio_j > 0:
        reasons.append(f"mmio_ops({mmio_j:.2f})")
    elif has_mmio and periph_j > 0:
        reasons.append(f"peripherals({periph_j:.2f})")
    if has_cfg and cfg_s >= 0.7:
        reasons.append(f"cfg_shape({cfg_s:.2f})")

    if has_mmio and has_cfg:
        score = 0.50 * mmio_j + 0.20 * periph_j + 0.22 * cfg_s + (0.08 if same_name else 0.0)
    elif has_mmio:
        score = 0.65 * mmio_j + 0.25 * periph_j + (0.10 if same_name else 0.0)
    elif has_cfg:
        score = 0.75 * cfg_s + (0.25 if same_name else 0.0)
    else:
        score = 1.0 if same_name else 0.0
    return round(min(1.0, score), 4), reasons


def _semantic_delta(left: dict, right: dict) -> dict:
    l_ops, r_ops = set(left["mmio_ops"]), set(right["mmio_ops"])
    mmio_added = sorted(r_ops - l_ops)
    mmio_removed = sorted(l_ops - r_ops)
    gpio_changes = []
    for reg in sorted(set(left["gpio_bits"]) | set(right["gpio_bits"])):
        lb = left["gpio_bits"].get(reg, [])
        rb = right["gpio_bits"].get(reg, [])
        if lb != rb:
            gpio_changes.append({"register": reg, "before": lb, "after": rb})
    cfg_changed = left["cfg_shape"][:2] != right["cfg_shape"][:2]
    addr_relocated = (
        bool(left["function_ea_hex"] and right["function_ea_hex"])
        and left["function_ea_hex"] != right["function_ea_hex"]
    )
    relocated_only = not (mmio_added or mmio_removed or gpio_changes or cfg_changed)
    return {
        "address_relocated": addr_relocated,
        "relocated_only": relocated_only,
        "mmio_added": mmio_added,
        "mmio_removed": mmio_removed,
        "gpio_bits_changed": gpio_changes,
        "cfg_changed": cfg_changed,
    }


def match_functions(left_report: dict, right_report: dict) -> dict:
    """Match functions across two reports by semantic fingerprint instead of raw address."""
    left_fns = _extract_fingerprints(left_report)
    right_fns = _extract_fingerprints(right_report)
    matched: list[dict] = []
    used_l: set[int] = set()
    used_r: set[int] = set()

    # Stage 1: Exact semantic fingerprint match (immune to address relocation and stripping).
    for li, lf in enumerate(left_fns):
        for ri, rf in enumerate(right_fns):
            if ri in used_r:
                continue
            same_sem = (
                bool(lf["mmio_ops"])
                and lf["mmio_ops"] == rf["mmio_ops"]
                and lf["gpio_bits"] == rf["gpio_bits"]
                and lf["cfg_shape"][:2] == rf["cfg_shape"][:2]
            )
            if same_sem:
                used_l.add(li)
                used_r.add(ri)
                delta = _semantic_delta(lf, rf)
                matched.append({
                    "match_tier": "exact",
                    "score": 1.0,
                    "matched_by": ["mmio_ops_exact", "gpio_bits_exact", "cfg_shape_exact"],
                    "left": {"name": lf["function_name"], "ea": lf["function_ea_hex"]},
                    "right": {"name": rf["function_name"], "ea": rf["function_ea_hex"]},
                    **delta,
                })
                break

    # Stage 2: Ranked similarity pairing for modified or partially-stripped functions.
    candidates: list[tuple[float, int, int, list[str]]] = []
    for li, lf in enumerate(left_fns):
        if li in used_l:
            continue
        for ri, rf in enumerate(right_fns):
            if ri in used_r:
                continue
            sc, reasons = _pair_score(lf, rf)
            if sc >= 0.50:
                candidates.append((sc, li, ri, reasons))
    candidates.sort(key=lambda item: (-item[0], item[1], item[2]))

    for sc, li, ri, reasons in candidates:
        if li in used_l or ri in used_r:
            continue
        used_l.add(li)
        used_r.add(ri)
        lf, rf = left_fns[li], right_fns[ri]
        delta = _semantic_delta(lf, rf)
        tier = "probable" if sc >= 0.78 else "candidate"
        matched.append({
            "match_tier": tier,
            "score": sc,
            "matched_by": reasons,
            "left": {"name": lf["function_name"], "ea": lf["function_ea_hex"]},
            "right": {"name": rf["function_name"], "ea": rf["function_ea_hex"]},
            **delta,
        })

    unmatched_left = [
        {"name": left_fns[i]["function_name"], "ea": left_fns[i]["function_ea_hex"],
         "peripherals": left_fns[i]["peripherals"], "match_tier": "unknown"}
        for i in range(len(left_fns)) if i not in used_l
    ]
    unmatched_right = [
        {"name": right_fns[i]["function_name"], "ea": right_fns[i]["function_ea_hex"],
         "peripherals": right_fns[i]["peripherals"], "match_tier": "unknown"}
        for i in range(len(right_fns)) if i not in used_r
    ]

    return {
        "summary": {
            "left_total": len(left_fns),
            "right_total": len(right_fns),
            "matched_total": len(matched),
            "relocated_only": sum(1 for m in matched if m["relocated_only"]),
            "semantically_changed": sum(1 for m in matched if not m["relocated_only"]),
            "unmatched_removed": len(unmatched_left),
            "unmatched_added": len(unmatched_right),
        },
        "matches": matched,
        "unmatched_removed": unmatched_left,
        "unmatched_added": unmatched_right,
    }
