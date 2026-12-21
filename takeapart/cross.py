"""软硬联动：把硬件文件（PCB / 原理图）与固件文件、解包根目录放在一起分析。

只读、离线、无外部依赖：
- MCU / Flash 档案（chipdb）→ 建议的静态载入参数（proc / base / entry）
- 固件前若干 MB 字符串扫描 → 与板上 MCU / Flash 型号一致的证据（偏移 + 上下文）
- 固件大小与板上 Flash 容量拟合
- 合并原理图安全审查与固件体检发现，输出跨域联合风险
- 输出 Markdown 报告

所有读取都有上限（扫描窗口、匹配条数、发现条数），结果只作为排查线索。
"""

import re
from pathlib import Path

from . import chipdb
from . import fwhealth
from . import hwaudit
from .hardware import analyze_debug

SCAN_LIMIT = 4 * 1024 * 1024  # 固件字符串扫描窗口（前 4 MB）
MAX_MATCHES = 36
MAX_HINTS = 10
MAX_RISKS = 48
MAX_FW_FINDINGS = 16
MAX_AUDIT_RISKS = 12
MAX_ROOTFS_RISKS = 12

_SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_SRC_LABEL = {"joint": "软硬联合", "hw": "硬件审查", "fw": "固件体检"}

_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{3,39}$")
_FW_FLASH_RE = re.compile(
    rb"(?:W25Q|W25X|GD25Q|GD25LQ|MX25L|MX25U|S25FL|N25Q|MT25Q|IS25LP|IS25WP|"
    rb"EN25Q|XT25F|FM25Q|AT25SF|SST25VF|BY25Q|P25Q)\d{2,3}")

_MARKERS = (
    ("ESP-IDF", "ESP-IDF"), ("OPENWRT", "OpenWrt"), ("U-BOOT", "U-Boot"), ("BUSYBOX", "BusyBox"),
    ("FREERTOS", "FreeRTOS"), ("RT-THREAD", "RT-Thread"), ("ZEPHYR", "Zephyr"),
    ("THREADX", "ThreadX"), ("STM32CUBE", "STM32Cube"), ("CMSIS", "CMSIS"),
    ("LINUX", "Linux"), ("VXWORKS", "VxWorks"), ("NUTTX", "NuttX"),
)

_MAGICS = (
    (b"\x7fELF", "ELF"),
    (b"\x1f\x8b", "gzip"),
    (b"PK\x03\x04", "zip"),
    (b"hsqs", "SquashFS (LE)"),
    (b"sqsh", "SquashFS (BE)"),
    (b"UBI#", "UBI"),
    (b"\x85\x19", "JFFS2"),
    (b"\xd0\x0d\xfe\xed", "DTB (FDT)"),
    (b"\x27\x05\x19\x56", "uImage"),
    (b"ANDROID!", "Android boot"),
    (b"\x04\x22\x4d\x18", "LZ4"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"BZh", "bzip2"),
    (b"CRAM", "cramfs"),
    (b"HDR0", "TRX"),
)


def _fmt_size(n):
    n = int(n or 0)
    if n >= 1024 ** 3:
        return "%.2f GB" % (n / float(1024 ** 3))
    if n >= 1024 ** 2:
        return "%.2f MB" % (n / 1048576.0)
    if n >= 1024:
        return "%.1f KB" % (n / 1024.0)
    return "%d B" % n


def _norm(text):
    return re.sub(r"[^A-Z0-9]", "", str(text or "").upper())


def _plausible_part(text):
    t = str(text or "").strip()
    if not t or not t.isascii() or not _PART_RE.match(t):
        return False
    return any(ch.isdigit() for ch in t) and any(ch.isalpha() for ch in t)


def _context(data, off, length, enc, radius=24):
    if enc == "utf-16le":
        raw = data[max(0, off - radius * 2): off + length * 2 + radius * 2]
        txt = raw.decode("utf-16le", "ignore")
        return "".join(ch if ch.isprintable() else "·" for ch in txt).strip("·")
    raw = data[max(0, off - radius): off + length + radius]
    txt = "".join(chr(b) if 32 <= b < 127 else "·" for b in raw)
    return txt.strip("·")


def _find_needle(data, up, needle, max_hits=3):
    out = []
    try:
        nb = needle.encode("ascii", "ignore").upper()
    except Exception:
        return out
    if not nb:
        return out
    start = 0
    while len(out) < max_hits:
        idx = up.find(nb, start)
        if idx < 0:
            break
        out.append((idx, "ascii"))
        start = idx + len(nb)
    if not out:
        nb16 = needle.encode("utf-16le")
        start = 0
        while len(out) < max_hits:
            idx = data.find(nb16, start)
            if idx < 0:
                break
            out.append((idx, "utf-16le"))
            start = idx + len(nb16)
    return out


def _build_needles(mcu, flash):
    """返回 (priority, kind, designator, model, needle, strength)。exact 先于 family。"""
    out = []
    for c in mcu:
        des = c.get("designator") or ""
        comment = str(c.get("comment") or "").strip()
        prof = c.get("profile") or {}
        exact = comment if _plausible_part(comment) else ""
        if exact:
            out.append((0, "mcu", des, comment, exact, "exact"))
        fam = str(prof.get("family") or "").replace(" ", "")
        if len(fam) >= 4 and fam.upper() != exact.upper():
            out.append((1, "mcu", des, comment or fam, fam, "family"))
        elif not exact and c.get("matched"):
            out.append((1, "mcu", des, comment or c["matched"], c["matched"], "family"))
    for c in flash:
        des = c.get("designator") or ""
        comment = str(c.get("comment") or "").strip()
        exact = comment if _plausible_part(comment) else ""
        if exact:
            out.append((0, "flash", des, comment, exact, "exact"))
        cap = chipdb.decode_flash(comment) or {}
        token = str(cap.get("token") or "").upper()
        if len(token) >= 5 and token != exact.upper():
            out.append((1, "flash", des, comment or token, token, "family"))
        elif not exact and c.get("matched"):
            out.append((1, "flash", des, comment or c["matched"], c["matched"], "family"))
    return out


def _scan_needles(needles, data, up):
    found = []
    seen = set()
    seen_comp = set()
    for prio, kind, des, model, needle, strength in sorted(needles, key=lambda x: x[0]):
        if strength == "family" and (kind, des) in seen_comp:
            continue
        hits = _find_needle(data, up, needle, max_hits=3 if strength == "exact" else 2)
        if not hits:
            continue
        if strength == "exact":
            seen_comp.add((kind, des))
        for off, enc in hits:
            key = (kind, des, needle.upper(), off)
            if key in seen or len(found) >= MAX_MATCHES:
                continue
            seen.add(key)
            found.append({
                "kind": kind, "strength": strength, "designator": des, "model": model,
                "needle": needle, "offset": off, "offset_hex": hex(off),
                "encoding": enc, "context": _context(data, off, len(needle), enc),
            })
    found.sort(key=lambda m: (0 if m["strength"] == "exact" else 1, m["offset"]))
    return found


def _hint_matches(mcu, flash, data, up, has_mcu_hit, has_flash_hit):
    """板上没有命中时的固件线索（或与板上芯片不一致的线索）。"""
    out = []
    board_fams = {_norm((c.get("profile") or {}).get("family") or "") for c in mcu}
    board_fams.discard("")
    if not has_mcu_hit:
        for tok in chipdb.FIRMWARE_TOKENS:
            if len(out) >= 6:
                break
            nt = _norm(tok)
            if any(nt in bf or bf in nt for bf in board_fams):
                continue
            nb = tok.encode("ascii", "ignore")
            idx = up.find(nb)
            if idx < 0:
                continue
            prof = chipdb.lookup_mcu(tok) or {}
            out.append({
                "kind": "hint", "strength": "hint", "designator": "", "model": tok,
                "needle": tok, "offset": idx, "offset_hex": hex(idx), "encoding": "ascii",
                "context": _context(data, idx, len(nb), "ascii"),
                "family": prof.get("family") or tok, "core": prof.get("core") or "",
                "proc": prof.get("proc") or "", "base": prof.get("base") or "",
                "arch": prof.get("arch_label") or "",
            })
    if not has_flash_hit:
        board_tokens = set()
        for c in flash:
            cap = chipdb.decode_flash(c.get("comment")) or chipdb.decode_flash(c.get("pattern")) or {}
            if cap.get("token"):
                board_tokens.add(str(cap["token"]).upper())
        seen = set()
        for m in _FW_FLASH_RE.finditer(up):
            if len(out) >= MAX_HINTS:
                break
            tok = m.group(0).decode("ascii", "ignore")
            if tok in seen or any(tok.startswith(bt) or bt.startswith(tok) for bt in board_tokens):
                continue
            seen.add(tok)
            cap = chipdb.decode_flash(tok)
            if not cap:
                continue
            idx = m.start()
            out.append({
                "kind": "hint", "strength": "hint", "designator": "", "model": cap["token"],
                "needle": tok, "offset": idx, "offset_hex": hex(idx), "encoding": "ascii",
                "context": _context(data, idx, len(tok), "ascii"),
                "capacity_label": cap["capacity_label"], "capacity_bytes": cap["capacity_bytes"],
            })
    return out


def _fw_magic(head):
    for sig, name in _MAGICS:
        if head.startswith(sig):
            return {"type": name, "hex": head[:4].hex()}
    return {"type": "", "hex": head[:4].hex()}


def _scan_firmware(path, mcu, flash):
    p = Path(path)
    size = p.stat().st_size
    with p.open("rb") as f:
        data = f.read(SCAN_LIMIT)
    up = data.upper()
    magic = _fw_magic(data[:16])
    markers = []
    for token, label in _MARKERS:
        if len(markers) >= 8:
            break
        if token.encode("ascii") in up and label not in markers:
            markers.append(label)
    needles = _build_needles(mcu, flash)
    matches = _scan_needles(needles, data, up) if needles else []
    has_mcu_hit = any(m["kind"] == "mcu" for m in matches)
    has_flash_hit = any(m["kind"] == "flash" for m in matches)
    hints = _hint_matches(mcu, flash, data, up, has_mcu_hit, has_flash_hit)
    info = {
        "path": str(p), "name": p.name, "size": size, "size_label": _fmt_size(size),
        "scanned": len(data), "truncated": size > len(data),
        "magic": magic, "markers": markers,
        "matches": matches, "hints": hints,
    }
    return info


def _risk(severity, title, detail="", suggestion="", source="joint", rule="", evidence=None,
          path="", rid=""):
    return {
        "severity": severity, "title": title, "detail": detail, "suggestion": suggestion,
        "source": source, "rule": rule, "evidence": evidence or {}, "path": path, "id": rid,
    }


def _fit(fw_size, flash):
    cands = [c for c in flash if c.get("capacity_bytes")]
    if not cands or fw_size is None:
        return None
    c = cands[0]
    cap = int(c["capacity_bytes"])
    fits = fw_size <= cap
    spare = cap - fw_size
    return {
        "designator": c.get("designator") or "",
        "model": c.get("comment") or c.get("matched") or "",
        "capacity_bytes": cap,
        "capacity_label": c.get("capacity_label") or chipdb._size_label(cap),
        "firmware_bytes": int(fw_size),
        "firmware_label": _fmt_size(fw_size),
        "fits": bool(fits),
        "ratio": round((fw_size / float(cap)) if cap else 0.0, 3),
        "spare_bytes": int(spare),
        "spare_label": _fmt_size(abs(spare)),
    }


def _analyze_rootfs(root):
    try:
        res = fwhealth.analyze_rootfs(root, reveal=False)
    except Exception as e:
        return None, "解包目录体检失败：%s" % e
    findings = list(res.get("findings") or [])
    titles = [str(f.get("title") or "") for f in findings]
    accounts = res.get("accounts") or {}
    out = {
        "root": res.get("root"),
        "files": res.get("files"),
        "bytes": res.get("bytes"),
        "truncated": bool(res.get("truncated")),
        "summary": res.get("summary") or {},
        "total_findings": len(findings),
        "findings": [{"level": f.get("level"), "title": f.get("title"),
                      "path": f.get("path") or "", "detail": f.get("detail") or ""}
                     for f in findings[:MAX_FW_FINDINGS]],
        "versions": res.get("versions") or {},
        "elf_summary": res.get("elf_summary") or {},
        "accounts": {
            "empty_password": accounts.get("empty_password") or [],
            "uid0_non_root": accounts.get("uid0_non_root") or [],
        },
        "weak_signals": {
            "telnetd": any("telnetd" in t for t in titles),
            "ftpd": any("ftpd" in t for t in titles),
            "sh_shell": any("免密" in t or "/bin/sh" in t for t in titles),
        },
        "credentials": res.get("credentials") or 0,
        "credentials_masked": bool(res.get("credentials_masked")),
        "startup_scripts": (res.get("startup_scripts") or [])[:20],
    }
    return out, ""


def analyze_cross(model, firmware="", rootfs="", debug=None):
    """联合分析：model 为已解析的硬件模型；firmware/rootfs 可空。"""
    model = model or {}
    fw_path = ""
    if str(firmware or "").strip():
        p = Path(str(firmware).strip().strip('"')).expanduser()
        if not p.is_file():
            raise RuntimeError("固件文件不存在：%s" % p)
        fw_path = str(p)
    root_path = ""
    if str(rootfs or "").strip():
        r = Path(str(rootfs).strip().strip('"')).expanduser()
        if not r.is_dir():
            raise RuntimeError("解包目录不存在或不是目录：%s" % r)
        root_path = str(r)

    dbg = debug if isinstance(debug, dict) and "mcu" in debug else analyze_debug(model)
    mcu = list(dbg.get("mcu") or [])
    flash = list(dbg.get("flash") or [])
    buses = [{
        "bus": b.get("bus"), "group": b.get("group"), "signals": b.get("signals") or [],
        "confidence": b.get("confidence"), "pad_total": b.get("pad_total") or 0,
    } for b in (dbg.get("buses") or [])]

    notes = []
    fw_info = None
    matches = []
    hints = []
    fit = None
    if fw_path:
        fw_info = _scan_firmware(fw_path, mcu, flash)
        matches = fw_info["matches"]
        hints = fw_info["hints"]
        fit = _fit(fw_info["size"], flash)
        if fw_info["truncated"]:
            notes.append("固件较大（%s），仅扫描前 %s 的字符串。" % (
                fw_info["size_label"], _fmt_size(fw_info["scanned"])))
        if fw_info["magic"].get("type") == "ELF":
            notes.append("固件是 ELF 文件，载入静态分析时可自动识别架构（无需指定基址）。")
        exact = [m for m in matches if m["strength"] == "exact"]
        if exact:
            notes.append("固件中出现与板上器件一致的型号字符串：" + "、".join(
                "%s=%s@%s" % (m["designator"] or "?", m["model"], m["offset_hex"])
                for m in exact[:6]) + "（硬件与固件对应关系可信）。")
        if fit:
            if fit["fits"]:
                notes.append("固件大小 %s 可放入 %s %s 的 %s（占比 %.1f%%）。" % (
                    fit["firmware_label"], fit["designator"], fit["model"],
                    fit["capacity_label"], fit["ratio"] * 100.0))
        # 固件线索与板上型号不一致时提示
        mcu_hints = [h for h in hints if h.get("family") and h.get("proc")]
        if mcu and mcu_hints:
            notes.append("固件里出现与板上不同的芯片线索：" + "、".join(
                h["model"] for h in mcu_hints[:4]) + "，请确认固件与板卡是否匹配。")
    else:
        notes.append("未提供固件文件：仅完成硬件侧芯片档案与审查。")

    rootfs_info = None
    if root_path:
        rootfs_info, err = _analyze_rootfs(root_path)
        if err:
            notes.append(err)
    else:
        notes.append("未提供解包目录：跳过固件体检与跨域风险合并。")

    # ---- 原理图审查合并 ----
    audit_info = None
    audit_findings = []
    if model.get("sch_netlist"):
        try:
            a = hwaudit.audit_schematic(model)
            audit_findings = list(a.get("findings") or [])
            audit_info = {
                "summary": a.get("summary") or {},
                "stats": a.get("stats") or {},
                "total": len(audit_findings),
                "top": [f for f in audit_findings if f.get("severity") in ("high", "medium")][:MAX_AUDIT_RISKS],
            }
        except Exception as e:
            notes.append("原理图审查失败：%s" % e)

    # ---- 建议载入参数 ----
    primary = next((c for c in mcu if (c.get("profile") or {}).get("proc")), None) \
        or next((c for c in mcu if c.get("profile")), None) \
        or (mcu[0] if mcu else None)
    suggested = {}
    if primary:
        pr = primary.get("profile") or {}
        suggested = {
            "designator": primary.get("designator") or "",
            "model": primary.get("comment") or primary.get("pattern") or primary.get("matched") or "",
            "family": pr.get("family") or "",
            "vendor": pr.get("vendor") or "",
            "core": pr.get("core") or "",
            "arch_label": pr.get("arch_label") or primary.get("arch") or "",
            "proc": pr.get("proc") or "",
            "base": pr.get("base") or "",
            "entry": "",
            "debug": pr.get("debug") or "",
            "qemu": pr.get("qemu") or "",
            "note": pr.get("note") or "",
            "firmware": fw_path,
            "loadable": bool(pr.get("proc") or pr.get("base")),
        }
        if not pr:
            suggested["note"] = "识别到 MCU 候选但未匹配到内置芯片档案，请按数据手册选择架构与基址"
            notes.append("MCU 候选 %s %s 没有匹配到内置芯片档案。" % (
                primary.get("designator") or "?", primary.get("comment") or ""))
    elif not mcu:
        notes.append("板图里没有识别到 MCU/SoC 型号，无法给出静态载入参数；可参考固件线索手动选择架构与基址。")
    if not suggested and fw_info:
        if fw_info["magic"].get("type") == "ELF":
            suggested = {"proc": "", "base": "", "entry": "", "firmware": fw_path, "loadable": True,
                         "note": "固件是 ELF 文件，可直接自动识别架构载入"}
        else:
            suggested = {"proc": "", "base": "", "entry": "", "firmware": fw_path, "loadable": False,
                         "note": "板图未识别到 MCU 型号；请参考固件线索手动选择架构与基址"}

    # ---- 联合风险 ----
    risks = []
    bus_names = {b["bus"] for b in buses if b.get("bus")}
    debug_buses = [b for b in ("SWD", "JTAG", "UART") if b in bus_names]
    audit_rules = {f.get("rule") for f in audit_findings}
    weak = (rootfs_info or {}).get("weak_signals") or {}
    has_telnet = bool(weak.get("telnetd"))
    has_sh = bool(weak.get("sh_shell"))
    empty_pw = (rootfs_info or {}).get("accounts", {}).get("empty_password") or []
    uid0 = (rootfs_info or {}).get("accounts", {}).get("uid0_non_root") or []
    has_empty_pw = bool(empty_pw)
    has_uid0 = bool(uid0)
    has_creds = bool((rootfs_info or {}).get("credentials"))
    weak_remote = has_telnet or has_sh or has_empty_pw

    # 1) 板上调试/串口暴露 + 固件弱登录
    if debug_buses and weak_remote and rootfs_info:
        weak_bits = []
        if has_telnet:
            weak_bits.append("启动脚本启用 telnetd")
        if has_sh:
            weak_bits.append("启动脚本以 /bin/sh 免密接管登录")
        if has_empty_pw:
            weak_bits.append("空口令账户 %s" % "、".join(str(x) for x in empty_pw[:4]))
        if has_uid0:
            weak_bits.append("非 root UID 0 账户 %s" % "、".join(str(x) for x in uid0[:4]))
        sev = "high" if (("SWD" in debug_buses or "JTAG" in debug_buses) or has_telnet or has_sh) else "medium"
        risks.append(_risk(
            sev, "板上调试/串口（%s）与固件弱登录叠加" % "/".join(debug_buses),
            "板上发现 %s 调试总线；固件体检发现：%s。接触设备即可读取/控制固件，而固件侧又存在无需口令或明文登录的入口。"
            % ("/".join(debug_buses), "、".join(weak_bits)),
            "量产固件关闭 telnetd / 免密 shell 并设置口令；硬件侧禁用或保护调试口（选项字节/熔丝/仅保留受控工装）。",
            "joint", "joint-debug-weak-login"))
    # 2) 硬编码凭据 + 调试/串口暴露
    if has_creds and debug_buses and rootfs_info:
        risks.append(_risk(
            "medium", "固件含硬编码凭据，且板上调试/串口暴露",
            "固件体检发现 %d 处疑似硬编码凭据（默认打码）；板上存在 %s 调试/串口，接触设备即可提取固件并复用凭据。"
            % (rootfs_info.get("credentials") or 0, "/".join(debug_buses)),
            "移除固件中的硬编码凭据（改为每设备唯一密钥或安全存储），并限制调试口访问。",
            "joint", "joint-creds-debug"))
    # 3) 固件大小超过 Flash 容量
    if fit and not fit["fits"]:
        risks.append(_risk(
            "high", "固件大小超过板上 Flash 容量",
            "固件 %s 大于 %s %s 的 %s（超出 %s）。可能不是该板固件、经过压缩/加密，或实际使用外部存储/更大容量 Flash。"
            % (fit["firmware_label"], fit["designator"], fit["model"], fit["capacity_label"],
               fit["spare_label"]),
            "核对固件与板卡是否匹配；若为压缩/加密镜像，先解包或解密后再比较大小。",
            "joint", "joint-fw-too-big"))
    # 4) Flash 总线暴露 + 固件
    if "flash-exposed" in audit_rules and fw_info:
        extra = ""
        if fit:
            extra = "；板上 Flash 容量 %s，固件 %s" % (fit["capacity_label"], fit["firmware_label"])
        risks.append(_risk(
            "medium", "外部 Flash 总线暴露，固件可被离线读取/篡改",
            "原理图审查发现 Flash 总线引出到连接器或测试点%s。攻击者可离线读取或改写固件。" % extra,
            "对 Flash 总线加保护/灌封，固件启用安全启动与镜像签名/加密。",
            "joint", "joint-flash-exposed"))

    # 5) 合并审查 / 体检发现
    for f in audit_findings:
        if len(risks) >= MAX_RISKS:
            break
        if f.get("severity") not in ("high", "medium"):
            continue
        if sum(1 for r in risks if r.get("source") == "hw") >= MAX_AUDIT_RISKS:
            break
        risks.append(_risk(
            f.get("severity"), f.get("title") or "", f.get("detail") or "",
            f.get("suggestion") or "", "hw", f.get("rule") or "", f.get("evidence") or {},
            rid=f.get("id") or ""))
    if rootfs_info:
        for f in rootfs_info.get("findings") or []:
            if len(risks) >= MAX_RISKS:
                break
            if f.get("level") not in ("high", "medium"):
                continue
            if sum(1 for r in risks if r.get("source") == "fw") >= MAX_ROOTFS_RISKS:
                break
            risks.append(_risk(
                f.get("level"), f.get("title") or "", f.get("detail") or "", "", "fw", "",
                {}, path=f.get("path") or ""))

    risks.sort(key=lambda r: (_SEV_ORDER.get(r.get("severity"), 9),
                              0 if r.get("source") == "joint" else (1 if r.get("source") == "hw" else 2)))
    risks = risks[:MAX_RISKS]
    summary = {"total": len(risks), "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in risks:
        summary[r.get("severity") or "info"] = summary.get(r.get("severity") or "info", 0) + 1
    notes.append("芯片档案、容量与匹配均为型号字符串推断，实际内核/基址/容量请以数据手册为准。")

    return {
        "board": {"mcu": mcu, "flash": flash, "buses": buses},
        "firmware": fw_info,
        "rootfs": rootfs_info,
        "audit": audit_info,
        "suggested": suggested,
        "fit": fit,
        "matches": matches,
        "hints": hints,
        "risks": risks,
        "summary": summary,
        "notes": notes,
    }


def _md_cell(text):
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def render_report(res):
    """把联动分析结果渲染为 Markdown。"""
    res = res or {}
    board = res.get("board") or {}
    fw = res.get("firmware") or {}
    rootfs = res.get("rootfs") or {}
    sug = res.get("suggested") or {}
    fit = res.get("fit")
    sm = res.get("summary") or {}
    lines = ["# TakeApart 软硬联动分析报告", ""]
    lines.append("- 板卡：`%s`" % (res.get("path") or "?"))
    lines.append("- 固件：%s" % ("`%s`（%s）" % (fw.get("path"), fw.get("size_label"))
                                 if fw else "未提供"))
    lines.append("- 解包目录：%s" % ("`%s`" % rootfs.get("root") if rootfs else "未提供"))
    lines.append("- 风险：高危 %s / 中危 %s / 低危 %s / 提示 %s（共 %s）" % (
        sm.get("high", 0), sm.get("medium", 0), sm.get("low", 0), sm.get("info", 0), sm.get("total", 0)))
    lines.append("")

    lines += ["## 建议的固件载入参数", ""]
    if sug:
        if sug.get("designator") or sug.get("model"):
            lines.append("- MCU：%s %s" % (sug.get("designator") or "", sug.get("model") or ""))
        if sug.get("core"):
            lines.append("- 内核：%s" % sug["core"])
        if sug.get("proc"):
            lines.append("- Ghidra 架构：`%s`" % sug["proc"])
        if sug.get("base"):
            lines.append("- 载入基址：`%s`" % sug["base"])
        if sug.get("debug"):
            lines.append("- 调试接口：%s" % sug["debug"])
        if sug.get("qemu"):
            lines.append("- qemu-user：`qemu-%s`" % sug["qemu"])
        if sug.get("note"):
            lines.append("- 说明：%s" % sug["note"])
    else:
        lines.append("- 未识别到 MCU 档案，无法给出载入参数")
    lines.append("")

    lines += ["## MCU / SoC 候选", ""]
    mcus = board.get("mcu") or []
    if not mcus:
        lines.append("- （未识别）")
    for c in mcus[:12]:
        pr = c.get("profile") or {}
        bits = [c.get("comment") or c.get("matched") or "?", c.get("designator") or "?"]
        if pr.get("core"):
            bits.append(pr["core"])
        if pr.get("proc"):
            bits.append("proc=%s" % pr["proc"])
        if pr.get("base"):
            bits.append("base=%s" % pr["base"])
        if pr.get("debug"):
            bits.append("调试口 %s" % pr["debug"])
        lines.append("- " + " · ".join(str(x) for x in bits))
        if pr.get("note"):
            lines.append("  - %s" % pr["note"])
    lines.append("")

    lines += ["## Flash / 存储候选", ""]
    fls = board.get("flash") or []
    if not fls:
        lines.append("- （未识别）")
    for c in fls[:12]:
        bits = [c.get("comment") or c.get("matched") or "?", c.get("designator") or "?"]
        if c.get("capacity_label"):
            bits.append("容量 %s" % c["capacity_label"])
        if c.get("flash_vendor"):
            bits.append(c["flash_vendor"])
        lines.append("- " + " · ".join(str(x) for x in bits))
    lines.append("")

    if fw:
        lines += ["## 固件线索", ""]
        lines.append("- 文件：`%s`（%s）" % (fw.get("name"), fw.get("size_label")))
        magic = fw.get("magic") or {}
        lines.append("- 头部：%s" % (magic.get("type") or ("未知（%s）" % magic.get("hex", ""))))
        if fw.get("markers"):
            lines.append("- 组件/框架标记：%s" % "、".join(fw["markers"]))
        matches = res.get("matches") or []
        hints = res.get("hints") or []
        if matches or hints:
            lines += ["", "| 类型 | 器件 | 命中字符串 | 偏移 | 编码 | 上下文 |", "| --- | --- | --- | --- | --- | --- |"]
            for m in matches[:24]:
                lines.append("| %s | %s %s | `%s` | `%s` | %s | `%s` |" % (
                    "MCU" if m["kind"] == "mcu" else "Flash", m.get("designator") or "",
                    _md_cell(m.get("model")), _md_cell(m.get("needle")), m.get("offset_hex"),
                    m.get("encoding"), _md_cell(m.get("context"))))
            for h in hints[:10]:
                label = {"mcu": "MCU 线索", "flash": "Flash 线索"}.get(h.get("kind"), "线索")
                if h.get("capacity_label"):
                    label = "Flash 线索(%s)" % h["capacity_label"]
                lines.append("| %s | %s | `%s` | `%s` | %s | `%s` |" % (
                    label, _md_cell(h.get("core") or h.get("arch") or ""),
                    _md_cell(h.get("model")), h.get("offset_hex"), h.get("encoding"),
                    _md_cell(h.get("context"))))
        else:
            lines.append("- 未在固件扫描窗口中发现与板上器件相关的型号字符串")
        lines.append("")

    if fit:
        lines += ["## Flash 容量拟合", ""]
        lines.append("- 固件 %s / %s %s 容量 %s（占比 %.1f%%）：%s" % (
            fit["firmware_label"], fit["designator"], fit["model"], fit["capacity_label"],
            fit["ratio"] * 100.0, "可放入" if fit["fits"] else "超出容量"))
        if fit["fits"]:
            lines.append("- 剩余空间：%s" % fit["spare_label"])
        else:
            lines.append("- 超出：%s" % fit["spare_label"])
        lines.append("")

    if rootfs:
        lines += ["## 解包目录体检摘要", ""]
        rs = rootfs.get("summary") or {}
        lines.append("- 目录：`%s`（%s 个文件 / %s）" % (
            rootfs.get("root"), rootfs.get("files"), _fmt_size(rootfs.get("bytes"))))
        lines.append("- 发现：高危 %s / 中危 %s / 低危 %s / 提示 %s（共 %s，报告仅列前 %s 条）" % (
            rs.get("high", 0), rs.get("medium", 0), rs.get("low", 0), rs.get("info", 0),
            rootfs.get("total_findings", 0), len(rootfs.get("findings") or [])))
        lines.append("")

    risks = res.get("risks") or []
    lines += ["## 联合风险", ""]
    if not risks:
        lines.append("- 未发现合并后的高危/中危项")
    for r in risks:
        lines.append("### [%s] %s" % (
            {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}.get(r.get("severity"), r.get("severity")),
            r.get("title") or ""))
        lines.append("")
        src = _SRC_LABEL.get(r.get("source"), r.get("source") or "")
        lines.append("- 来源：%s%s" % (src, ("（规则 `%s`）" % r["rule"]) if r.get("rule") else ""))
        if r.get("detail"):
            lines.append("- 说明：%s" % r["detail"])
        ev = r.get("evidence") or {}
        parts = []
        if ev.get("components"):
            parts.append("元件 " + "、".join("`%s`" % x for x in ev["components"][:12]))
        if ev.get("nets"):
            parts.append("网络 " + "、".join("`%s`" % x for x in ev["nets"][:12]))
        if ev.get("pins"):
            parts.append("引脚 " + "、".join("`%s`" % x for x in ev["pins"][:16]))
        if r.get("path"):
            parts.append("路径 `%s`" % r["path"])
        if parts:
            lines.append("- 证据：" + "；".join(parts))
        if r.get("suggestion"):
            lines.append("- 建议：%s" % r["suggestion"])
        lines.append("")

    if res.get("notes"):
        lines += ["## 说明", ""]
        for n in res["notes"]:
            lines.append("- " + str(n))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
