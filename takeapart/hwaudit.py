"""原理图安全审查（离线、规则式）。

输入为 hardware.py 解析出的原理图模型（含网表 sch_netlist、元件与文本）。
输出统一的发现项（findings），每条带严重度、置信度、证据（网络/引脚/元件/页）与修复建议。
只基于静态网表与器件命名做模式审查，不做电路仿真，也不替代实测。
"""

import re

from .hardware import (
    _FLASH_HINTS, _MCU_HINTS, _STRONG_SIGNALS,
    _is_som_b2b_comp, _match_bus,
)

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SEV_LABEL = {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
MAX_FINDINGS = 200

_GND_TOKENS = {"GND", "AGND", "DGND", "PGND", "SGND", "VSS", "VSSA", "VSSD", "0V", "EARTH"}
_POWER_TOKENS = {
    "VCC", "VDD", "VBAT", "VIN", "VBUS", "VUSB", "VREF", "VDDIO", "AVDD", "DVDD",
    "VDDCORE", "VDDD", "VDDA", "VDD33", "VDD18", "VDDQ", "VCAP", "VPP", "VTT",
    "P3V3", "P5V", "3V3", "5V", "1V8", "2V5", "3V0", "1V2", "12V", "24V", "VSYS",
}

_RE_VOLT = re.compile(r"^(?:\+)?\d+(?:\.\d+)?V\d*$", re.I)
_RE_RES_VAL = re.compile(r"^\s*\d+(?:\.\d+)?\s*(?:[RrKkMmΩ]\d*|OHM[S]?)\s*$", re.I)
_RE_CAP_VAL = re.compile(r"^\s*\d+(?:\.\d+)?\s*[pnuµμm]F\b", re.I)
_RE_EXT_CONN = re.compile(
    r"(USB|TYPE-?C|TYPEC|MICRO|MINI|RJ45|ETHERNET|LAN|HDMI|DVI|VGA|DSUB|DB9|DB15|DB25|"
    r"AUDIO|JACK|PHONE|MICROSD|SIM|CAN|RS485|RS232|DBG|DEBUG|UART|SWD|JTAG)", re.I)
_RE_EXT_NET = re.compile(
    r"(USB_?D|USB_?DP|USB_?DM|D\+|D-|ETH_|MDI|TX\+|TX-|RX\+|RX-|TMDS|HDMI|"
    r"CAN_?H|CAN_?L|RS485|RS232|VBUS|AUDIO|MIC|SPK|SD_?CLK|SD_?CMD|SD_?D\d|SDIO)", re.I)
_RE_ESD = re.compile(
    r"(TVS|ESD|PESD|USBLC|SRV05|SM712|RCLAMP|TPD|NUP|SMAJ|SMBJ|SMCJ|P6KE|SP0503|"
    r"SP3012|SP3003|ESD5|ESD9|ESDA|DVIULC|WE-TVS|PRTR|BAT54S|AOZ8|CDSOT|TCLAMP|ESDAL)", re.I)
_RE_PD_CTRL = re.compile(
    r"(TCPC|TYPEC|TYPE-?C|FUSB|CYPD|STUSB|HUSB|CH224|IP2721|WT663|LDR|CH543|CMS|USB_?PD|PD_?CTRL|TUSB320|WUSB3801)", re.I)
_RE_MAGNETICS = re.compile(
    r"(SG24\d+|H5007|H1102|H1198|HX1188|HX5008|HR9111|G24\d+|PULSE|ETHERNET_|LAN[-_]?XFMR|MAGJACK|TRANSFORMER)", re.I)
_RE_LEVEL_SHIFTER = re.compile(
    r"(UM320[48]|TXS010[248]|TXB010[468]|PCA9306|LSF010[1248]|RS010[248]|74AVC|74LVC\d+T)", re.I)
_NON_CONN_PREFIX = {
    "U", "IC", "N", "MCU", "CPU", "SOC", "DSP", "FPGA", "CPLD",
    "Q", "VT", "MOS", "D", "ZD", "TVS", "ESD", "LED",
    "R", "RN", "RP", "VR", "RES", "C", "EC", "CP", "TC", "CAP",
    "L", "FB", "FL", "IND", "BEAD", "Y", "X", "XTAL", "OSC",
    "M", "MH", "FID", "F", "FU", "T", "TR", "K", "RLY",
}
_NON_EXT_CONN_BLOB = re.compile(
    r"(ANT[-_]?MHF|IPEX|U\.FL|CR1220|CR2032|CON[_-]?BATTERY|BATTERY[-_ ]?\d+MM)", re.I)

_PIN_POWER_RE = re.compile(
    r"^(VDD|VCC|VDDA|VDDIO|AVDD|DVDD|VDDD|VDDCORE|AVCC|DVCC|VCCA|VCCIO|VCCINT|VDDINT|"
    r"VDDMEM|VDDQ|VCAP|VREF|VBAT|VPP|VTT)(_?[A-Z0-9]+)?$")
_PIN_BOOT_RE = re.compile(r"^(BOOT\d*|BOOTSEL|STRAP\d*)$")
_PIN_RESET_RE = re.compile(r"^(N?RST|N?RESET|XRES|NRESET|SYSRST|SYS_RESET|POR|NRS)\d*$")
_PIN_FLASH_STRAP = {"CS", "NCS", "CE", "NCE", "SS", "NSS", "WP", "HOLD", "IO2", "IO3", "SIO2", "SIO3"}
_PIN_FLASH_SIG = {"CLK", "SCK", "SCLK", "DI", "DO", "DIO", "IO0", "IO1", "IO2", "IO3",
                  "SIO0", "SIO1", "SIO2", "SIO3", "MISO", "MOSI", "CS", "NCS", "CE", "SS",
                  "WP", "HOLD", "SI", "SO"}

_SECRET_RES = (
    ("password", re.compile(r"(?i)\b(password|passwd|pwd|passcode)\b\s*[:=：]\s*['\"]?([^\s'\";,]{4,})")),
    ("psk", re.compile(r"(?i)\b(psk|pre[-_]?shared[-_]?key|wifi[-_]?pass(?:word)?|wpa[-_]?key|wifi[-_]?key)\b"
                       r"\s*[:=：]\s*['\"]?([^\s'\";,]{4,})")),
    ("key", re.compile(r"(?i)\b(api[-_]?key|secret[-_]?key|access[-_]?token|auth[-_]?token|private[-_]?key)\b"
                       r"\s*[:=：]\s*['\"]?([^\s'\";,]{4,})")),
    ("密码", re.compile(r"(密码|口令|密钥)\s*[:=：]\s*['\"]?([^\s'\";,]{4,})")),
)

_RULE_ORDER = (
    "debug-exposed", "debug-no-protect", "boot-floating", "boot-exposed", "boot-no-pull",
    "boot-strap", "reset-floating", "reset-tied-low", "reset-pulldown", "reset-no-network",
    "reset-no-pullup", "reset-ok", "flash-exposed", "flash-pin-open", "flash-no-pullup",
    "flash-strap-ok", "power-short", "power-pin-open", "power-pin-gnd", "power-no-decoupling",
    "usbc-cc-open", "usbc-cc-no-rd", "usbc-cc-ok", "ext-no-esd", "i2c-no-pullup",
    "ic-floating-pins", "tp-power", "secret-text", "internal",
)
_RULE_INDEX = {r: i for i, r in enumerate(_RULE_ORDER)}


# ----------------------------- 通用工具 -----------------------------
def _tokens(name):
    return [t for t in re.split(r"[^A-Za-z0-9]+", str(name or "").upper()) if t]


def _is_gnd(name):
    return any(t in _GND_TOKENS for t in _tokens(name))


def _is_power(name):
    up = str(name or "").upper().strip()
    if not up or _is_gnd(up):
        return False
    if any(t in _POWER_TOKENS for t in _tokens(up)):
        return True
    return up.startswith(("+3", "+5", "+1", "+12", "+24"))


def _volt_value(name):
    s = str(name or "").strip().upper().lstrip("+")
    m = re.match(r"^(\d+)V(\d+)$", s)
    if m:
        return float(m.group(1) + "." + m.group(2))
    m = re.match(r"^(\d+(?:\.\d+)?)V\d*$", s)
    if m:
        return float(m.group(1))
    return None


def _norm_pin(name):
    s = str(name or "").strip().upper().replace(" ", "")
    s = re.sub(r"[#]+$", "", s)
    s = re.sub(r"_N$", "", s)
    return s


def _prefix(des):
    m = re.match(r"^([A-Za-z]+)", str(des or ""))
    return m.group(1).upper() if m else ""


def _blob(c):
    return ("%s %s" % ((c or {}).get("comment") or "", (c or {}).get("pattern") or "")).upper()


def _is_connector(c):
    if not c or _is_som_b2b_comp(c):
        return False
    p = _prefix(c.get("designator"))
    if p in _NON_CONN_PREFIX:
        return False
    blob = _blob(c)
    if _NON_EXT_CONN_BLOB.search(blob):
        return False
    if p in ("J", "CN", "CON", "P", "H", "XS", "JP", "CONN", "HEADER", "SOCKET", "PLUG", "JK", "USB", "FPC"):
        return True
    return any(k in blob for k in (
        "HEADER", "CONN", "HDR", "RJ45", "JACK", "TERMINAL",
        "SOCKET", "PLUG", "排针", "排母", "连接器", "接口"))


def _is_magnetics(c):
    p = _prefix(c.get("designator"))
    b = _blob(c)
    return p in ("T", "TR") or bool(_RE_MAGNETICS.search(b))


def _is_level_shifter(c):
    return _is_ic(c) and bool(_RE_LEVEL_SHIFTER.search(_blob(c)))


def _is_testpoint(c):
    p = _prefix(c.get("designator"))
    b = _blob(c)
    return p in ("TP", "TEST", "TST") or "TESTPOINT" in b or "TEST POINT" in b or "测试点" in b


def _is_resistor(c):
    p = _prefix(c.get("designator"))
    if p in ("R", "RN", "RP", "VR", "RES", "RESISTOR"):
        return True
    val = str(c.get("comment") or "").strip()
    return bool(val and _RE_RES_VAL.match(val))


def _is_capacitor(c):
    p = _prefix(c.get("designator"))
    if p in ("C", "EC", "CP", "CAP", "TC"):
        return True
    val = str(c.get("comment") or "").strip()
    return bool(val and _RE_CAP_VAL.match(val))


def _is_ferrite(c):
    p = _prefix(c.get("designator"))
    b = _blob(c)
    return p in ("FB", "FL", "BEAD", "IND", "L") or "FERRITE" in b or "BEAD" in b or "磁珠" in b


def _is_esd(c):
    return bool(_RE_ESD.search(_blob(c))) or _prefix(c.get("designator")) in ("TVS", "ESD")


def _is_ic(c):
    p = _prefix(c.get("designator"))
    if p in ("U", "IC", "N", "MCU", "CPU", "SOC", "DSP", "FPGA", "CPLD"):
        return True
    b = _blob(c)
    return any(h in b for h in _MCU_HINTS) or "FLASH" in b or any(h in b for h in _FLASH_HINTS)


def _is_mcu(c):
    b = _blob(c)
    return any(h in b for h in _MCU_HINTS) or "MCU" in b or "SOC" in b


def _is_flash(c):
    b = _blob(c)
    return (any(h in b for h in _FLASH_HINTS) or "FLASH" in b or "EEPROM" in b
            or bool(re.search(r"(24C\d*|AT24C\d*|CAT24C\d*|FM24\w*)", b)))


def _is_power_pin(name):
    return bool(_PIN_POWER_RE.match(_norm_pin(name)))


def _is_boot_pin(name):
    return bool(_PIN_BOOT_RE.match(_norm_pin(name)))


def _is_reset_pin(name):
    return bool(_PIN_RESET_RE.match(_norm_pin(name)))


def _is_i2c_net(name):
    return any(t in ("SDA", "SCL") for t in _tokens(name))


def _is_usb_net(name):
    up = str(name or "").upper()
    return "USB_D" in up or "D+" in up or "D-" in up or "USBDP" in up or "USBDM" in up


def _pin_label(p):
    des = p.get("designator") or "?"
    pin = p.get("pin") or "?"
    nm = p.get("name") or ""
    return "%s.%s(%s)" % (des, pin, nm) if nm else "%s.%s" % (des, pin)


def _ev(nets=None, pins=None, comps=None, sheets=None):
    def uniq(seq, limit=24):
        out = []
        for x in seq or []:
            s = str(x or "").strip()
            if s and s not in out:
                out.append(s)
            if len(out) >= limit:
                break
        return out
    return {"nets": uniq(nets), "pins": uniq(pins), "components": uniq(comps), "sheets": uniq(sheets)}


def _add(out, rule, severity, category, title, detail, evidence, confidence="medium", suggestion=""):
    out.append({
        "rule": rule, "severity": severity, "category": category, "title": title,
        "detail": detail, "evidence": evidence or _ev(), "confidence": confidence,
        "suggestion": suggestion,
    })


# ----------------------------- 上下文索引 -----------------------------
def _build_ctx(model):
    model = model if isinstance(model, dict) else {}
    nl_raw = model.get("sch_netlist")
    nl = nl_raw if isinstance(nl_raw, dict) else {}
    nets = [n for n in (nl.get("nets") or []) if isinstance(n, dict)]
    comps = {}
    for c in model.get("components") or []:
        if not isinstance(c, dict):
            continue
        des = str(c.get("designator") or "").strip()
        if not des:
            continue
        cur = comps.get(des)
        if cur is None:
            comps[des] = {
                "designator": des,
                "comment": str(c.get("comment") or ""),
                "pattern": str(c.get("pattern") or ""),
                "sheet": str(c.get("sheet") or ""),
            }
        else:
            if not cur["comment"] and c.get("comment"):
                cur["comment"] = str(c["comment"])
            if not cur["pattern"] and c.get("pattern"):
                cur["pattern"] = str(c["pattern"])
            sh = str(c.get("sheet") or "")
            if sh and sh not in cur["sheet"]:
                cur["sheet"] = (cur["sheet"] + "," + sh) if cur["sheet"] else sh
    net_comps = {}
    comp_nets = {}
    pin_net = {}
    for net in nets:
        nid = id(net)
        dset = net_comps.setdefault(nid, set())
        for p in net.get("pins") or []:
            if not isinstance(p, dict):
                continue
            des = str(p.get("designator") or "")
            if not des:
                continue
            pn = str(p.get("pin") or "")
            dset.add(des)
            pin_net[(des, pn)] = net
            comp_nets.setdefault(des, []).append(
                {"pin": pn, "name": str(p.get("name") or ""), "net": net})
    # 1-hop 串联无源器件（串阻/磁珠/0Ω）与电平转换缓冲图：穿透 R/FB/UM3204/TXS0104 追踪信号是否真正通向外部连接器或已有防护
    net_hops = {}  # id(net) -> [(other_net, via_comp_dict, kind)]
    for des, items in comp_nets.items():
        c = comps.get(des) or {}
        distinct = []
        seen_n = set()
        for it in items:
            n = it["net"]
            if n is None or id(n) in seen_n or _net_is_gnd(n) or _net_is_power(n):
                continue
            seen_n.add(id(n))
            distinct.append(n)
        if (_is_resistor(c) or _is_ferrite(c)) and len(distinct) == 2 and len(items) == 2:
            a, b = distinct
            kind = "resistor" if _is_resistor(c) else "ferrite"
            net_hops.setdefault(id(a), []).append((b, c, kind))
            net_hops.setdefault(id(b), []).append((a, c, kind))
        elif _is_level_shifter(c) and 2 <= len(distinct) <= 20:
            # 电平转换芯片（如 UM3204Q / TXS0104）：同名主干或 Ai<->Bi 引脚对向关联
            by_chan = {}
            for it in items:
                n = it["net"]
                if n is None or _net_is_gnd(n) or _net_is_power(n):
                    continue
                m = re.match(r"^[ABIO_]*?(\d+)[ABIO_]*$", _norm_pin(it["name"]))
                if m:
                    by_chan.setdefault(m.group(1), []).append(n)
            for ch_nets in by_chan.values():
                if len(ch_nets) == 2 and id(ch_nets[0]) != id(ch_nets[1]):
                    net_hops.setdefault(id(ch_nets[0]), []).append((ch_nets[1], c, "level_shifter"))
                    net_hops.setdefault(id(ch_nets[1]), []).append((ch_nets[0], c, "level_shifter"))
    return {"model": model, "nl": nl, "nets": nets, "comps": comps,
            "net_comps": net_comps, "comp_nets": comp_nets, "pin_net": pin_net,
            "net_hops": net_hops, "texts": model.get("sch_texts") or []}


def _comp(ctx, des):
    return ctx["comps"].get(str(des or "")) or {"designator": str(des or ""), "comment": "", "pattern": ""}


def _net_comps(ctx, net):
    out = []
    for d in sorted(ctx["net_comps"].get(id(net), ())):
        out.append(_comp(ctx, d))
    return out


def _net_names(net):
    names = [net.get("name") or ""]
    for a in net.get("aliases") or []:
        if a and a not in names:
            names.append(a)
    return names


def _net_is_gnd(net):
    return bool(net) and any(_is_gnd(n) for n in _net_names(net))


def _net_is_power(net):
    if not net:
        return False
    if _net_is_gnd(net):
        return False
    if net.get("power"):
        return True
    return any(_is_power(n) for n in _net_names(net))


def _net_is_open(net):
    """整机网表里只剩一个引脚（且不是直接接电源/地端口）→ 视为悬空。"""
    if net is None:
        return True
    if net.get("power"):
        return False
    total = int(net.get("pin_total") or len(net.get("pins") or []))
    return total <= 1


def _pull_resistors(ctx, net):
    """该网络上另一端接电源/地的电阻（上拉/下拉）。"""
    out = []
    for c in _net_comps(ctx, net):
        if not _is_resistor(c):
            continue
        des = c["designator"]
        for item in ctx["comp_nets"].get(des) or []:
            other = item["net"]
            if other is net or id(other) == id(net):
                continue
            if _net_is_gnd(other):
                out.append({"designator": des, "to": "gnd", "net": other.get("name") or ""})
            elif _net_is_power(other):
                out.append({"designator": des, "to": "power", "net": other.get("name") or ""})
    return out


def _comp_sheets(c):
    return [s for s in str((c or {}).get("sheet") or "").split(",") if s]


def _reachable_external(ctx, net):
    """返回直连或经 1-hop 串阻/磁珠/电平转换可达的外部连接器与测试点，以及路径上是否有防护。"""
    comps_on = _net_comps(ctx, net)
    conns = [(c, "") for c in comps_on if _is_connector(c)]
    tps = [(c, "") for c in comps_on if _is_testpoint(c)]
    protected = any(_is_esd(c) or _is_resistor(c) or _is_ferrite(c) for c in comps_on)
    seen_c = {c["designator"] for c, _ in conns}
    seen_t = {c["designator"] for c, _ in tps}
    for other, via_c, kind in ctx.get("net_hops", {}).get(id(net), ()):
        ocomps = _net_comps(ctx, other)
        if kind in ("resistor", "ferrite") or any(_is_esd(x) or _is_resistor(x) or _is_ferrite(x) for x in ocomps):
            protected = True
        for oc in ocomps:
            if _is_connector(oc) and oc["designator"] not in seen_c:
                seen_c.add(oc["designator"])
                conns.append((oc, via_c["designator"]))
            elif _is_testpoint(oc) and oc["designator"] not in seen_t:
                seen_t.add(oc["designator"])
                tps.append((oc, via_c["designator"]))
    return conns, tps, protected


# ----------------------------- 规则实现 -----------------------------
def _rule_debug(ctx, out):
    conn_groups, tp_groups = {}, {}
    for net in ctx["nets"]:
        hit = None
        for nm in _net_names(net):
            hit = _match_bus(nm)
            if hit:
                break
        if not hit:
            continue
        bus, signals, _group = hit
        if bus not in ("SWD", "JTAG", "UART", "BOOT"):
            continue
        strong = any(s in _STRONG_SIGNALS for s in signals)
        conns, tps, _prot = _reachable_external(ctx, net)
        if not conns and not tps:
            continue
        pins_here = [_pin_label(p) for p in net.get("pins") or [] if p.get("designator")]
        for table, items in ((conn_groups, conns), (tp_groups, tps)):
            for c, via_des in items:
                key = (bus, c["designator"])
                g = table.setdefault(key, {"bus": bus, "signals": set(), "nets": [], "pins": [],
                                           "comps": [], "via": [], "sheets": [], "strong": False})
                g["signals"].update(signals)
                if net.get("name") not in g["nets"]:
                    g["nets"].append(net.get("name"))
                g["pins"].extend(pins_here)
                if c["designator"] not in g["comps"]:
                    g["comps"].append(c["designator"])
                if via_des and via_des not in g["via"]:
                    g["via"].append(via_des)
                    if via_des not in g["comps"]:
                        g["comps"].append(via_des)
                g["sheets"].extend(net.get("sheets") or [])
                g["strong"] = g["strong"] or strong
    for (bus, des), g in sorted(conn_groups.items()):
        sev = "high" if (g["strong"] or bus in ("SWD", "JTAG")) else "medium"
        conf = "high" if g["strong"] else "medium"
        via_txt = ("（经 %s）" % "、".join(g["via"])) if g["via"] else ""
        _add(out, "debug-exposed", sev, "调试接口",
             "调试总线 %s 引到连接器 %s" % (bus, des),
             "网络 %s%s 连接到连接器 %s（%s），信号 %s；外部可直接接触这些引脚。" % (
                 "、".join(g["nets"]), via_txt, des,
                 _comp(ctx, des).get("comment") or _comp(ctx, des).get("pattern") or "?",
                 "/".join(sorted(g["signals"]))),
             _ev(g["nets"], g["pins"], g["comps"], g["sheets"]), conf,
             "确认量产固件已锁定调试接口（读保护/熔丝/关闭 JTAG-SWD），或在调试口增加隔离/限流电阻与 ESD 防护。")
    for (bus, des), g in sorted(tp_groups.items()):
        via_txt = ("（经 %s）" % "、".join(g["via"])) if g["via"] else ""
        _add(out, "debug-exposed", "medium", "调试接口",
             "调试总线 %s 引到测试点 %s" % (bus, des),
             "网络 %s%s 连接到测试点 %s，信号 %s；若外壳或夹具可接触，可能被用来读写/调试设备。" % (
                 "、".join(g["nets"]), via_txt, des, "/".join(sorted(g["signals"]))),
             _ev(g["nets"], g["pins"], g["comps"], g["sheets"]),
             "high" if g["strong"] else "medium",
             "确认测试点仅在内部使用，量产固件锁定调试接口或取消外部可接触的测试点。")


def _rule_debug_no_protect(ctx, out):
    groups = {}
    for net in ctx["nets"]:
        hit = _match_bus(net.get("name") or "")
        if not hit:
            continue
        bus, signals, _group = hit
        if bus not in ("SWD", "JTAG", "UART"):
            continue
        comps_on = _net_comps(ctx, net)
        conns = [c for c in comps_on if _is_connector(c)]
        if not conns:
            continue
        if any(_is_esd(c) or _is_resistor(c) or _is_ferrite(c) for c in comps_on):
            continue
        for c in conns:
            g = groups.setdefault((bus, c["designator"]),
                                  {"nets": [], "pins": [], "comps": [c["designator"]], "sheets": []})
            if net.get("name") not in g["nets"]:
                g["nets"].append(net.get("name"))
            g["pins"].extend(_pin_label(p) for p in net.get("pins") or [] if p.get("designator"))
            g["sheets"].extend(net.get("sheets") or [])
    for (bus, des), g in sorted(groups.items()):
        _add(out, "debug-no-protect", "medium", "调试接口",
             "调试信号（%s）直连连接器 %s（未发现串阻/ESD 防护）" % (bus, des),
             "网络 %s 直接连接 %s，路径上没有串阻、磁珠或 ESD/TVS 器件。" % ("、".join(g["nets"]), des),
             _ev(g["nets"], g["pins"], g["comps"], g["sheets"]), "medium",
             "在调试信号上串联 22~100Ω 电阻或增加 ESD 阵列，降低外部静电/误接风险。")


def _rule_boot(ctx, out):
    for des in sorted(ctx["comp_nets"]):
        c = ctx["comps"].get(des)
        if not c or not (_is_ic(c) or _is_mcu(c)):
            continue
        for item in ctx["comp_nets"][des]:
            pname, pin, net = item["name"], item["pin"], item["net"]
            if not _is_boot_pin(pname):
                continue
            label = "%s.%s(%s)" % (des, pin, pname)
            if _net_is_open(net):
                _add(out, "boot-floating", "high", "启动配置",
                     "启动配置引脚 %s 悬空" % label,
                     "该引脚未连接任何导线或上下拉电阻，启动模式不确定，易受干扰或无法正常启动。",
                     _ev([net.get("name") if net else ""], [label], [des], net.get("sheets") if net else []),
                     "high", "按芯片手册加 10k 上拉/下拉电阻到确定电平，并预留测试点。")
                continue
            if _net_is_gnd(net) or _net_is_power(net):
                _add(out, "boot-strap", "info", "启动配置",
                     "启动配置引脚 %s 固定接 %s" % (label, net.get("name")),
                     "引脚直接连接到%s网络，启动模式固定。" % ("地" if _net_is_gnd(net) else "电源"),
                     _ev([net.get("name")], [label], [des], net.get("sheets")), "high", "")
                continue
            pulls = _pull_resistors(ctx, net)
            conns = [x for x in _net_comps(ctx, net) if _is_connector(x)]
            if conns:
                _add(out, "boot-exposed", "medium", "启动配置",
                     "启动模式引脚 %s 引出到连接器 %s" % (label, conns[0]["designator"]),
                     "外部可通过 %s 改变启动模式（例如进入 Bootloader/下载模式）。" % conns[0]["designator"],
                     _ev([net.get("name")], [label] + [_pin_label(p) for p in net.get("pins") or []
                                                       if p.get("designator")],
                         [des] + [x["designator"] for x in conns], net.get("sheets")), "medium",
                     "量产时去掉/隔离该跳线，或在固件中禁用外部启动模式并启用读保护。")
            elif pulls:
                up = [p["designator"] for p in pulls if p["to"] == "power"]
                dn = [p["designator"] for p in pulls if p["to"] == "gnd"]
                _add(out, "boot-strap", "info", "启动配置",
                     "启动配置引脚 %s 已配置上下拉" % label,
                     "上拉：%s；下拉：%s。" % ("、".join(up) or "无", "、".join(dn) or "无"),
                     _ev([net.get("name")], [label], [des] + up + dn, net.get("sheets")), "high", "")
            else:
                _add(out, "boot-no-pull", "medium", "启动配置",
                     "启动配置引脚 %s 未发现上下拉电阻" % label,
                     "网络 %s 上未发现接到电源或地的电阻，启动电平可能受外部电路影响。" % net.get("name"),
                     _ev([net.get("name")], [label], [des], net.get("sheets")), "medium",
                     "按芯片手册加 10k 上拉或下拉电阻，确认复位期间电平稳定。")


def _rule_reset(ctx, out):
    for des in sorted(ctx["comp_nets"]):
        c = ctx["comps"].get(des)
        if not c or not (_is_ic(c) or _is_mcu(c)):
            continue
        for item in ctx["comp_nets"][des]:
            pname, pin, net = item["name"], item["pin"], item["net"]
            if not _is_reset_pin(pname):
                continue
            label = "%s.%s(%s)" % (des, pin, pname)
            if _net_is_open(net):
                _add(out, "reset-floating", "high", "复位",
                     "复位引脚 %s 悬空" % label,
                     "复位引脚未连接任何电路，可能导致随机复位或无法启动。",
                     _ev([net.get("name") if net else ""], [label], [des], net.get("sheets") if net else []),
                     "high", "典型复位电路：10k 上拉到 VDD + 100nF 到 GND（或专用复位芯片）。")
                continue
            if _net_is_gnd(net):
                _add(out, "reset-tied-low", "high", "复位",
                     "复位引脚 %s 直接接地" % label,
                     "低电平有效复位引脚直接接 GND，芯片可能一直处于复位状态。",
                     _ev([net.get("name")], [label], [des], net.get("sheets")), "high",
                     "确认复位极性；若为低有效请改为上拉+电容或复位芯片。")
                continue
            comps_on = _net_comps(ctx, net)
            res = [x["designator"] for x in comps_on if _is_resistor(x)]
            caps = [x["designator"] for x in comps_on if _is_capacitor(x)]
            pulls = _pull_resistors(ctx, net)
            if pulls and all(p["to"] == "gnd" for p in pulls):
                _add(out, "reset-pulldown", "high", "复位",
                     "复位引脚 %s 通过电阻下拉到地" % label,
                     "网络 %s 上的电阻 %s 把复位引脚拉低；若为低有效复位，芯片可能一直处于复位状态。" % (
                         net.get("name"), "、".join(p["designator"] for p in pulls)),
                     _ev([net.get("name")], [label], [des] + [p["designator"] for p in pulls], net.get("sheets")),
                     "medium", "确认复位极性；低有效复位应改为上拉到 VDD 并加对地电容。")
            elif not res and not caps:
                _add(out, "reset-no-network", "medium", "复位",
                     "复位引脚 %s 未发现上拉电阻与滤波电容" % label,
                     "网络 %s 上没有电阻或电容，复位电平可能不稳定。" % net.get("name"),
                     _ev([net.get("name")], [label], [des], net.get("sheets")), "medium",
                     "加 10k 上拉电阻与 100nF 对地电容（或使用专用复位芯片）。")
            elif not pulls:
                _add(out, "reset-no-pullup", "low", "复位",
                     "复位引脚 %s 未发现上拉电阻" % label,
                     "网络 %s 上找到器件 %s，但没有接到电源的上拉电阻。" % (
                         net.get("name"), "、".join(res + caps)),
                     _ev([net.get("name")], [label], [des] + res + caps, net.get("sheets")), "medium",
                     "确认复位引脚内部上拉是否足够；外部加 10k 上拉到 VDD 更可靠。")
            else:
                up = [p["designator"] for p in pulls if p["to"] == "power"]
                _add(out, "reset-ok", "info", "复位",
                     "复位引脚 %s 已配置复位电路" % label,
                     "上拉：%s；电容：%s。" % ("、".join(up) or "无", "、".join(caps) or "无"),
                     _ev([net.get("name")], [label], [des] + res + caps, net.get("sheets")), "high", "")


def _rule_flash(ctx, out):
    for des in sorted(ctx["comp_nets"]):
        c = ctx["comps"].get(des)
        if not c or not _is_flash(c):
            continue
        for item in ctx["comp_nets"][des]:
            pname, pin, net = item["name"], item["pin"], item["net"]
            n = _norm_pin(pname)
            if n not in _PIN_FLASH_STRAP:
                continue
            label = "%s.%s(%s)" % (des, pin, pname)
            if _net_is_open(net):
                _add(out, "flash-pin-open", "medium", "外部存储",
                     "Flash 控制脚 %s 未连接" % label,
                     "控制引脚悬空可能导致片选/写保护/保持状态不确定。",
                     _ev([net.get("name") if net else ""], [label], [des], net.get("sheets") if net else []),
                     "medium", "按芯片手册将 WP#/HOLD# 上拉到 VDD，片选按设计接 MCU 或上拉。")
                continue
            if n in ("WP", "HOLD", "IO2", "IO3", "SIO2", "SIO3"):
                pulls = _pull_resistors(ctx, net)
                up = [p for p in pulls if p["to"] == "power"]
                if _net_is_power(net) or up:
                    _add(out, "flash-strap-ok", "info", "外部存储",
                         "Flash 控制脚 %s 已上拉" % label,
                         "网络 %s 接电源或上拉电阻 %s。" % (
                             net.get("name"), "、".join(p["designator"] for p in up) or "—"),
                         _ev([net.get("name")], [label], [des] + [p["designator"] for p in up],
                             net.get("sheets")), "high", "")
                else:
                    _add(out, "flash-no-pullup", "medium", "外部存储",
                         "Flash 控制脚 %s 未发现上拉电阻" % label,
                         "网络 %s 上没有接到电源的上拉电阻；WP#/HOLD#/IO2/IO3 未上拉可能导致误写保护、"
                         "总线保持或 QSPI 模式异常。" % net.get("name"),
                         _ev([net.get("name")], [label], [des], net.get("sheets")), "medium",
                         "不用时通过 10k 上拉到 VDD，或按设计接 MCU GPIO 并配置内部上拉。")
        exposed = {}
        for item in ctx["comp_nets"][des]:
            if _norm_pin(item["name"]) not in _PIN_FLASH_SIG:
                continue
            net = item["net"]
            if net is None:
                continue
            for x in _net_comps(ctx, net):
                if not (_is_connector(x) or _is_testpoint(x)):
                    continue
                g = exposed.setdefault(x["designator"], {"nets": [], "pins": [],
                                                         "comps": [des, x["designator"]], "sheets": []})
                if net.get("name") not in g["nets"]:
                    g["nets"].append(net.get("name"))
                g["pins"].extend(_pin_label(p) for p in net.get("pins") or [] if p.get("designator"))
                g["sheets"].extend(net.get("sheets") or [])
        for ext_des, g in sorted(exposed.items()):
            kind = "连接器" if _is_connector(_comp(ctx, ext_des)) else "测试点"
            _add(out, "flash-exposed", "high", "外部存储",
                 "外部 Flash 总线引出到%s %s" % (kind, ext_des),
                 "Flash %s 的信号 %s 可在%s %s 上直接接触，攻击者可离线读写固件或提取密钥。" % (
                     des, "、".join(g["nets"]), kind, ext_des),
                 _ev(g["nets"], g["pins"], g["comps"], g["sheets"]), "high",
                 "避免把 Flash 总线引到外部可接触位置；对固件启用加密/签名与安全启动，或使用带读保护的芯片。")


def _rule_external(ctx, out):
    for des in sorted(ctx["comps"]):
        c = ctx["comps"][des]
        if not _is_connector(c):
            continue
        nets_here, seen = [], set()
        cc_nets = set()
        for item in ctx["comp_nets"].get(des) or []:
            net = item["net"]
            if net is None:
                continue
            if re.match(r"^CC\d?$", _norm_pin(item.get("name") or "")):
                cc_nets.add(id(net))
            if id(net) in seen:
                continue
            seen.add(id(net))
            nets_here.append(net)
        if not nets_here:
            continue
        ext_named = bool(_RE_EXT_CONN.search(_blob(c))) or any(
            _is_usb_net(n.get("name")) or _RE_EXT_NET.search(str(n.get("name") or ""))
            for n in nets_here)
        if not ext_named:
            continue
        unprotected, pins_ev, sheets = [], [], []
        for net in nets_here:
            name = net.get("name") or ""
            if _net_is_gnd(net) or _net_is_power(net):
                continue
            if id(net) in cc_nets:
                continue  # USB-C CC 引脚由 _rule_usbc 单独审查
            if _match_bus(name):
                continue  # 调试口由调试规则覆盖
            if _net_is_open(net):
                continue
            comps_on = _net_comps(ctx, net)
            others = [x for x in comps_on if x["designator"] != des]
            if not others:
                continue  # 只在连接器内部相连，没有对外信号
            if any(_is_esd(x) or _is_resistor(x) or _is_ferrite(x) or _is_magnetics(x) for x in comps_on):
                continue
            # 1-hop 检查：经串阻/磁珠/共模电感后的相邻网络若挂了 ESD/网络变压器也视为已防护
            hop_prot = False
            for onet, _vc, kind in ctx.get("net_hops", {}).get(id(net), ()):
                if kind in ("resistor", "ferrite") or any(
                        _is_esd(x) or _is_magnetics(x) for x in _net_comps(ctx, onet)):
                    hop_prot = True
                    break
            if hop_prot:
                continue
            unprotected.append(name)
            pins_ev.extend(_pin_label(p) for p in net.get("pins") or [] if p.get("designator") == des)
            sheets.extend(net.get("sheets") or [])
        if unprotected:
            _add(out, "ext-no-esd", "medium", "接口防护",
                 "外部连接器 %s 的信号未发现 ESD/串阻防护" % des,
                 "连接器 %s（%s）的信号 %s 直接连到板上器件，路径上没有 ESD/TVS、串阻、磁珠或隔离变压器。" % (
                     des, c.get("comment") or c.get("pattern") or "?", "、".join(unprotected[:8])),
                 _ev(unprotected, pins_ev, [des], sheets), "medium",
                 "在外部接口信号上增加 TVS/ESD 阵列与串阻/共模电感，靠近连接器放置。")


def _rule_usbc(ctx, out):
    for des in sorted(ctx["comps"]):
        c = ctx["comps"][des]
        if not _is_connector(c):
            continue
        blob = _blob(c)
        cc = [it for it in (ctx["comp_nets"].get(des) or [])
              if re.match(r"^CC\d?$", _norm_pin(it["name"]))]
        is_c = bool(re.search(r"TYPE-?C|TYPEC|USB_?C\b|USB-C", blob))
        if not cc:
            if is_c:
                _add(out, "usbc-cc-open", "medium", "接口防护",
                     "USB-C 连接器 %s 未识别到 CC 引脚" % des,
                     "连接器型号标注为 Type-C，但符号引脚里没有 CC1/CC2；可能缺少 CC 配置电路或符号引脚命名不同。",
                     _ev([], [], [des], []), "low",
                     "确认 CC1/CC2 是否按受电/供电角色配置 5.1k 下拉或上拉。")
            continue
        ok_nets, ok_labels, ok_rd, ok_ctrl, ok_sheets = [], [], [], [], []
        for it in cc:
            pin, pname, net = it["pin"], it["name"], it["net"]
            label = "%s.%s(%s)" % (des, pin, pname)
            if _net_is_open(net):
                _add(out, "usbc-cc-open", "high", "接口防护",
                     "USB-C 连接器 %s 的 %s 悬空" % (des, label),
                     "CC 引脚未连接，作为受电端（Sink）时无法向供电端请求 5V，作为供电端也无法检测插入。",
                     _ev([net.get("name") if net else ""], [label], [des], net.get("sheets") if net else []),
                     "high", "受电端在 CC1/CC2 各接 5.1kΩ 下拉到 GND；供电端接 56kΩ/10kΩ 上拉到 VBUS（或用 USB-C PD 控制器）。")
                continue
            comps_on = _net_comps(ctx, net)
            rd = [r["designator"] for r in _pull_resistors(ctx, net) if r["to"] == "gnd"]
            ctrl = [x["designator"] for x in comps_on if _is_ic(x) and _RE_PD_CTRL.search(_blob(x))]
            for onet, _vc, _kind in ctx.get("net_hops", {}).get(id(net), ()):
                for x in _net_comps(ctx, onet):
                    if _is_ic(x) and _RE_PD_CTRL.search(_blob(x)) and x["designator"] not in ctrl:
                        ctrl.append(x["designator"])
            if rd or ctrl:
                if net.get("name") not in ok_nets:
                    ok_nets.append(net.get("name"))
                ok_labels.append(label)
                for r_des in rd:
                    if r_des not in ok_rd:
                        ok_rd.append(r_des)
                for c_des in ctrl:
                    if c_des not in ok_ctrl:
                        ok_ctrl.append(c_des)
                ok_sheets.extend(net.get("sheets") or [])
            else:
                _add(out, "usbc-cc-no-rd", "medium", "接口防护",
                     "USB-C CC 引脚 %s 未发现 5.1k 下拉" % label,
                     "网络 %s 上没有接到 GND 的下拉电阻，也没有识别到 USB-C/PD 控制器。" % net.get("name"),
                     _ev([net.get("name")], [label], [des], net.get("sheets")), "medium",
                     "受电端加 5.1kΩ 下拉（CC1、CC2 各自独立），或使用 PD 控制器。")
        if ok_labels:
            _add(out, "usbc-cc-ok", "info", "接口防护",
                 "USB-C CC 已配置（%s）" % des,
                 "引脚：%s；CC 下拉电阻：%s；控制器：%s。" % (
                     "、".join(ok_labels), "、".join(ok_rd) or "无", "、".join(ok_ctrl) or "无"),
                 _ev(ok_nets, ok_labels, [des] + ok_rd + ok_ctrl, ok_sheets), "high", "")


def _rule_decoupling(ctx, out):
    missing = {}
    for des in sorted(ctx["comp_nets"]):
        c = ctx["comps"].get(des)
        if not c or not (_is_ic(c) or _is_mcu(c)):
            continue
        for item in ctx["comp_nets"][des]:
            pname, pin, net = item["name"], item["pin"], item["net"]
            if not _is_power_pin(pname):
                continue
            label = "%s.%s(%s)" % (des, pin, pname)
            if _net_is_open(net):
                _add(out, "power-pin-open", "high", "电源",
                     "电源引脚 %s 未连接" % label,
                     "电源引脚没有有效连接，芯片可能无法工作。",
                     _ev([net.get("name") if net else ""], [label], [des], net.get("sheets") if net else []),
                     "high", "按芯片手册连接对应电源并加去耦电容。")
                continue
            if _net_is_gnd(net):
                # 电源/地混接已由 power-short 规则统一报告，避免同一根因重复列出
                if any(not _is_gnd(n) and (_is_power(n) or _RE_VOLT.match(str(n)))
                       for n in _net_names(net)):
                    continue
                _add(out, "power-pin-gnd", "high", "电源",
                     "电源引脚 %s 接到地网络 %s" % (label, net.get("name")),
                     "电源引脚与 GND 短接，可能导致电源短路或芯片无法工作。",
                     _ev([net.get("name")], [label], [des], net.get("sheets")), "high",
                     "检查原理图连接，确认是否误连。")
                continue
            if any(_is_capacitor(x) for x in _net_comps(ctx, net)):
                continue
            g = missing.setdefault(id(net), {"net": net, "pins": [], "comps": []})
            g["pins"].append(label)
            if des not in g["comps"]:
                g["comps"].append(des)
    for key in sorted(missing, key=lambda k: str(missing[k]["net"].get("name") or "")):
        g = missing[key]
        net = g["net"]
        _add(out, "power-no-decoupling", "medium", "电源",
             "电源网络 %s 未发现去耦电容" % (net.get("name") or "?"),
             "引脚 %s 所在电源网络上没有电容；高频噪声可能导致芯片工作不稳定。" % "、".join(g["pins"][:12]),
             _ev([net.get("name") or ""], g["pins"], g["comps"], net.get("sheets")), "medium",
             "每个电源引脚就近放 100nF 去耦电容，主电源增加 10uF 储能电容。")


def _rule_power_conflict(ctx, out):
    for net in ctx["nets"]:
        names = []
        for n in list(net.get("power_names") or []) + [
                a for a in (net.get("aliases") or []) if _RE_VOLT.match(str(a or "").strip())]:
            if n and n not in names:
                names.append(n)
        if not names:
            continue
        gnds = [n for n in names if _is_gnd(n)]
        pwrs = [n for n in names if not _is_gnd(n)]
        if gnds and pwrs:
            _add(out, "power-short", "high", "电源",
                 "电源与地网络被连在一起：%s ↔ %s" % (gnds[0], pwrs[0]),
                 "同一网络 %s 同时带有地名称（%s）与电源名称（%s），可能造成电源短路。" % (
                     net.get("name"), "、".join(gnds), "、".join(pwrs)),
                 _ev(names, [_pin_label(p) for p in net.get("pins") or [] if p.get("designator")][:12],
                     [], net.get("sheets")), "medium",
                 "检查是否把电源端口与地/其他电源网络误连，修正原理图连接。")
            continue
        volts = {}
        for n in pwrs:
            v = _volt_value(n)
            if v is not None:
                volts.setdefault(v, n)
        if len(volts) >= 2:
            _add(out, "power-short", "high", "电源",
                 "不同电压网络被连在一起：%s" % " / ".join(volts.values()),
                 "同一网络 %s 上出现多个不同电压名（%s），可能把两个电源输出短接。" % (
                     net.get("name"), "、".join(volts.values())),
                 _ev(names, [_pin_label(p) for p in net.get("pins") or [] if p.get("designator")][:12],
                     [], net.get("sheets")), "medium",
                 "确认电源域设计，去掉误连的电源端口或网络标号。")


def _rule_i2c(ctx, out):
    for net in ctx["nets"]:
        if not _is_i2c_net(net.get("name") or ""):
            continue
        if _net_is_gnd(net) or _net_is_power(net) or _net_is_open(net):
            continue
        pulls = _pull_resistors(ctx, net)
        if any(p["to"] == "power" for p in pulls):
            continue
        _add(out, "i2c-no-pullup", "low", "总线",
             "I2C 总线 %s 未发现上拉电阻" % net.get("name"),
             "网络 %s 上没有接到电源的上拉电阻；若 MCU/外设未启用内部上拉，总线可能无法正常通信。" % net.get("name"),
             _ev([net.get("name")], [_pin_label(p) for p in net.get("pins") or [] if p.get("designator")][:10],
                 [], net.get("sheets")), "low",
             "SDA/SCL 各加 4.7kΩ（或 2.2kΩ）上拉到对应 IO 电源。")


def _rule_floating(ctx, out):
    for des in sorted(ctx["comp_nets"]):
        c = ctx["comps"].get(des)
        if not c or not (_is_ic(c) or _is_mcu(c)):
            continue
        floating = []
        for item in ctx["comp_nets"][des]:
            pname, pin, net = item["name"], item["pin"], item["net"]
            n = _norm_pin(pname)
            if not pname or n.startswith("NC") or n in ("DNC", "RSVD", "RESERVED", "X", "DONTUSE"):
                continue
            if _is_power_pin(pname) or _is_boot_pin(pname) or _is_reset_pin(pname):
                continue
            if _is_flash(c) and n in _PIN_FLASH_STRAP:
                continue  # Flash 控制脚由 flash-* 规则单独检查
            if net is None:
                floating.append("%s(%s)" % (pin, pname))
                continue
            if _net_is_open(net) and not net.get("no_erc"):
                floating.append("%s(%s)" % (pin, pname))
        if floating:
            _add(out, "ic-floating-pins", "low", "连接性",
                 "%s 有 %d 个引脚未连接" % (des, len(floating)),
                 "未连接引脚：%s%s" % ("、".join(floating[:16]), " …" if len(floating) > 16 else ""),
                 _ev([], [des + "." + x for x in floating[:16]], [des], _comp_sheets(c)), "medium",
                 "确认未用引脚按芯片手册处理（悬空/接地/上拉/下拉），必要时标注 No ERC。")


def _rule_tp_power(ctx, out):
    for des in sorted(ctx["comps"]):
        c = ctx["comps"][des]
        if not _is_testpoint(c):
            continue
        for item in ctx["comp_nets"].get(des) or []:
            net = item["net"]
            if net is None or _net_is_gnd(net):
                continue
            if _net_is_power(net):
                _add(out, "tp-power", "low", "电源",
                     "电源网络 %s 引到测试点 %s" % (net.get("name"), des),
                     "测试点可直接测量/注入电源轨 %s；量产板若测试点裸露，可能被用来供电或注入干扰。" % net.get("name"),
                     _ev([net.get("name")], [_pin_label(p) for p in net.get("pins") or []
                                             if p.get("designator")][:8], [des], net.get("sheets")),
                     "medium", "确认测试点仅在夹具内部使用；敏感电源轨避免放在外部可接触位置。")
                break


def _mask_secret(value):
    v = str(value or "")
    if len(v) <= 4:
        return "***"
    return v[:2] + "***" + v[-2:]


def _rule_secrets(ctx, out):
    seen = set()
    for t in ctx["texts"]:
        text = str((t or {}).get("text") or "")
        if not text:
            continue
        for _label, rx in _SECRET_RES:
            for m in rx.finditer(text):
                key = (m.group(1) or "").strip()
                val = (m.group(2) or "").strip()
                if not val:
                    continue
                if re.fullmatch(r"[*xX?.<>{}\-$%]+", val):
                    continue  # 占位符/打码
                if val.lower() in ("none", "null", "n/a", "na", "empty", "true", "false", "undefined"):
                    continue
                sig = (str(t.get("sheet") or ""), key.lower(), val)
                if sig in seen:
                    continue
                seen.add(sig)
                if len(seen) > 20:
                    return
                masked = _mask_secret(val)
                snippet = text.replace(val, masked)
                if len(snippet) > 120:
                    snippet = snippet[:117] + "…"
                _add(out, "secret-text", "high", "敏感信息",
                     "原理图文本中发现疑似凭据/密钥：%s = %s" % (key, masked),
                     "来源 %s：%s" % (t.get("sheet") or "?", snippet),
                     _ev([], [], [], [str(t.get("sheet") or "")]), "medium",
                     "不要把明文口令/密钥保存在原理图文本或参数里；改用一次性烧录或安全芯片，并检查历史版本是否已泄露。")


_RULES = (
    _rule_debug, _rule_debug_no_protect, _rule_boot, _rule_reset, _rule_flash,
    _rule_external, _rule_usbc, _rule_decoupling, _rule_power_conflict,
    _rule_i2c, _rule_floating, _rule_tp_power, _rule_secrets,
)


def audit_schematic(model):
    """对原理图模型做规则审查，返回结构化结果（不写文件）。"""
    model = model if isinstance(model, dict) else {}
    ctx = _build_ctx(model)
    findings = []
    for fn in _RULES:
        try:
            fn(ctx, findings)
        except Exception as e:  # 单条规则异常不影响其它规则
            _add(findings, "internal", "info", "内部", "规则执行异常：%s" % fn.__name__,
                 str(e), _ev(), "low", "")
    findings.sort(key=lambda f: (SEV_ORDER.get(f.get("severity"), 9),
                                 _RULE_INDEX.get(f.get("rule"), 99),
                                 str(f.get("title") or "")))
    truncated = len(findings) > MAX_FINDINGS
    findings = findings[:MAX_FINDINGS]
    for i, f in enumerate(findings, 1):
        f["id"] = "HW-%03d" % i
    summary = {"total": len(findings), "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity") or "info"
        summary[sev] = summary.get(sev, 0) + 1
    nl = ctx["nl"]
    stats = dict(nl.get("stats") or {})
    sheets = list(nl.get("sheets") or [])
    notes = [
        "本审查基于离线解析的原理图网表与器件命名做规则匹配，不进行电路仿真或实测，不能替代硬件安全测试。",
        "每条发现附严重度、置信度与证据（网络/引脚/元件/页）；低置信度项请结合芯片手册与 PCB 实测复核。",
    ]
    if sheets or stats:
        notes.append("已解析 %d 页原理图、%d 个网络、%d 个引脚。" % (
            len(sheets), int(stats.get("nets") or len(ctx["nets"])), int(stats.get("pins") or 0)))
    for w in (nl.get("warnings") or [])[:8]:
        notes.append("提示：" + str(w))
    return {
        "supported": True,
        "scope": "project" if (len(sheets) > 1 or model.get("kind") == "project") else "sch",
        "sheets": sheets,
        "summary": summary,
        "stats": {
            "components": len(ctx["comps"]),
            "nets": int(stats.get("nets") or len(ctx["nets"])),
            "pins": int(stats.get("pins") or 0),
            "sheets": len(sheets),
        },
        "findings": findings,
        "truncated": truncated,
        "notes": notes,
    }


def render_report(res):
    """把审查结果渲染为 Markdown 报告。"""
    res = res or {}
    lines = ["# TakeApart 原理图安全审查报告", ""]
    lines.append("- 文件：`%s`" % (res.get("path") or "?"))
    lines.append("- 范围：%s（%d 页）" % (
        "多页工程" if res.get("scope") == "project" else "单页原理图", len(res.get("sheets") or [])))
    st = res.get("stats") or {}
    lines.append("- 规模：元件 %s · 网络 %s · 引脚 %s" % (
        st.get("components", 0), st.get("nets", 0), st.get("pins", 0)))
    sm = res.get("summary") or {}
    lines.append("- 发现：高危 %s / 中危 %s / 低危 %s / 提示 %s（共 %s）" % (
        sm.get("high", 0), sm.get("medium", 0), sm.get("low", 0), sm.get("info", 0), sm.get("total", 0)))
    lines.append("")
    by_sev = {}
    for f in res.get("findings") or []:
        by_sev.setdefault(f.get("severity"), []).append(f)
    conf_label = {"high": "高", "medium": "中", "low": "低"}
    for sev in ("high", "medium", "low", "info"):
        items = by_sev.get(sev) or []
        if not items:
            continue
        lines += ["## %s（%d）" % (SEV_LABEL.get(sev, sev), len(items)), ""]
        for f in items:
            lines.append("### [%s] %s" % (f.get("id") or "", f.get("title") or ""))
            lines.append("")
            lines.append("- 规则：`%s` · 类别：%s · 置信度：%s" % (
                f.get("rule") or "", f.get("category") or "",
                conf_label.get(f.get("confidence"), f.get("confidence") or "?")))
            ev = f.get("evidence") or {}
            parts = []
            if ev.get("nets"):
                parts.append("网络 " + "、".join("`%s`" % x for x in ev["nets"][:12]))
            if ev.get("pins"):
                parts.append("引脚 " + "、".join("`%s`" % x for x in ev["pins"][:16]))
            if ev.get("components"):
                parts.append("元件 " + "、".join("`%s`" % x for x in ev["components"][:16]))
            if ev.get("sheets"):
                parts.append("页 " + "、".join(str(x) for x in ev["sheets"][:8]))
            if parts:
                lines.append("- 证据：" + "；".join(parts))
            if f.get("detail"):
                lines.append("- 说明：" + str(f["detail"]))
            if f.get("suggestion"):
                lines.append("- 建议：" + str(f["suggestion"]))
            lines.append("")
    if res.get("notes"):
        lines += ["## 说明", ""]
        for n in res["notes"]:
            lines.append("- " + str(n))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
