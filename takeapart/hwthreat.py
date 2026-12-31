"""硬件 → 软件威胁假设：从板上器件/网络推断固件机制，并给出可验证的攻击假设。

只读、离线、静态推断：
- 看门狗：外部看门狗/监控 IC、WDI/WDO/复位网络、固件喂狗/初始化线索
- 其他：启动/USB/Flash/调试口/工业总线/NFC-RFID/蜂窝/GNSS/传感器/执行器/键盘/
  PMIC/备份域/OTP/RTC/防拆/安全芯片/EEPROM 等硬件功能单元

假设按「软硬两侧都有证据 > 仅硬件 > 仅固件」排序并标注证据配对；
所有结论只是线索，需结合固件反汇编、示波器/逻辑分析仪实测确认；
攻击/爆破/故障注入步骤仅用于已授权的设备安全评估。
"""

import re

from . import hwaudit
from .hardware import _SUPERVISOR_IC_HINTS, _WATCHDOG_IC_HINTS, _is_exposed_designator

MAX_HYPOTHESES = 24
MAX_ITEMS = 16
_SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_STATE_LABEL = {"hw+fw": "硬件 + 固件", "hw-only": "仅硬件", "fw-only": "仅固件", "none": "未发现"}

_RTC_IC_HINTS = (
    "PCF8563", "PCF8523", "PCF85063", "DS1302", "DS1307", "DS1337", "DS1338",
    "DS1339", "DS3231", "DS3232", "RV3028", "RV3032", "RV8803", "RX8025",
    "M41T", "ISL1208", "ISL1209", "BQ32000", "BQ32002", "AB0805", "AB1815",
    "SD3031", "SD3078", "HT1307", "HYM8563",
)
_TAMPER_HINTS = ("TAMPER", "INTRUSION", "REED", "CASE OPEN", "CASE_OPEN", "ANTI-TAMPER")

_WD_NET_RE = re.compile(
    r"(?<![A-Z0-9])(WATCHDOG_RST|WDT_RST|WDT_RESET|WD_RST|WD_RESET|WDT_IN|WDT_OUT|"
    r"WATCHDOG|WDOG|WDI|WDO|WDT|WD_EN|WDT_EN|KICK|FEED)(?![A-Z0-9])", re.I)
_WD_SIGNAL = {
    "WATCHDOG_RST": "WDT_RST", "WDT_RST": "WDT_RST", "WDT_RESET": "WDT_RST",
    "WD_RST": "WDT_RST", "WD_RESET": "WDT_RST", "WDT_IN": "WDI", "WDT_OUT": "WDO",
    "WATCHDOG": "WDT", "WDOG": "WDO", "WDI": "WDI", "WDO": "WDO", "WDT": "WDT",
    "WD_EN": "WDT_EN", "WDT_EN": "WDT_EN", "KICK": "WDI", "FEED": "WDI",
}
_RESET_NET_RE = re.compile(
    r"(?<![A-Z0-9])(NRST|NRESET|RESET|RST|XRES|SYSRST|SYS_RESET|POR|NRS)(?![A-Z0-9])", re.I)
_TAMPER_NET_RE = re.compile(
    r"(?<![A-Z0-9])(TAMPER|TAMPER_SW|CASE_OPEN|CASE_SW|INTRUSION|ANTI_TAMPER|"
    r"OPEN_SW|COVER|MESH)(?![A-Z0-9])", re.I)
_KEYPAD_NET_RE = re.compile(
    r"(?<![A-Z0-9])(KEYPAD|KBD|KEY_ROW\d*|KEY_COL\d*|KEY_IN\d*|KEY_OUT\d*|"
    r"BUTTON\d*|MATRIX_KEY|KEY\d+)(?![A-Z0-9])", re.I)
_BACKUP_NET_RE = re.compile(
    r"(?<![A-Z0-9])(VBAT|VBATT|VBACKUP|VBAT_BACKUP|BKP|BBRAM|SRAM_BAT|RTC_BAT|BACKUP)(?![A-Z0-9])", re.I)
_OTP_NET_RE = re.compile(
    r"(?<![A-Z0-9])(OTP|EFUSE|E_FUSE|FUSE|SECURITY|SECURE_BOOT|LOCK_BIT|RDP)(?![A-Z0-9])", re.I)
_PAIRING_ORDER = {"both": 0, "hardware": 1, "firmware": 2, "none": 3}
_WD_TIMEOUT_RE = re.compile(
    r"(?:timeout-sec|heartbeat|wdt[_-]?timeout|watchdog[_-]?timeout)\s*[=:]\s*(\d{1,5})", re.I)

_GENERIC_WD_TOKENS = {"wdt", "watchdog", "heartbeat", "timeout-sec", "nowayout"}


def _hint_of(blob, hints):
    for h in hints:
        if h in blob:
            return h
    return ""


def _index_model(model):
    """统一索引原理图网表与 PCB 焊盘：元件、网络 → 位号/引脚。"""
    model = model if isinstance(model, dict) else {}
    comps = {}
    comp_by_index = {}
    for c in model.get("components") or []:
        if not isinstance(c, dict):
            continue
        des = str(c.get("designator") or "").strip()
        if c.get("index") is not None:
            comp_by_index[c.get("index")] = c
        if not des:
            continue
        cur = comps.get(des)
        if cur is None:
            comps[des] = {"designator": des, "comment": str(c.get("comment") or ""),
                          "pattern": str(c.get("pattern") or "")}
        else:
            if not cur["comment"] and c.get("comment"):
                cur["comment"] = str(c["comment"])
            if not cur["pattern"] and c.get("pattern"):
                cur["pattern"] = str(c["pattern"])
    net_comps = {}
    net_pins = {}
    net_pin_keys = {}
    comp_nets = {}

    def add_net(name, des="", pin="", pname=""):
        name = str(name or "").strip()
        if not name:
            return
        net_comps.setdefault(name, set())
        net_pins.setdefault(name, [])
        net_pin_keys.setdefault(name, set())
        if not des:
            return
        net_comps[name].add(des)
        bucket = comp_nets.setdefault(des, [])
        if name not in bucket:
            bucket.append(name)
        key = (des, str(pin or ""), str(pname or ""))
        if key not in net_pin_keys[name] and len(net_pins[name]) < 200:
            net_pin_keys[name].add(key)
            net_pins[name].append({"designator": des, "pin": str(pin or ""),
                                   "name": str(pname or "")})

    nl_raw = model.get("sch_netlist")
    nl = nl_raw if isinstance(nl_raw, dict) else {}
    for net in nl.get("nets") or []:
        if not isinstance(net, dict):
            continue
        names = [net.get("name") or ""] + [a for a in net.get("aliases") or [] if a]
        for p in net.get("pins") or []:
            if not isinstance(p, dict):
                continue
            des = str(p.get("designator") or "")
            for nm in names:
                add_net(nm, des, p.get("pin") or "", p.get("name") or "")
    for pad in model.get("pads") or []:
        if not isinstance(pad, dict):
            continue
        comp = comp_by_index.get(pad.get("component")) or {}
        add_net(pad.get("net_name") or "", str(comp.get("designator") or ""),
                pad.get("name") or "", pad.get("name") or "")
    for net in model.get("nets") or []:
        if isinstance(net, dict):
            add_net(net.get("name") or "")
    return {"comps": comps, "net_comps": net_comps, "net_pins": net_pins,
            "comp_nets": comp_nets, "nets": set(net_comps)}


def _blob(c):
    return ("%s %s" % (c.get("comment") or "", c.get("pattern") or "")).upper()


def _find_by_hints(index, hints, explicit=()):
    out = []
    for des, c in sorted(index["comps"].items()):
        blob = _blob(c)
        if not blob.strip():
            continue
        hit = _hint_of(blob, hints) if hints else ""
        if not hit and explicit:
            hit = next((x for x in explicit if x in blob), "")
        if not hit:
            continue
        out.append({
            "designator": des,
            "model": (c.get("comment") or c.get("pattern") or hit).strip(),
            "matched": hit,
            "nets": list(index["comp_nets"].get(des) or []),
        })
    return out


def _pin_label(p):
    des = str(p.get("designator") or "?")
    pin = str(p.get("pin") or "?")
    nm = str(p.get("name") or "")
    if nm and nm != pin:
        return "%s.%s(%s)" % (des, pin, nm)
    return "%s.%s" % (des, pin)


def _wd_signal(name):
    m = _WD_NET_RE.search(str(name or "").upper())
    if not m:
        return ""
    return _WD_SIGNAL.get(m.group(1).upper(), "")


def _clue_kind(value):
    v = str(value or "").lower()
    if any(k in v for k in ("disable", "wdt_stop", "wdt stop")):
        return "disable"
    if any(k in v for k in ("reset", "refresh", "feed", "kick", "keepalive")):
        return "feed"
    if any(k in v for k in ("init", "enable", "start", "iwdg", "wwdg", "watchdog@",
                            "wdt-gpio", "gpio-wdt", "st,stm32-iwdg", "snps,dw-wdt",
                            "esp_task_wdt", "/dev/watchdog", "watchdogd", "hal_iwdg",
                            "ll_iwdg")):
        return "init"
    if any(k in v for k in ("timeout", "heartbeat", "nowayout", "wdio")):
        return "config"
    return "generic"


def _evidence(components=None, nets=None, pins=None, firmware=None):
    def uniq(seq):
        out = []
        for x in seq or []:
            s = str(x or "").strip()
            if s and s not in out:
                out.append(s)
            if len(out) >= MAX_ITEMS:
                break
        return out
    return {"components": uniq(components), "nets": uniq(nets),
            "pins": uniq(pins), "firmware": uniq(firmware)}


def _hyp(hid, title, severity, confidence, hardware, software, techniques, steps,
         impact, prereq="", evidence=None, references=None):
    return {
        "id": hid, "title": title, "severity": severity, "confidence": confidence,
        "hardware": hardware, "software": software,
        "techniques": list(techniques or []),
        "steps": [str(x) for x in (steps or []) if str(x).strip()][:8],
        "impact": impact, "prereq": prereq,
        "evidence": evidence or _evidence(),
        "references": list(references or []),
    }


def _watchdog_info(index, debug, evidence, fw_info, rootfs_info):
    mcu_des = {str(c.get("designator") or "") for c in (debug.get("mcu") or [])}
    # 复用 hardware._IFACE_RULES 的 watchdog / supervisor 识别结果；debug 未带接口列表时回退到器件型号扫描
    wd_ifaces = [x for x in (debug.get("interfaces") or [])
                 if x.get("type") in ("watchdog", "supervisor")]
    if wd_ifaces:
        wdt_ics = []
        sup_ics = []
        for x in wd_ifaces:
            des = str(x.get("designator") or "")
            model = str(x.get("model") or x.get("matched") or "").strip()
            blob = model.upper()
            item = {
                "designator": des, "model": model,
                "matched": x.get("matched") or _hint_of(blob, _WATCHDOG_IC_HINTS + _SUPERVISOR_IC_HINTS),
                "nets": list(index["comp_nets"].get(des) or []),
            }
            is_wd = bool(_hint_of(blob, _WATCHDOG_IC_HINTS)
                         or any(k in blob for k in ("WATCHDOG", "WDT")))
            if not is_wd and any(_wd_signal(n) for n in item["nets"]):
                is_wd = True  # 复位监控芯片若连接 WDI/WDO 网络，也按看门狗处理
            if is_wd:
                wdt_ics.append(item)
            else:
                sup_ics.append(item)
    else:
        wdt_ics = _find_by_hints(index, _WATCHDOG_IC_HINTS, explicit=("WATCHDOG",))
        wdt_des = {x["designator"] for x in wdt_ics}
        sup_ics = [x for x in _find_by_hints(index, _SUPERVISOR_IC_HINTS)
                   if x["designator"] not in wdt_des]

    wd_nets = []
    for name in sorted(index["nets"]):
        sig = _wd_signal(name)
        if not sig:
            continue
        des_set = index["net_comps"].get(name) or set()
        pins = index["net_pins"].get(name) or []
        exposed_des = sorted(d for d in des_set if _is_exposed_designator(d))
        mcu_pins = [{"designator": p.get("designator"), "pin": p.get("pin"),
                     "name": p.get("name"), "label": _pin_label(p)}
                    for p in pins if p.get("designator") in mcu_des]
        reset_pins = [{"designator": p.get("designator"), "pin": p.get("pin"),
                       "name": p.get("name"), "label": _pin_label(p)}
                      for p in pins if hwaudit._is_reset_pin(p.get("name") or "")]
        wd_nets.append({
            "net": name, "signal": sig, "exposed": bool(exposed_des),
            "exposed_designators": exposed_des[:8],
            "designators": sorted(des_set)[:12],
            "pins": [_pin_label(p) for p in pins[:12]],
            "mcu_pins": mcu_pins[:6], "reset_pins": reset_pins[:6],
        })

    reset_link = False
    for ic in wdt_ics:
        for n in ic["nets"]:
            if _RESET_NET_RE.search(n):
                reset_link = True
            if any(hwaudit._is_reset_pin(p.get("name") or "")
                   for p in index["net_pins"].get(n) or []):
                reset_link = True
    for n in wd_nets:
        if n["signal"] in ("WDO", "WDT", "WDT_RST") and (
                n["reset_pins"] or _RESET_NET_RE.search(n["net"])):
            reset_link = True

    wdi_pin = None
    for n in wd_nets:
        if n["signal"] != "WDI":
            continue
        if n["mcu_pins"]:
            wdi_pin = {"net": n["net"], "label": n["mcu_pins"][0]["label"],
                       "designator": n["mcu_pins"][0]["designator"],
                       "pin": n["mcu_pins"][0]["pin"], "name": n["mcu_pins"][0]["name"]}
            break
        if n["pins"] and not wdi_pin:
            wdi_pin = {"net": n["net"], "label": n["pins"][0], "designator": "", "pin": "", "name": ""}

    exposed_nets = {n["net"] for n in wd_nets if n["exposed"]}
    for ic in wdt_ics:
        for n in ic["nets"]:
            if any(_is_exposed_designator(d) for d in index["net_comps"].get(n) or ()):
                exposed_nets.add(n)
    exposed_nets = sorted(exposed_nets)
    exposed = bool(exposed_nets)

    fw_items = list((evidence or {}).get("watchdog") or [])
    fw_values = [str(x.get("value") or "") for x in fw_items]
    fw_kinds = {_clue_kind(v) for v in fw_values}
    fw_kinds.discard("generic")
    fw_strong = any(v.lower() not in _GENERIC_WD_TOKENS for v in fw_values)
    timeout_hints = []
    for v in fw_values:
        if _WD_TIMEOUT_RE.search(v) and v not in timeout_hints:
            timeout_hints.append(v)

    present = bool(wdt_ics or wd_nets)
    fw_present = bool(fw_items)
    if present and fw_present:
        state = "hw+fw"
    elif present:
        state = "hw-only"
    elif fw_present:
        state = "fw-only"
    else:
        state = "none"
    internal_hint = fw_present and not present

    if wdt_ics and (wd_nets or reset_link):
        confidence = "high"
    elif wdt_ics or wd_nets:
        confidence = "medium"
    elif fw_strong:
        confidence = "medium"
    elif fw_present:
        confidence = "low"
    else:
        confidence = "low"

    hw_parts = []
    if wdt_ics:
        hw_parts.append("外部看门狗/监控芯片 " + "、".join(
            "%s %s" % (x["designator"], x["model"] or x["matched"]) for x in wdt_ics[:6]))
    if sup_ics:
        hw_parts.append("复位监控芯片 " + "、".join(
            "%s %s" % (x["designator"], x["model"] or x["matched"]) for x in sup_ics[:4]))
    if wd_nets:
        hw_parts.append("看门狗网络 " + "、".join(
            "%s(%s%s)" % (n["net"], n["signal"],
                          "，外露:" + "、".join(n["exposed_designators"])
                          if n["exposed"] else "")
            for n in wd_nets[:8]))
    if wdi_pin:
        hw_parts.append("WDI 可能由 %s 驱动" % wdi_pin["label"])
    if reset_link:
        hw_parts.append("WDO/复位网络与 MCU 复位相连")
    hardware_summary = "；".join(hw_parts) if hw_parts else "未发现外部看门狗 IC 或 WDI/WDO 网络"

    if fw_items:
        raw = []
        for x in fw_items[:10]:
            v = str(x.get("value") or "")
            lb = str(x.get("label") or "")
            if v and v not in [r[0] for r in raw]:
                raw.append((v, lb))
        vals = []
        for v, lb in raw:
            if any(v != o and v in o for o, _ in raw):
                continue  # timeout-sec 已被 timeout-sec=30 覆盖
            vals.append("%s（%s）" % (v, lb) if lb and lb != v else v)
        firmware_summary = "固件/解包目录线索：" + "、".join(vals)
    elif fw_info or rootfs_info:
        firmware_summary = "固件/解包目录未发现看门狗线索"
    else:
        firmware_summary = "未提供固件/解包目录"

    if present and fw_present:
        conclusion = "硬件看门狗与固件喂狗/初始化线索叠加：可尝试 patch 喂狗逻辑或外部喂狗绕过复位"
        mapping_sev = "high" if exposed else "medium"
    elif present:
        conclusion = "板上有看门狗硬件，但固件未发现喂狗线索：需实测 WDI 波形并检查隐藏喂狗/禁用设计"
        mapping_sev = "medium"
    elif fw_present:
        conclusion = "无外部看门狗，固件线索指向内部/软件看门狗：可 patch 初始化/喂狗以避免调试时复位"
        mapping_sev = "medium" if exposed else "low"
    else:
        conclusion = "未发现看门狗硬件或固件线索（软件定时复位仍需反汇编确认）"
        mapping_sev = "info"

    if state == "none":
        if sup_ics:
            summary = "未发现看门狗 IC/WDI/WDO 网络；发现复位监控芯片 %s（需确认是否带看门狗）" % (
                "、".join("%s %s" % (x["designator"], x["model"]) for x in sup_ics[:4]))
        else:
            summary = "未发现看门狗硬件或固件线索（软件定时复位仍需反汇编确认）"
    else:
        summary = "%s；%s" % (hardware_summary, firmware_summary)
        if wdi_pin:
            summary += "；WDI=%s" % wdi_pin["label"]
        if reset_link:
            summary += "；WDO 与 MCU 复位相连"
        if exposed_nets:
            summary += "；外露网络 %s" % "、".join(exposed_nets[:4])

    return {
        "present": present, "fw_present": fw_present, "state": state,
        "state_label": _STATE_LABEL.get(state, state), "confidence": confidence,
        "external_ics": [{"designator": x["designator"], "model": x["model"],
                          "matched": x["matched"], "nets": x["nets"][:8]}
                         for x in wdt_ics[:8]],
        "supervisor_ics": [{"designator": x["designator"], "model": x["model"],
                            "matched": x["matched"], "nets": x["nets"][:8]}
                           for x in sup_ics[:8]],
        "nets": wd_nets[:12],
        "wdi_pin": wdi_pin, "reset_link": reset_link,
        "exposed": exposed, "exposed_nets": exposed_nets[:8],
        "fw_clues": fw_items[:MAX_ITEMS], "fw_kinds": sorted(fw_kinds),
        "fw_strong": fw_strong, "timeout_hints": timeout_hints[:6],
        "internal_hint": internal_hint,
        "hardware_summary": hardware_summary, "firmware_summary": firmware_summary,
        "conclusion": conclusion, "mapping_severity": mapping_sev, "summary": summary,
    }


def _exposed_debug_buses(debug):
    return [b for b in (debug.get("buses") or [])
            if b.get("exposed") and b.get("bus") in ("SWD", "JTAG", "UART")]


def analyze_threats(model, debug=None, surface=None, evidence=None, fw_info=None,
                    rootfs_info=None, has_creds=False):
    """从硬件模型与固件证据生成攻击假设；只读、静态推断。"""
    debug = debug or {}
    surface = surface or {}
    evidence = evidence or {}
    index = _index_model(model)
    wd = _watchdog_info(index, debug, evidence, fw_info, rootfs_info)

    exposed_buses = _exposed_debug_buses(debug)
    exposed_debug = bool(exposed_buses)
    exposed_debug_txt = "、".join("%s(%s)" % (
        b.get("bus") or "?",
        "、".join(str(x.get("designator") or "") for x in
                 (b.get("exposed_designators") or [])) or "连接器/测试点")
        for b in exposed_buses[:4])
    boot_exposed = [b for b in surface.get("boot") or [] if b.get("exposed")]
    storage_exposed = [s for s in surface.get("storage") or [] if s.get("exposed")]
    flash_exposed = bool(storage_exposed)
    i2c_spi_exposed = any(b.get("bus") in ("I2C", "SPI") and b.get("exposed")
                          for b in debug.get("buses") or [])

    auth_items = list(evidence.get("auth") or [])
    weak_vals = {str(x.get("value") or "").lower() for x in evidence.get("weak") or []}
    empty_pw = ((rootfs_info or {}).get("accounts") or {}).get("empty_password") or []
    weak_login = bool(weak_vals & {"telnetd", "-l /bin/sh", "getty --autologin",
                                   "init=/bin/sh", "getty --autologin root"}) or bool(empty_pw)
    auth_txt = "、".join(str(x.get("value") or "") for x in auth_items[:6])
    if not auth_txt:
        auth_txt = "弱登录/空口令" if weak_login else "未发现认证/锁定线索"

    scanned = bool(fw_info or rootfs_info)
    wd_hw = wd["present"]
    wd_fw = wd["fw_present"]
    wd_ev = _evidence(
        components=[x["designator"] for x in wd["external_ics"]] + [x["designator"] for x in wd["supervisor_ics"]],
        nets=[n["net"] for n in wd["nets"]],
        pins=[wd["wdi_pin"]["label"]] if wd.get("wdi_pin") else [],
        firmware=[str(x.get("value") or "") for x in wd["fw_clues"][:8]],
    )

    hyps = []
    refs = [
        "OWASP FSTM https://github.com/scriptingxss/owasp-fstm",
        "EMBA https://github.com/e-m-b-a/emba",
        "CHIPSEC https://github.com/chipsec/chipsec",
    ]

    # 1) 逆向：patch 初始化/喂狗
    if wd_fw and (wd["fw_strong"] or wd_hw):
        sev = "high" if (exposed_debug or flash_exposed or boot_exposed) else "medium"
        steps = [
            "在固件/解包目录中搜索看门狗线索（%s），定位初始化、喂狗、关闭与超时配置调用点。"
            % ("、".join(str(x.get("value") or "") for x in wd["fw_clues"][:5]) or "wdt/watchdog"),
            "用 TakeApart 静态分析打开固件，交叉引用这些字符串/函数，确认喂狗周期与超时窗口"
            + ("（线索：%s）" % "、".join(wd["timeout_hints"][:3]) if wd["timeout_hints"] else "")
            + "；若为 MCU 固件，重点看 IWDG/WWDG/任务看门狗初始化与定时器 ISR。",
            "在固件副本上把初始化/喂狗调用 patch 为 NOP/直接返回，或用调试器在喂狗调用处跳过；"
            "验证 CPU 暂停超过超时时间不再复位。",
            "若设备有登录/PIN 锁定策略，利用不再复位的调试窗口检查失败计数器是否在 RAM 中、复位后是否清零（与爆破假设联动）。",
        ]
        hyps.append(_hyp(
            "wd-reverse-patch-feed", "逆向：定位并 patch 看门狗初始化/喂狗逻辑", sev,
            wd["confidence"], wd["hardware_summary"], wd["firmware_summary"],
            ["逆向", "补丁", "调试"], steps,
            "可让调试器暂停/单步时不被看门狗复位；若看门狗承担防拆、防暴力破解或故障恢复职责，"
            "绕过可延长篡改窗口、阻止安全复位或配合爆破。",
            "能获取固件镜像（UART/SWD/Flash dump/OTA 包）并具备回写或运行时调试条件。",
            wd_ev, refs))

    # 2) 物理：外部喂狗 / 断开 WDI / 控制 WDO
    if wd_hw:
        sev = "high" if (wd["exposed"] or wd["reset_link"]) else "medium"
        steps = [
            "用示波器/逻辑分析仪测 WDI 与 WDO/NRST 波形，确认喂狗周期、超时时间和复位极性"
            + ("（WDI 线索：%s）" % wd["wdi_pin"]["label"] if wd.get("wdi_pin") else "") + "。",
            "若 WDI 外露或可接触（%s）：用外部 MCU/信号发生器按短于超时的周期驱动 WDI，"
            "保持目标存活后再暂停 CPU 做调试/转储。" % (
                "、".join(wd["exposed_nets"][:4]) or "芯片引脚/测试点"),
            "若 WDO 与 MCU 复位相连且可接触：评估断开 WDO 串阻/跳线或注入复位脉冲（启动时序故障注入）"
            "对解锁/启动流程的影响；不要直接强拉，先确认开漏/推挽与上拉。",
            "若 WDI 在板内：可抬起看门狗 WDI 引脚或切断走线使其不再复位；"
            "反过来固定 WDI 电平可触发复位循环（DoS）。",
        ]
        hyps.append(_hyp(
            "wd-physical-bypass", "物理：外部喂狗保持存活，或断开/控制 WDI/WDO", sev,
            wd["confidence"], wd["hardware_summary"],
            "固件需周期性翻转 WDI；%s" % wd["firmware_summary"],
            ["物理", "外部喂狗", "旁路", "故障注入"], steps,
            "可让目标在暂停/篡改时不被看门狗复位，或强制复位循环影响可用性/安全状态。",
            "能接触板卡（测试点/芯片引脚），有示波器/逻辑分析仪和外部 MCU 或信号发生器。",
            wd_ev, refs))

    # 3) 爆破：复位/看门狗清除失败计数
    if (auth_items or weak_login) and (wd_hw or exposed_debug or boot_exposed or wd_fw):
        sev = "high" if (weak_login and (exposed_debug or wd_hw)) else "medium"
        steps = [
            "定位认证入口（串口登录、Web/API、PIN 键盘、USB 调试）与失败计数逻辑"
            "（线索：%s），确认计数器保存在 RAM、RTC 备份域还是 EEPROM/Flash。" % auth_txt,
            "每次失败后触发复位/断电/看门狗超时（或外部停止喂狗），观察计数器是否清零；"
            "若清零，脚本化“尝试-复位-再尝试”即可绕过尝试次数限制。",
            "若计数持久化到 EEPROM/Flash，用逻辑分析仪测量写回时序与掉电窗口，尝试在写回前复位；"
            "或通过外露调试口直接改计数器/跳过比较。",
            "若看门狗限制尝试速率，评估外部喂狗/延长超时/暂停调试来扩大窗口；记录响应时间与锁定行为，"
            "注意可能触发防拆擦除或永久锁定。",
        ]
        hyps.append(_hyp(
            "wd-bruteforce-lockout", "爆破：利用复位/看门狗超时清除认证失败计数", sev,
            "medium", "看门狗/复位/调试入口：" + (
                wd["hardware_summary"] if wd_hw else (exposed_debug_txt or "复位/启动引脚")),
            "固件认证/锁定线索：" + auth_txt + ("；弱登录：" + "、".join(sorted(weak_vals))[:120] if weak_login else ""),
            ["爆破", "复位", "时序"], steps,
            "绕过登录/PIN 重试限制，暴力破解口令或解锁码；也可能造成设备反复重启。",
            "已授权测试；能访问认证入口与复位/看门狗控制点，最好有逻辑分析仪。",
            _evidence(components=wd_ev["components"], nets=wd_ev["nets"],
                      pins=wd_ev["pins"],
                      firmware=[str(x.get("value") or "") for x in auth_items[:8]]),
            refs))

    # 4) 影响正常功能：阻塞喂狗路径 / 复位循环
    if wd_hw or wd_fw:
        sev = "medium" if (wd_hw or exposed_debug) else "low"
        steps = [
            "确定喂狗主体：主循环、定时器中断、独立任务/守护进程（watchdogd）或外部 MCU/硬件电路。",
            "阻塞/杀死喂狗任务：占满 CPU、阻断其依赖的 I2C/SPI/网络、发送异常输入，观察是否周期性复位。",
            "若 WDI 外露，可直接停止外部喂狗或固定 WDI 电平触发复位；"
            "若 WDO 接 NRST，可注入复位脉冲制造启动失败。",
            "评估复位循环对功能/安全的影响（执行器是否进入安全态、是否反复重启导致不可用、"
            "看门狗失效时故障状态是否持续）。",
        ]
        hyps.append(_hyp(
            "wd-dos-feed-path", "影响正常功能：阻塞喂狗路径或强制复位循环", sev,
            wd["confidence"], wd["hardware_summary"], wd["firmware_summary"],
            ["拒绝服务", "阻塞喂狗", "物理"], steps,
            "设备反复重启/不可用；若看门狗是安全监控机制，阻止复位可能让故障状态持续。",
            "能对喂狗任务或 WDI/WDO 施加影响（网络/输入/物理接触）。",
            wd_ev, refs))

    # 5) 硬件有看门狗但固件无线索：验证隐藏喂狗或禁用设计
    if wd_hw and not wd_fw:
        sev = "medium" if scanned else "low"
        steps = [
            "测 WDI 波形：若上电后持续周期性翻转，说明固件/外部电路在喂狗（只是字符串未命中），"
            "需在反汇编里找 GPIO 翻转/定时器中断。",
            "若 WDI 无翻转：确认看门狗 EN/WDI 是否被固定电平禁用、或 WDO 是否未接复位；"
            "若确实未喂狗，设备应周期性复位，需检查硬件设计/焊接。",
            "在固件中搜索定时器 ISR、GPIO 输出、HAL_GPIO_WritePin/寄存器写操作，定位隐藏喂狗逻辑；"
            "用静态分析交叉引用确认调用周期。",
            "若安全要求包含看门狗，评估“硬件有看门狗但固件未实现喂狗/未启用”是否构成安全/功能缺陷。",
        ]
        hyps.append(_hyp(
            "wd-verify-feed", "验证看门狗喂狗路径（硬件有看门狗，固件未见线索）", sev,
            wd["confidence"], wd["hardware_summary"], wd["firmware_summary"],
            ["测量", "逆向", "静态分析"], steps,
            "可能是隐藏喂狗（逆向可定位并 patch），也可能是看门狗未启用（安全功能缺失）。",
            "能测 WDI 波形，或能对固件做静态分析。",
            wd_ev, refs))

    # 6) 无外部看门狗、固件有内部/软件看门狗线索
    if not wd_hw and wd_fw:
        sev = "medium" if exposed_debug else "low"
        steps = [
            "区分内部硬件看门狗（IWDG/WWDG/WDT 外设）与软件看门狗（watchdogd/任务定时复位）；"
            "在固件中定位初始化、喂狗与超时配置。",
            "在副本上 patch 初始化/喂狗/关闭看门狗，或用调试器跳过；验证暂停超过超时不再复位。",
            "若看门狗被用于防调试/反篡改，评估绕过后可保持调试会话、暂停执行而不被复位。",
            "若设备有认证锁定，联动爆破假设检查复位是否清除失败计数。",
        ]
        hyps.append(_hyp(
            "wd-fw-only", "无外部看门狗，固件存在内部/软件看门狗线索", sev,
            wd["confidence"], wd["hardware_summary"], wd["firmware_summary"],
            ["逆向", "补丁", "调试"], steps,
            "可让调试器暂停/单步不被内部看门狗复位；若承担防拆/反调试职责可被绕过。",
            "固件镜像 + 静态分析/调试能力。",
            wd_ev, refs))

    # ---- 其他硬件 → 软件威胁假设 ----
    rtc_ics = _find_by_hints(index, _RTC_IC_HINTS)
    time_items = list(evidence.get("time") or [])
    tamper_nets = [name for name in sorted(index["nets"]) if _TAMPER_NET_RE.search(name)]
    tamper_comps = _find_by_hints(index, (), explicit=_TAMPER_HINTS)
    tamper_items = list(evidence.get("tamper") or [])
    eeprom_items = list(evidence.get("eeprom") or [])
    secure_ifaces = [x for x in debug.get("interfaces") or [] if x.get("type") == "secure"]
    eeprom_ifaces = [x for x in debug.get("interfaces") or [] if x.get("type") == "eeprom"]
    protects = [str(x.get("value") or "") for x in evidence.get("protection") or []]

    if rtc_ics:
        rtc_txt = "、".join("%s %s" % (x["designator"], x["model"]) for x in rtc_ics[:4])
        time_txt = "、".join(str(x.get("value") or "") for x in time_items[:6]) or "固件未命中时间相关字符串，需静态搜索 rtc/ntp/certificate/expire/license"
        sev = "medium" if (time_items or secure_ifaces) else "low"
        steps = [
            "定位 RTC 总线（I2C/SPI）与备份电池；用逻辑分析仪抓取读写时序，或直接读写 RTC 寄存器。",
            "修改系统时间/拔掉备份电池，观察设备是否出现证书校验失败、授权到期、日志时间异常或防回滚触发。",
            "在固件中搜索 rtc/ntp/settimeofday/certificate/notAfter/expire/license/trial，确认时间是否参与安全判断。",
            "若时间参与 TLS 证书有效期或授权校验，测试回拨/前跳时间能否绕过或造成拒绝服务。",
        ]
        hyps.append(_hyp(
            "rtc-time-tamper", "RTC 时间篡改：影响证书/授权/防回滚判断", sev, "medium",
            "板上 RTC：%s" % rtc_txt, "时间线索：%s" % time_txt,
            ["物理", "协议", "时间篡改"], steps,
            "可能绕过证书有效期、授权到期、试用期或时间戳校验，也可能触发日志/审计异常。",
            "能接触 RTC 总线或备份电池；或能通过网络/调试口设置系统时间。",
            _evidence(components=[x["designator"] for x in rtc_ics[:6]],
                      firmware=[str(x.get("value") or "") for x in time_items[:8]]),
            refs))

    if tamper_nets or tamper_comps or tamper_items:
        tamper_vals = "、".join(str(x.get("value") or "") for x in tamper_items[:6])
        hw_txt = []
        if tamper_comps:
            hw_txt.append("防拆器件 " + "、".join("%s %s" % (x["designator"], x["model"]) for x in tamper_comps[:4]))
        if tamper_nets:
            hw_txt.append("防拆网络 " + "、".join(tamper_nets[:6]))
        sev = "high" if (tamper_items and any(
            k in tamper_vals.lower() for k in ("zeroize", "wipe", "erase"))) else "medium"
        steps = [
            "定位防拆开关/簧片/霍尔/网格与 MCU 引脚（%s），确认触发极性与去抖电路。" % (
                "、".join(hw_txt) or "固件防拆逻辑"),
            "短接/屏蔽/磁吸模拟“外壳闭合”状态，或在触发前断开开关走线，观察设备是否仍执行密钥清零/锁定。",
            "在固件中搜索 tamper/intrusion/case_open/zeroize/wipe/erase，确认防拆响应是硬件清零、软件清零还是仅记录日志。",
            "测试触发防拆后密钥/凭据是否真的不可恢复；若固件仅置标志位，尝试 patch 检查逻辑。",
        ]
        hyps.append(_hyp(
            "tamper-switch-bypass", "防拆开关旁路：阻止密钥清零/防拆响应", sev, "medium",
            "；".join(hw_txt) or "未发现防拆器件/网络（仅固件线索）",
            "固件防拆/擦除线索：%s" % (tamper_vals or "需静态搜索 tamper/zeroize/wipe"),
            ["物理", "旁路", "逆向"], steps,
            "阻止密钥清零/防拆锁定，保持调试或篡改状态；若防拆仅记录日志则防护形同虚设。",
            "能接触防拆开关/走线，或能 patch 固件防拆检查。",
            _evidence(components=[x["designator"] for x in tamper_comps[:6]],
                      nets=tamper_nets[:8],
                      firmware=[str(x.get("value") or "") for x in tamper_items[:8]]),
            refs))

    if secure_ifaces:
        sec_txt = "、".join("%s %s" % (x.get("designator") or "?", x.get("model") or "")
                            for x in secure_ifaces[:4])
        sev = "high" if has_creds else ("medium" if i2c_spi_exposed else "low")
        steps = [
            "确认安全芯片的总线（I2C/SPI）与地址；若总线外露，用逻辑分析仪嗅探主机与安全芯片的交互。",
            "尝试读取配置区/公钥/序列号，记录认证命令与响应，评估是否可重放或降级。",
            "检查固件是否仍含硬编码凭据/私钥（%s）；若有，离线提取后可直接复用，绕过安全芯片。" % (
                "是" if has_creds else "否/未确认"),
            "若安全芯片用于固件验签，测试替换公钥/关闭校验或重放旧镜像是否可行。",
        ]
        hyps.append(_hyp(
            "secure-element-bus", "安全芯片总线嗅探/重放或明文凭据绕过", sev,
            "high" if has_creds else "medium",
            "板上安全芯片：%s%s" % (sec_txt, "；总线外露" if i2c_spi_exposed else ""),
            "固件%s含硬编码凭据/私钥" % ("" if has_creds else "未发现"),
            ["总线嗅探", "重放", "逆向"], steps,
            "提取/复用密钥、绕过认证或固件验签；安全芯片与明文凭据并存时防护失效。",
            "能接触安全芯片总线或已获取固件镜像。",
            _evidence(components=[x.get("designator") for x in secure_ifaces[:6]],
                      firmware=["硬编码凭据"] if has_creds else []),
            refs))

    if eeprom_ifaces:
        ee_txt = "、".join("%s %s" % (x.get("designator") or "?", x.get("model") or "")
                           for x in eeprom_ifaces[:4])
        ee_fw = "、".join(str(x.get("value") or "") for x in eeprom_items[:6])
        sev = "medium" if (i2c_spi_exposed or eeprom_items) else "low"
        steps = [
            "定位 EEPROM 型号与总线（%s），用编程器或 I2C/SPI 工具读取完整内容并做前后差分。" % ee_txt,
            "修改配置/凭据/计数器/校准数据，观察设备是否校验 CRC/HMAC 或直接信任。",
            "保存旧内容后回写，测试配置回滚、版本降级或解锁状态恢复。",
            "若固件有 eeprom/at24/nvram 访问代码，用静态分析确认敏感字段与校验逻辑。",
        ]
        hyps.append(_hyp(
            "eeprom-config-tamper", "EEPROM 配置篡改/回滚：修改配置、凭据或计数器", sev,
            "medium", "板上 EEPROM：%s%s" % (ee_txt, "；总线外露" if i2c_spi_exposed else ""),
            "固件 EEPROM 线索：%s" % (ee_fw or "需静态搜索 eeprom/at24/nvram"),
            ["物理", "读写", "回滚"], steps,
            "篡改配置/凭据/计数器，或回滚到旧配置绕过升级/锁定状态。",
            "能接触 EEPROM 或总线，能读写其内容。",
            _evidence(components=[x.get("designator") for x in eeprom_ifaces[:6]],
                      firmware=[str(x.get("value") or "") for x in eeprom_items[:8]]),
            refs))

    debug_ev_components = []
    debug_ev_nets = []
    for b in exposed_buses:
        for n in b.get("nets") or []:
            nm = str(n.get("name") or "")
            if nm and nm not in debug_ev_nets and len(debug_ev_nets) < 8:
                debug_ev_nets.append(nm)
            for p in n.get("pads") or []:
                d = str(p.get("designator") or "")
                if d and _is_exposed_designator(d) and d not in debug_ev_components:
                    debug_ev_components.append(d)
    if exposed_debug and protects:
        prot_txt = "、".join(protects[:6])
        steps = [
            "确认调试口（%s）与保护类型（%s）：读出保护等级、JTAG/SWD 禁用位、选项字节/熔丝。" % (
                exposed_debug_txt or "SWD/JTAG/UART", prot_txt),
            "尝试正常的调试解锁流程（可能触发全片擦除），评估擦除后是否仍能读出固件/密钥。",
            "测试复位时序故障注入：在保护检查/启动早期拉低/抖动 NRST 或电源，观察是否跳过保护或进入 ROM 下载。",
            "若解锁依赖口令/密钥，检查固件/原理图是否泄露默认口令，评估爆破窗口与锁定策略。",
        ]
        hyps.append(_hyp(
            "debug-lock-bypass", "调试保护绕过：读出保护/调试锁定与故障注入", "medium",
            "medium", "外露调试口：%s" % (exposed_debug_txt or "SWD/JTAG/UART"),
            "固件保护线索：%s" % prot_txt,
            ["调试", "故障注入", "爆破解锁"], steps,
            "解除调试保护/读出保护，读取固件与密钥；或通过启动故障注入进入下载模式。",
            "能接触调试口并具备调试器/故障注入设备。",
            _evidence(components=debug_ev_components[:8], nets=debug_ev_nets[:8],
                      firmware=protects[:8]), refs))

    # ---- 更多硬件 → 软件机制假设（启动/存储/调试/USB/总线/射频/传感器/执行器/电源/备份/OTP） ----
    interfaces = list(debug.get("interfaces") or [])
    flags = surface.get("flags") or {}
    services = {str(x.get("value") or "") for x in evidence.get("services") or []}
    usb_services = services & {"adb", "fastboot", "usb_modeswitch"}
    consoles = [str(x.get("value") or "") for x in evidence.get("console") or []]
    inits = [str(x.get("value") or "") for x in evidence.get("init_shell") or []]

    def iface_of(typ):
        return [x for x in interfaces if x.get("type") == typ]

    def iface_txt(items, n=4):
        return "、".join("%s %s" % (x.get("designator") or "?",
                                    x.get("model") or x.get("label") or "") for x in items[:n])

    def ev_list(key):
        return [str(x.get("value") or "") for x in evidence.get(key) or [] if x.get("value")]

    def ev_txt(key, n=6):
        return "、".join(ev_list(key)[:n])

    def net_match(regex):
        return [name for name in sorted(index["nets"]) if regex.search(str(name).upper())]

    # 7) 外露 UART + 固件串口控制台/弱登录
    uart_exposed_items = [b for b in (surface.get("debug") or [])
                          if b.get("bus") == "UART" and b.get("exposed")]
    if uart_exposed_items and (consoles or inits or weak_login):
        u0 = uart_exposed_items[0]
        hw = "外露 UART：%s（%s）" % (
            "、".join(u0.get("exposed_designators") or []) or "连接器/测试点",
            "、".join((u0.get("nets") or [])[:4]) or "TX/RX")
        fw = "串口控制台：%s；免密/自动登录：%s%s" % (
            "、".join(consoles[:4]) or "未发现",
            "、".join(inits[:4]) or "未发现",
            "；弱登录/空口令" if weak_login else "")
        sev = "high" if (consoles or inits or weak_login) else "medium"
        steps = [
            "用 3.3V USB-TTL 接 %s 的 TX/RX/GND，按常见波特率（115200/57600/9600）抓启动日志。" % hw,
            "启动时尝试打断 U-Boot（空格/回车/任意键），查看 printenv/bootcmd/bootargs，尝试修改 bootargs（如 init=/bin/sh）或使用 tftpboot/loadb。",
            "若进入登录 shell，尝试空口令/默认口令/常见 root 口令，观察失败锁定与复位行为。",
            "若 bootloader 有 md/mw/sf/mtd/nand 等命令，尝试读取/转储 Flash 或内存，验证是否被签名/保护限制。",
        ]
        hyps.append(_hyp(
            "uart-console-access", "外露 UART 控制台/bootloader 访问", sev, "high" if consoles else "medium",
            hw, fw, ["物理", "串口", "逆向"], steps,
            "可观察启动日志、进入 bootloader 或登录 shell，读取/修改固件，绕过应用层登录。",
            "能接触 UART 测试点/排针，有 USB-TTL 串口线。",
            _evidence(components=[], nets=u0.get("nets") or [], firmware=(consoles + inits)[:8]),
            refs))

    # 8) 启动模式引脚外露 + 下载/升级线索
    if boot_exposed:
        hw = "启动配置引脚外露：" + "、".join(
            "%s%s" % (b.get("net") or "?", "（外露）" if b.get("exposed") else "")
            for b in boot_exposed[:6])
        fw = "启动/下载线索：%s%s" % (
            ev_txt("boot") or "未发现",
            ("；服务 " + "、".join(sorted(usb_services))) if usb_services else "")
        sev = "high" if (ev_txt("boot") or ev_txt("update") or usb_services) else "medium"
        steps = [
            "查 MCU/SoC 数据手册确认启动引脚组合（BOOT0/BOOT1/BOOTSEL/STRAP）对应的 ROM/USB/UART 下载模式。",
            "用跳线/镊子改变启动引脚电平并复位，观察是否进入 ROM Bootloader、USB DFU 或串口 ISP（枚举/日志/下载工具识别）。",
            "若进入下载模式，尝试读取/擦除/写入固件；若读出保护启用，评估全片擦除、选项字节/熔丝或故障注入绕过。",
            "结合固件线索（%s）确认下载协议与签名校验，测试未签名镜像/降级/回滚。" % (ev_txt("boot") or "bootloader/download"),
        ]
        hyps.append(_hyp(
            "boot-download-bypass", "启动引脚外露：进入 ROM/USB/UART 下载模式", sev,
            "high" if (ev_txt("boot") and boot_exposed) else "medium",
            hw, fw, ["物理", "启动模式", "故障注入", "逆向"], steps,
            "可绕过应用层登录直接读写固件、提取密钥，或刷入篡改固件；也可能触发全片擦除。",
            "能接触启动引脚/测试点，并准备对应下载工具（dfu-util/esptool/stm32cubeprogrammer 等）。",
            _evidence(components=[d for b in boot_exposed[:6] for d in (b.get("exposed_designators") or [])],
                      nets=[b.get("net") for b in boot_exposed[:6] if b.get("net")],
                      firmware=ev_list("boot")[:8]), refs))

    # 9) 外露 Flash 总线：离线读取/篡改/回滚
    if storage_exposed:
        s0 = storage_exposed[0]
        hw = "外露 Flash 总线：%s" % "、".join(
            "%s %s %s%s" % (s.get("designator") or "?", s.get("model") or "",
                            s.get("capacity_label") or "",
                            "（%s）" % "、".join(s.get("exposed_nets") or []) if s.get("exposed_nets") else "")
            for s in storage_exposed[:3])
        fw = "保护线索：%s；启动/升级线索：%s" % (
            ev_txt("protection") or "未发现安全启动/签名校验线索",
            ev_txt("boot") or ev_txt("update") or "未发现")
        sev = "high" if not protects else "medium"
        steps = [
            "用 flashrom/编程器/SPI 夹子离线读取 Flash（%s），与现有固件比对；记录 UID/OTP/校准区。" % hw,
            "修改固件/配置/签名区后回写，验证安全启动、dm-verity、镜像签名与防回滚是否生效。",
            "若发现保护线索，测试降级到旧版本、替换公钥/证书，或利用校验启动窗口做故障注入。",
            "检查 WP#/HOLD#/CS 是否上拉、是否可外部拉低改写；总线外露时可挂逻辑分析仪嗅探启动读取。",
        ]
        hyps.append(_hyp(
            "flash-dump-patch", "外露 Flash 总线：离线读取、篡改与回滚", sev, "high" if not protects else "medium",
            hw, fw, ["物理", "离线读取", "补丁", "回滚"], steps,
            "离线读取固件/密钥，篡改固件或回滚到有漏洞版本；若保护仅在软件侧，可被绕过。",
            "能接触 Flash 芯片/总线，有编程器或 SPI 夹子。",
            _evidence(components=[s.get("designator") for s in storage_exposed[:6] if s.get("designator")],
                      nets=[n for s in storage_exposed[:4] for n in (s.get("exposed_nets") or [])],
                      firmware=(ev_list("protection") + ev_list("boot"))[:8]), refs))

    # 10) USB 接口 + 下载/调试模式
    if flags.get("has_usb") and (usb_services or ev_list("boot") or
                                 (flags.get("has_debug_bridge") and consoles)):
        dbg_bridge_txt = iface_txt(iface_of("debug_bridge"))
        usb_txt = "、".join(x.get("designator") or "USB" for x in surface.get("usb_connectors") or []) \
            or (("调试桥 " + dbg_bridge_txt) if dbg_bridge_txt else "USB/调试桥")
        fw = "下载/调试线索：%s%s" % (
            ev_txt("boot") or "未发现",
            ("；服务 " + "、".join(sorted(usb_services))) if usb_services else "")
        sev = "high" if usb_services else "medium"
        steps = [
            "用 lsusb/USBTreeView 枚举启动、复位、下载模式下的 USB 描述符（VID/PID/类），识别 DFU/Fastboot/ADB/CDC/MSC。",
            "针对识别出的模式尝试 fastboot devices/getvar、adb devices/shell、dfu-util -l、esptool 等只读探测。",
            "若存在大容量存储/MTP，检查暴露的文件与配置；若存在 CDC 串口，抓日志并尝试控制台。",
            "测试下载协议是否要求签名/解锁令牌，评估未签名镜像、回滚或命令注入。",
        ]
        hyps.append(_hyp(
            "usb-download-mode", "USB 接口：下载/调试模式探测与利用", sev, "medium",
            "USB 接口：%s" % usb_txt, fw, ["物理", "USB", "协议"], steps,
            "进入 DFU/Fastboot/ADB/串口等下载或调试模式，读写固件/密钥，绕过登录。",
            "能接触 USB 接口，主机安装对应工具。",
            _evidence(components=[x.get("designator") for x in surface.get("usb_connectors") or []],
                      firmware=(ev_list("boot") + sorted(usb_services))[:8]), refs))

    # 11) CAN/RS-485 工业总线：注入/重放
    fieldbus_ifaces = iface_of("can") + iface_of("rs485")
    if fieldbus_ifaces or ev_list("fieldbus") or flags.get("has_can") or flags.get("has_rs485"):
        hw = iface_txt(fieldbus_ifaces) or "未发现 CAN/RS-485 接口（网络名/固件线索）"
        fw = "固件总线线索：%s" % (ev_txt("fieldbus") or "未发现协议线索，需静态搜索")
        sev = "medium" if fieldbus_ifaces else "low"
        steps = [
            "用 CAN 分析仪/RS-485 转换器接入总线，记录上电、控制与故障场景下的报文/帧。",
            "重放捕获的报文，测试执行器/状态是否响应；再尝试改 ID/数据/CRC/功能码做注入或模糊测试。",
            "检查固件是否做认证、MAC/CRC、源地址过滤、超时与安全回退；测试异常帧/总线占满的 DoS。",
            "若为 Modbus/CANopen/J1939，按协议测试未授权读写寄存器/对象字典与广播指令。",
        ]
        hyps.append(_hyp(
            "fieldbus-inject", "工业总线（CAN/RS-485）：报文重放、注入与 DoS", sev,
            "medium" if fieldbus_ifaces else "low", hw, fw,
            ["物理", "协议", "重放", "模糊测试"], steps,
            "伪造传感器/控制指令、重放合法报文或造成总线拒绝服务，影响物理功能与安全。",
            "能接入总线，有 CAN 分析仪/RS-485 适配器。",
            _evidence(components=[x.get("designator") for x in fieldbus_ifaces[:6]],
                      firmware=ev_list("fieldbus")[:8]), refs))

    # 12) NFC/RFID：读卡、嗅探、克隆与密钥爆破
    rfid_ifaces = iface_of("rfid")
    if rfid_ifaces or ev_list("rfid") or flags.get("has_rfid"):
        hw = iface_txt(rfid_ifaces) or (
            "网络名线索（未识别到具体芯片）" if flags.get("has_rfid") else "未发现 NFC/RFID 芯片（仅固件线索）")
        fw = "固件 RFID/NFC 线索：%s" % (ev_txt("rfid") or "未发现协议线索，需静态搜索")
        sev = "high" if (rfid_ifaces and ev_list("rfid")) else ("medium" if rfid_ifaces else "low")
        steps = [
            "确认频段（13.56MHz / 125kHz）与芯片（%s），用读卡器/逻辑分析仪读取 UID、ATQA/SAK 与认证流程。" % (
                iface_txt(rfid_ifaces) or "RFID"),
            "对 MIFARE Classic 尝试默认密钥（FFFFFFFFFFFF/A0A1A2A3A4A5/D3F7D3F7D3F7）与 nested/darkside 等已知攻击，导出扇区。",
            "嗅探读卡器与卡片交互，记录认证随机数/响应，评估重放、克隆 UID（magic card）或中继攻击。",
            "检查固件是否只校验 UID、是否加密认证、是否绑定设备/计数器；测试复制卡与重放。",
        ]
        hyps.append(_hyp(
            "rfid-clone-replay", "NFC/RFID：读卡、嗅探、克隆与密钥爆破", sev,
            "high" if (rfid_ifaces and ev_list("rfid")) else "medium",
            hw, fw, ["物理", "协议", "嗅探", "爆破", "克隆"], steps,
            "克隆门禁卡/标签、重放认证或读取卡片数据，绕过物理门禁/身份识别。",
            "能接触卡片/读卡器或 RFID 芯片，准备 Proxmark3/PN532/逻辑分析仪。",
            _evidence(components=[x.get("designator") for x in rfid_ifaces[:6]],
                      firmware=ev_list("rfid")[:8]), refs))

    # 13) 蜂窝模块：AT 命令/短信/OTA 攻击面
    cell_ifaces = iface_of("cellular")
    if cell_ifaces or ev_list("cellular"):
        hw = iface_txt(cell_ifaces) or "未发现蜂窝模块（仅固件线索）"
        fw = "固件蜂窝/AT 线索：%s" % (ev_txt("cellular") or "未发现 AT/SIM 线索，需静态搜索")
        sev = "high" if (cell_ifaces and ev_list("cellular")) else ("medium" if cell_ifaces else "low")
        steps = [
            "定位模块的 USB/串口 AT 端口，确认波特率与 AT 命令集；记录开机、注册、拨号、短信流程。",
            "测试应用输入/网络下发内容是否进入 AT 命令拼接（注入 `;`/`\r\n`/转义），检查固件 AT 处理函数。",
            "检查 SMS/OTA/PPP/QMI 接口：短信远程指令、OTA 签名校验、默认 SIM PIN/PUK、运营商配置。",
            "测试 AT 命令越权（读 IMEI/IMSI/短信/文件）、模块重启/断网 DoS，以及降级/回滚 OTA。",
        ]
        hyps.append(_hyp(
            "cellular-at-injection", "蜂窝模块：AT 命令注入、短信/OTA 滥用", sev,
            "high" if (cell_ifaces and ev_list("cellular")) else "medium",
            hw, fw, ["物理", "协议", "注入", "模糊测试"], steps,
            "通过 AT 命令注入或短信/OTA 远程控制设备、窃取数据、绕过认证或造成拒绝服务。",
            "能接触模块 AT 端口或能向设备发送短信/网络请求；已授权测试。",
            _evidence(components=[x.get("designator") for x in cell_ifaces[:6]],
                      firmware=ev_list("cellular")[:8]), refs))

    # 14) GNSS：位置/时间欺骗
    gnss_ifaces = iface_of("gnss")
    if gnss_ifaces or ev_list("gnss") or flags.get("has_gnss"):
        hw = iface_txt(gnss_ifaces) or (
            "网络名线索（未识别到具体芯片）" if flags.get("has_gnss") else "未发现 GNSS 模块（仅固件线索）")
        fw = "固件 GNSS 线索：%s" % (ev_txt("gnss") or "未发现 NMEA/UBX 线索，需静态搜索")
        sev = "medium" if gnss_ifaces else "low"
        steps = [
            "用串口/逻辑分析仪抓取 GNSS 模块输出的 NMEA/UBX 报文，确认波特率与语句类型。",
            "通过串口注入伪造的 GPRMC/GPGGA 或 UBX 配置/位置报文，观察固件是否校验来源/一致性。",
            "用 SDR/GNSS 模拟器或重放录制信号测试位置/时间欺骗，观察地理围栏、防盗、时间校验、日志。",
            "检查固件是否把 GPS 时间用于证书/授权/防回滚；若是，联动时间篡改假设。",
        ]
        hyps.append(_hyp(
            "gnss-spoof", "GNSS：位置/时间欺骗与 NMEA 注入", sev, "medium",
            hw, fw, ["物理", "串口", "协议", "欺骗"], steps,
            "伪造位置或时间，绕过地理围栏/防盗/时间校验，或污染日志与调度。",
            "能接触 GNSS 串口或能进行射频/信号模拟。",
            _evidence(components=[x.get("designator") for x in gnss_ifaces[:6]],
                      firmware=ev_list("gnss")[:8]), refs))

    # 15) 传感器：总线嗅探/伪造读数
    sensor_ifaces = iface_of("sensor")
    if sensor_ifaces or ev_list("sensor") or flags.get("has_sensor"):
        hw = iface_txt(sensor_ifaces) or (
            "网络名线索（未识别到具体芯片）" if flags.get("has_sensor") else "未发现传感器（仅固件线索）")
        fw = "固件传感器线索：%s" % (ev_txt("sensor") or "未发现传感器访问线索，需静态搜索")
        sev = "medium" if sensor_ifaces else "low"
        steps = [
            "定位传感器总线（I2C/SPI）与地址（%s），用逻辑分析仪抓取初始化与周期读取。" % (
                iface_txt(sensor_ifaces) or "传感器"),
            "用 Bus Pirate/外部 MCU/FPGA 模拟传感器或重放合法读数，观察固件是否校验设备 ID/CRC/范围。",
            "测试伪造姿态/振动/温度/磁力读数能否绕过防拆、防盗、休眠唤醒或安全联锁。",
            "阻塞总线/返回异常值，观察固件是否进入安全回退或可被利用的拒绝服务。",
        ]
        hyps.append(_hyp(
            "sensor-spoof", "传感器：总线嗅探、读数伪造与回放", sev, "medium",
            hw, fw, ["物理", "总线嗅探", "重放", "欺骗"], steps,
            "伪造传感器数据，绕过防拆/姿态/环境检测，或制造错误控制/拒绝服务。",
            "能接触传感器总线或传感器焊盘，准备逻辑分析仪/总线工具。",
            _evidence(components=[x.get("designator") for x in sensor_ifaces[:6]],
                      firmware=ev_list("sensor")[:8]), refs))

    # 16) 执行器/继电器：强制动作与安全影响
    actuator_ifaces = iface_of("actuator")
    if actuator_ifaces or ev_list("actuator") or flags.get("has_actuator"):
        hw = iface_txt(actuator_ifaces) or (
            "网络名线索（未识别到具体芯片）" if flags.get("has_actuator") else "未发现继电器/电机驱动（仅固件线索）")
        fw = "固件执行器线索：%s" % (ev_txt("actuator") or "未发现继电器/PWM 线索，需静态搜索")
        sev = "high" if actuator_ifaces else "medium"
        steps = [
            "追踪执行器控制引脚（GPIO/PWM/继电器驱动）与反馈/限位信号（%s）。" % (
                iface_txt(actuator_ifaces) or "执行器"),
            "通过调试口/bootloader/GPIO 注入或 patch 控制逻辑，强制继电器/电机动作，观察安全互锁/急停是否生效。",
            "阻塞/伪造反馈与限位信号，测试固件是否进入安全态，或造成过流/机械损伤。",
            "评估对物理安全的影响（门锁、阀门、电机、加热等），仅在受控环境与授权范围内测试。",
        ]
        hyps.append(_hyp(
            "actuator-force", "执行器/继电器：强制动作、反馈伪造与安全影响", sev, "medium",
            hw, fw, ["物理", "GPIO", "故障注入", "安全测试"], steps,
            "非预期执行器动作、反馈伪造或安全互锁失效，可能造成设备损坏/人身安全风险。",
            "能控制/注入执行器引脚或修改固件控制逻辑；需在安全受控环境测试。",
            _evidence(components=[x.get("designator") for x in actuator_ifaces[:6]],
                      firmware=ev_list("actuator")[:8]), refs))

    # 17) 键盘/按键：PIN 爆破与 GPIO 注入
    keypad_nets = net_match(_KEYPAD_NET_RE)
    keypad_comps = []
    for des, c in sorted(index["comps"].items()):
        blob = _blob(c)
        if any(k in blob for k in ("KEYPAD", "KEY_MATRIX", "BUTTON", "TACT")) and \
                str(des).upper().startswith(("SW", "KEY", "BTN", "J", "CN")):
            keypad_comps.append({"designator": des,
                                 "model": (c.get("comment") or c.get("pattern") or "").strip()})
    if keypad_nets or keypad_comps or flags.get("has_keypad") or (
            ev_list("keypad") and (auth_items or weak_login)):
        hw = "键盘/按键硬件：" + "、".join(
            [x["designator"] for x in keypad_comps[:4]] + keypad_nets[:6])
        fw = "键盘/认证线索：%s" % (ev_txt("keypad") or auth_txt)
        sev = "medium" if (keypad_nets or keypad_comps) else "low"
        steps = [
            "定位矩阵键盘行/列线或按键 GPIO（%s），用逻辑分析仪/万用表确认扫描时序与有效电平。" % (
                "、".join(keypad_nets[:6]) or "按键引脚"),
            "用外部 MCU/GPIO 模拟按键，测试 PIN/口令输入、组合键与恢复出厂键，记录响应与锁定。",
            "若存在失败计数/锁定，联动复位/看门狗假设测试计数是否清零；统计响应时间评估侧信道。",
            "检查固件是否直接信任按键/GPIO 电平、是否有防拆/防暴力破解与最大尝试次数。",
        ]
        hyps.append(_hyp(
            "keypad-bruteforce", "键盘/按键：PIN 爆破、GPIO 注入与锁定绕过", sev, "medium",
            hw, fw, ["物理", "GPIO", "爆破", "侧信道"], steps,
            "暴力破解 PIN/口令、绕过键盘锁定或触发恢复出厂/调试模式。",
            "能接触按键/矩阵线或 GPIO，准备外部 MCU/逻辑分析仪；已授权测试。",
            _evidence(components=[x["designator"] for x in keypad_comps[:6]],
                      nets=keypad_nets[:8],
                      firmware=(ev_list("keypad") + [str(x.get("value") or "") for x in auth_items[:8]])[:8]),
            refs))

    # 18) PMIC/欠压：电压毛刺故障注入
    pmic_ifaces = iface_of("pmic")
    if pmic_ifaces or ev_list("pmic") or flags.get("has_pmic"):
        hw = iface_txt(pmic_ifaces) or (
            "网络名线索（未识别到具体芯片）" if flags.get("has_pmic") else "未发现 PMIC（仅固件线索）")
        fw = "固件电源/欠压线索：%s" % (ev_txt("pmic") or "未发现 PMIC/欠压线索，需静态搜索")
        sev = "high" if (protects and (exposed_debug or flash_exposed or boot_exposed)) else (
            "medium" if pmic_ifaces else "low")
        steps = [
            "定位核心电压/复位/启动引脚测试点（%s），测上电时序与启动电流。" % (
                iface_txt(pmic_ifaces) or "PMIC"),
            "用可编程电源/毛刺注入器在启动、认证、签名校验窗口对 VDD/NRST 注入短毛刺或欠压。",
            "检查固件/芯片是否启用欠压检测（BOR）与复位策略；观察是否跳过校验、读出保护或进入异常状态。",
            "记录成功/失败波形与复位行为；评估对看门狗/安全启动/认证的影响及设备损坏风险。",
        ]
        hyps.append(_hyp(
            "pmic-glitch", "PMIC/欠压：电压毛刺故障注入评估", sev, "medium",
            hw, fw, ["故障注入", "电压毛刺", "示波器"], steps,
            "绕过安全启动/认证/读出保护，或导致设备异常复位/损坏。",
            "能接触电源/复位测试点，有可编程电源/毛刺注入设备与示波器。",
            _evidence(components=[x.get("designator") for x in pmic_ifaces[:6]],
                      firmware=ev_list("pmic")[:8]), refs))

    # 19) 备份域/VBAT：密钥/计数器/防拆状态残留或清除
    backup_nets = net_match(_BACKUP_NET_RE)
    if backup_nets or ev_list("backup") or flags.get("has_backup"):
        hw = "备份域网络：%s" % ("、".join(backup_nets[:8]) or "未发现 VBAT/备份网络")
        fw = "固件备份/防拆线索：%s" % (ev_txt("backup") or "未发现备份域访问线索")
        sev = "medium" if backup_nets else "low"
        steps = [
            "定位 VBAT/备份电池/备份 SRAM 与 RTC 域，测掉电后哪些寄存器/内存保持供电。",
            "测试断电/拔电池/短接 VBAT 对密钥、认证计数、防拆标志、RTC 时间的影响（保留 vs 清零）。",
            "在固件中搜索 vbat/backup/bkp/bbram/rtc/tamper，确认备份寄存器是否存放密钥/计数器/防拆状态。",
            "评估通过清除备份域重置锁定/防拆，或通过保留备份域维持会话/密钥的路径。",
        ]
        hyps.append(_hyp(
            "vbatt-retention", "备份域/VBAT：密钥、计数器与防拆状态残留/清除", sev, "medium",
            hw, fw, ["物理", "掉电测试", "逆向"], steps,
            "重置认证计数/防拆标志/授权状态，或读取残留密钥/会话；也可能破坏防回滚。",
            "能接触备份电池/VBAT 网络或能控制设备断电。",
            _evidence(nets=backup_nets[:8], firmware=ev_list("backup")[:8]), refs))

    # 20) OTP/eFuse/安全启动：熔丝/选项字节绕过
    otp_nets = net_match(_OTP_NET_RE)
    prot_l = [p.lower() for p in protects]
    has_otp_prot = bool(otp_nets) or bool(flags.get("has_otp")) or any(
        ("secure boot" in p or "readout protection" in p or "efuse" in p or
         "option byte" in p or "jtag disable" in p) for p in prot_l)
    if has_otp_prot and (otp_nets or flags.get("has_otp") or flash_exposed or boot_exposed):
        hw = "OTP/熔丝/保护：%s%s" % (
            "、".join(otp_nets[:6]) or "未发现 OTP/EFUSE 网络",
            "；外露存储/启动引脚" if (flash_exposed or boot_exposed) else "")
        fw = "固件保护线索：%s" % (ev_txt("protection") or "未发现")
        sev = "high" if (flash_exposed or boot_exposed or otp_nets) else "medium"
        steps = [
            "确认 OTP/eFuse/选项字节/读出保护等级（RDP/CRP/安全启动熔丝）与对应配置位。",
            "通过调试口/bootloader/下载模式读取熔丝状态，验证读出保护/调试禁用是否真正生效。",
            "评估选项字节/RDP 降级、全片擦除、故障注入（复位/电压毛刺）在保护检查窗口的绕过可能。",
            "若安全启动启用，测试公钥/哈希替换、版本降级与防回滚；检查密钥是否可从固件/OTP 提取。",
        ]
        hyps.append(_hyp(
            "otp-fuse-bypass", "OTP/eFuse/安全启动：熔丝与读出保护绕过", sev,
            "high" if (protects and (flash_exposed or boot_exposed)) else "medium",
            hw, fw, ["调试", "故障注入", "爆破解锁", "逆向"], steps,
            "解除读出保护/安全启动，读取固件与密钥；或降级/刷入未签名固件。",
            "能接触调试口/启动引脚/Flash 总线，或能通过下载模式访问保护配置。",
            _evidence(nets=otp_nets[:8], firmware=(ev_list("protection") + ev_list("boot"))[:8]), refs))

    for h in hyps:
        evd = h.get("evidence") or {}
        has_hw = bool(evd.get("components") or evd.get("nets") or evd.get("pins"))
        has_fw = bool(evd.get("firmware"))
        h["pairing"] = ("both" if (has_hw and has_fw) else
                        "hardware" if has_hw else
                        "firmware" if has_fw else "none")
    # 软硬两侧都有证据的假设优先；其次严重度、看门狗专项、ID
    hyps.sort(key=lambda h: (_SEV_ORDER.get(h["severity"], 9),
                             _PAIRING_ORDER.get(h.get("pairing"), 9),
                             0 if h["id"].startswith("wd-") else 1, h["id"]))
    hyps = hyps[:MAX_HYPOTHESES]

    summary = {"total": len(hyps), "high": 0, "medium": 0, "low": 0, "info": 0,
               "watchdog_state": wd["state"]}
    for h in hyps:
        s = h.get("severity") or "info"
        summary[s] = summary.get(s, 0) + 1

    mapping = []
    if wd["present"] or wd["fw_present"]:
        mapping.append({
            "severity": wd["mapping_severity"],
            "hardware": wd["hardware_summary"], "firmware": wd["firmware_summary"],
            "conclusion": wd["conclusion"], "rule": "map-watchdog",
        })
    if rtc_ics:
        mapping.append({
            "severity": "medium" if time_items else "low",
            "hardware": "板上 RTC：%s" % "、".join("%s %s" % (x["designator"], x["model"]) for x in rtc_ics[:4]),
            "firmware": "时间线索：%s" % ("、".join(str(x.get("value") or "") for x in time_items[:4]) or "未发现"),
            "conclusion": "固件可能使用 RTC 做证书/授权/防回滚判断，可尝试改时间", "rule": "map-rtc",
        })
    if tamper_nets or tamper_comps or tamper_items:
        mapping.append({
            "severity": "medium",
            "hardware": "防拆器件/网络：%s" % ("、".join(
                [x["designator"] for x in tamper_comps[:4]] + tamper_nets[:4]) or "仅固件线索"),
            "firmware": "防拆/擦除线索：%s" % (
                "、".join(str(x.get("value") or "") for x in tamper_items[:4]) or "未发现"),
            "conclusion": "可尝试旁路防拆开关，阻止密钥清零/锁定", "rule": "map-tamper",
        })
    if keypad_nets or keypad_comps:
        mapping.append({
            "severity": "medium",
            "hardware": "键盘/按键：%s" % ("、".join(
                [x["designator"] for x in keypad_comps[:4]] + keypad_nets[:6]) or "按键"),
            "firmware": "键盘/认证线索：%s" % (ev_txt("keypad") or auth_txt),
            "conclusion": "可模拟按键/GPIO 注入，评估 PIN 爆破与锁定绕过", "rule": "map-keypad",
        })
    if backup_nets or ev_list("backup"):
        mapping.append({
            "severity": "medium" if backup_nets else "low",
            "hardware": "备份域网络：%s" % ("、".join(backup_nets[:6]) or "未发现"),
            "firmware": "固件备份/防拆线索：%s" % (ev_txt("backup") or "未发现"),
            "conclusion": "测试掉电/拔电池对密钥、计数与防拆状态的影响", "rule": "map-backup",
        })
    if otp_nets:
        mapping.append({
            "severity": "medium",
            "hardware": "OTP/熔丝网络：%s" % "、".join(otp_nets[:6]),
            "firmware": "固件保护线索：%s" % (ev_txt("protection") or "未发现"),
            "conclusion": "评估读出保护/安全启动熔丝是否真正生效与可绕过性", "rule": "map-otp",
        })

    next_steps = []
    if wd["present"]:
        next_steps.append(
            "用示波器/逻辑分析仪测 %s 的 WDI 波形与复位输出，确认喂狗周期/超时%s；"
            "若 WDI 外露（%s），尝试外部喂狗保持目标存活。" % (
                "、".join(n["net"] for n in wd["nets"][:3]) or "看门狗网络",
                "（线索：%s）" % "、".join(wd["timeout_hints"][:3]) if wd["timeout_hints"] else "",
                "、".join(wd["exposed_nets"][:4]) or "需查测试点/引脚"))
    if wd["fw_present"]:
        next_steps.append(
            "在固件/解包目录搜索 %s，定位看门狗初始化/喂狗函数；在副本上 patch 或用调试器跳过，"
            "验证暂停超过超时不再复位。" % (
                "、".join(str(x.get("value") or "") for x in wd["fw_clues"][:4]) or "wdt/watchdog"))
    if wd["present"] and not wd["fw_present"] and scanned:
        next_steps.append(
            "硬件有看门狗但固件未见线索：重点检查定时器中断/GPIO 翻转等隐藏喂狗逻辑，"
            "或确认看门狗 EN/WDI 是否被固定电平禁用。")
    if not wd["present"] and wd["fw_present"]:
        next_steps.append(
            "无外部看门狗，固件线索指向内部/软件看门狗：定位 IWDG/WWDG/watchdogd 初始化与喂狗，"
            "评估 patch 后的调试/爆破窗口。")
    if (auth_items or weak_login) and (wd["present"] or exposed_debug or boot_exposed):
        next_steps.append(
            "若认证存在失败计数，测试复位/看门狗超时是否清除计数（确认计数器在 RAM 还是 EEPROM/Flash），"
            "评估自动复位+重试的爆破窗口。")
    if boot_exposed:
        next_steps.append(
            "按数据手册改变启动引脚电平并复位，确认是否进入 ROM/USB/UART 下载模式；"
            "若进入，测试读取/擦除/写入与读出保护。")
    if storage_exposed:
        next_steps.append(
            "用 flashrom/编程器离线读取 Flash，比对并测试回写、降级与安全启动/签名校验。")
    if rfid_ifaces or ev_list("rfid"):
        next_steps.append(
            "用 NFC/RFID 读卡器/逻辑分析仪读取 UID 与认证交互，测试默认密钥、重放与克隆。")
    if fieldbus_ifaces or ev_list("fieldbus"):
        next_steps.append(
            "用 CAN/RS-485 分析仪监听并重放/注入报文，检查固件是否做认证、过滤与安全回退。")

    notes = [
        "硬件威胁假设均为静态推断：器件型号、网络名和固件字符串只提供线索，"
        "需用示波器/逻辑分析仪/调试器实测确认。",
        "攻击/爆破/故障注入步骤仅用于已授权的设备安全评估；可能触发防拆擦除、锁定或设备损坏。",
        "参考方法论：OWASP FSTM、EMBA、CHIPSEC、fwanalyzer、PentestHardware。",
    ]

    return {
        "watchdog": wd,
        "hypotheses": hyps,
        "summary": summary,
        "mapping": mapping,
        "next_steps": next_steps[:8],
        "notes": notes,
    }
