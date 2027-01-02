"""Reusable schematic netlist connectivity graph and physical-consequence tracer.

Decouples board-level netlist traversal from ``hwaudit.py`` so that:
  1. ``svd_dtb.py`` and ``pipeline.py`` can bind MCU pins (e.g. ``PB3``, ``PA9``,
     ``P0.13``, ``GPIO0_B5``) to schematic nets even when no DTS or SVD exists.
  2. ``debug_guards.py`` can trace the physical consequence of writing a GPIO
     or control register through up to 3 passive/level-shifter hops (series
     resistors, 0-ohm jumpers, ferrite beads, level shifters, analog switches)
     to target connectors, test points, or critical IC pins (reset, power
     enable, boot strap, Flash WP/CS, Secure Element reset/CS).
"""

from __future__ import annotations

import re
from collections import deque

from .hardware import _FLASH_HINTS, _MCU_HINTS, _is_som_b2b_comp
from .safe_text import safe_text

MAX_BFS_HOPS = 3
MAX_BFS_VISITED = 64
MAX_CONSEQUENCES = 16

_GND_TOKENS = frozenset({"GND", "AGND", "DGND", "PGND", "SGND", "VSS", "VSSA", "VSSD", "0V", "EARTH"})
_POWER_TOKENS = frozenset({
    "VCC", "VDD", "VBAT", "VIN", "VBUS", "VUSB", "VREF", "VDDIO", "AVDD", "DVDD",
    "VDDCORE", "VDDD", "VDDA", "VDD33", "VDD18", "VDDQ", "VCAP", "VPP", "VTT",
    "P3V3", "P5V", "3V3", "5V", "1V8", "2V5", "3V0", "1V2", "12V", "24V", "VSYS",
})
_NON_CONN_PREFIX = frozenset({
    "U", "IC", "N", "MCU", "CPU", "SOC", "DSP", "FPGA", "CPLD",
    "Q", "VT", "MOS", "D", "ZD", "TVS", "ESD", "LED",
    "R", "RN", "RP", "VR", "RES", "C", "EC", "CP", "TC", "CAP",
    "L", "FB", "FL", "IND", "BEAD", "Y", "X", "XTAL", "OSC",
    "M", "MH", "FID", "F", "FU", "T", "TR", "K", "RLY",
})
_RE_RES_VAL = re.compile(r"^\s*\d+(?:\.\d+)?\s*(?:[RrKkMmΩ]\d*|OHM[S]?)\s*$", re.I)
_RE_LEVEL_SHIFTER = re.compile(
    r"(UM320[48]|TXS010[248]|TXB010[468]|PCA9306|LSF010[1248]|RS010[248]|74AVC|74LVC\d+T|SN74)", re.I
)
_RE_NON_EXT_CONN = re.compile(
    r"(ANT[-_]?MHF|IPEX|U\.FL|CR1220|CR2032|CON[_-]?BATTERY|BATTERY[-_ ]?\d+MM)", re.I
)

# Target IC role classification for physical write-consequence explanations.
_RE_SECURE_ELEMENT = re.compile(
    r"(ATECC\d*|ATSHA\d*|SE05\d|STSAFE|OPTIGA|SLB96\d+|TPM\d*|Z32H|ESAM|SECURE[_ -]?ELEM|CRYPTO)", re.I
)
_RE_PMIC_PWR = re.compile(
    r"(PMIC|RK80\d|RK81\d|AXP\d+|TPS6\d+|TPS5\d+|MP\d{4}|SY8\d+|RT9\d+|AMS1117|LM1117|LDO|BUCK|BOOST|REGULATOR|POWER)", re.I
)
_RE_SWITCH_FET = re.compile(r"^(?:Q|VT|MOS|SW|S)\d*$", re.I)

# Pin-level critical semantic patterns.
_PIN_CRITICAL_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("reset", "复位引脚（写入可能触发芯片或协处理器复位）", re.compile(
        r"^(?:N?RST|N?RESET|XRES|SYSRST|SYS_RESET|POR|NRS|MR|SRST|RST_N|RESET_N)\d*$", re.I)),
    ("power_enable", "电源使能/关断引脚（写入可能断电或切换电源域）", re.compile(
        r"^(?:EN|PWR_?EN|POWER_?EN|SHDN|SHUTDOWN|RUN|ON_?OFF|VREG_?EN|LDO_?EN|BUCK_?EN|PG|PWRON)\d*$", re.I)),
    ("boot_strap", "启动模式/Boot Strap 引脚（写入可能改变启动配置）", re.compile(
        r"^(?:BOOT\d*|BOOTSEL|STRAP\d*|MD\d+|BMODE\d*)$", re.I)),
    ("chip_select", "片选/写保护引脚（写入可能触发外部 Flash 或安全器件访问）", re.compile(
        r"^(?:N?CS\d*|N?CE\d*|N?SS\d*|WP|N?WP|HOLD|N?HOLD)$", re.I)),
    ("debug_ctrl", "调试/使能控制引脚（写入可能开关调试口或测试态）", re.compile(
        r"^(?:SWDIO|SWCLK|SWD|JTAG|TMS|TCK|TDI|TDO|TRST|DBG_?EN|DEBUG_?EN)$", re.I)),
]

# Net-level critical semantic patterns (fallback when target IC pin is unnamed).
_NET_CRITICAL_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("reset", "复位控制网络（写入可能复位目标器件或安全芯片）", re.compile(
        r"(?:^|[_\-\s])(N?RST|N?RESET|XRES|SRST|SE_RST|MCU_RST|SYS_RST)(?:[_\-\s0-9]|$)", re.I)),
    ("power_enable", "电源控制网络（写入可能关断或切换供电）", re.compile(
        r"(?:^|[_\-\s])(PWR_?EN|POWER_?EN|VDD_?EN|VCC_?EN|VBUS_?EN|PMIC_?EN|SHUTDOWN|SHDN)(?:[_\-\s0-9]|$)", re.I)),
    ("secure_element", "安全芯片控制网络（写入可能复位或选通安全器件）", re.compile(
        r"(?:^|[_\-\s])(SE_?[A-Z0-9]*|SEC(?:URE)?_?(?:RST|CS|EN|WAKE)|TPM_?(?:RST|CS)|ATECC|OPTIGA)(?:[_\-\s0-9]|$)", re.I)),
    ("boot_strap", "启动模式网络（写入可能改变启动/下载模式）", re.compile(
        r"(?:^|[_\-\s])(BOOT\d*|BOOTSEL|RECOVERY|DFU_?EN|DOWNLOAD)(?:[_\-\s0-9]|$)", re.I)),
    ("debug_ctrl", "调试使能/外部调试网络（写入可能改变板级调试状态或外部接口电平）", re.compile(
        r"(?:^|[_\-\s])(DEBUG_?EN|DBG_?EN|SWD|JTAG|UART\d*_(?:TX|RX)|CONSOLE)(?:[_\-\s0-9]|$)", re.I)),
    ("chip_select", "外设片选/写保护网络（写入可能影响外部存储或从器件）", re.compile(
        r"(?:^|[_\-\s])(FLASH_?(?:CS|WP|RST)|SPI\d*_?CS\d*|CS_?N|WP_?N)(?:[_\-\s0-9]|$)", re.I)),
]

# MCU pin name -> (peripheral, bit) matchers.
_RE_STM_PIN = re.compile(r"\bP([A-K])(\d{1,2})\b", re.I)
_RE_NRF_PIN = re.compile(r"\bP([01])\.(\d{1,2})\b", re.I)
_RE_RK_PIN = re.compile(r"\bGPIO(\d)_([A-D])(\d)\b", re.I)
_RE_GENERIC_GPIO_PIN = re.compile(r"\bGPIO(\d+)_?(\d{1,2})\b", re.I)
_RE_PERIPH_NET_TAG = re.compile(
    r"(?:^|[^A-Z0-9])(UART|USART|LPUART|SPI|QSPI|I2C|TWI|CAN|PWM|ADC|DAC|TIM|USB|SDMMC|ETH|GMAC)(\d+)(?:[^0-9]|$)",
    re.I,
)


def _tokens(name: str) -> list[str]:
    return [t for t in re.split(r"[^A-Za-z0-9]+", str(name or "").upper()) if t]


def _norm_pin(name: str) -> str:
    s = str(name or "").strip().upper().replace(" ", "")
    s = re.sub(r"[#]+$", "", s)
    return s


def _prefix(des: str) -> str:
    m = re.match(r"^([A-Za-z]+)", str(des or ""))
    return m.group(1).upper() if m else ""


def _blob(c: dict | None) -> str:
    return f"{(c or {}).get('comment') or ''} {(c or {}).get('pattern') or ''}".upper()


def is_gnd_name(name: str) -> bool:
    return any(t in _GND_TOKENS for t in _tokens(name))


def is_power_name(name: str) -> bool:
    up = str(name or "").upper().strip()
    if not up or is_gnd_name(up):
        return False
    if any(t in _POWER_TOKENS for t in _tokens(up)):
        return True
    return up.startswith(("+3", "+5", "+1", "+12", "+24"))


def _net_names(net: dict | None) -> list[str]:
    if not isinstance(net, dict):
        return []
    out = []
    nm = str(net.get("name") or "").strip()
    if nm:
        out.append(nm)
    for a in (net.get("aliases") or ()):
        sa = str(a or "").strip()
        if sa and sa not in out:
            out.append(sa)
    return out


def _net_is_gnd(net: dict | None) -> bool:
    return bool(net) and any(is_gnd_name(n) for n in _net_names(net))


def _net_is_power(net: dict | None) -> bool:
    if not net or _net_is_gnd(net):
        return False
    if net.get("power"):
        return True
    return any(is_power_name(n) for n in _net_names(net))


def is_resistor(c: dict | None) -> bool:
    p = _prefix((c or {}).get("designator") or "")
    if p in ("R", "RN", "RP", "VR", "RES", "RESISTOR"):
        return True
    val = str((c or {}).get("comment") or "").strip()
    return bool(val and _RE_RES_VAL.match(val))


def is_ferrite(c: dict | None) -> bool:
    p = _prefix((c or {}).get("designator") or "")
    b = _blob(c)
    return p in ("FB", "FL", "BEAD", "IND", "L") or "FERRITE" in b or "BEAD" in b or "磁珠" in b


def is_ic(c: dict | None) -> bool:
    p = _prefix((c or {}).get("designator") or "")
    if p in ("U", "IC", "N", "MCU", "CPU", "SOC", "DSP", "FPGA", "CPLD"):
        return True
    b = _blob(c)
    return any(h in b for h in _MCU_HINTS) or "FLASH" in b or any(h in b for h in _FLASH_HINTS)


def is_mcu(c: dict | None) -> bool:
    b = _blob(c)
    return any(h in b for h in _MCU_HINTS) or "MCU" in b or "SOC" in b


def is_level_shifter(c: dict | None) -> bool:
    return is_ic(c) and bool(_RE_LEVEL_SHIFTER.search(_blob(c)))


def is_connector(c: dict | None) -> bool:
    if not c or _is_som_b2b_comp(c):
        return False
    p = _prefix(c.get("designator") or "")
    if p in _NON_CONN_PREFIX:
        return False
    b = _blob(c)
    if _RE_NON_EXT_CONN.search(b):
        return False
    if p in ("J", "CN", "CON", "P", "H", "XS", "JP", "CONN", "HEADER", "SOCKET", "PLUG", "JK", "USB", "FPC"):
        return True
    return any(k in b for k in ("HEADER", "CONN", "HDR", "RJ45", "JACK", "TERMINAL", "SOCKET", "PLUG", "排针", "连接器"))


def is_testpoint(c: dict | None) -> bool:
    p = _prefix((c or {}).get("designator") or "")
    b = _blob(c)
    return p in ("TP", "TEST", "TST") or "TESTPOINT" in b or "TEST POINT" in b or "测试点" in b


def classify_ic_role(c: dict | None) -> str:
    b = _blob(c)
    des = str((c or {}).get("designator") or "")
    if _RE_SECURE_ELEMENT.search(b):
        return "secure_element"
    if _RE_PMIC_PWR.search(b):
        return "pmic_power"
    if any(h in b for h in _FLASH_HINTS) or "FLASH" in b or "EEPROM" in b:
        return "flash_memory"
    if is_mcu(c):
        return "mcu_soc"
    if is_connector(c):
        return "connector"
    if is_testpoint(c):
        return "testpoint"
    if _RE_SWITCH_FET.match(des):
        return "switch_fet"
    if is_ic(c):
        return "ic"
    return "component"


def parse_gpio_pin_token(text: str) -> tuple[str, int] | None:
    """Parse common MCU GPIO pin labels into ``(PERIPHERAL, bit_index)``."""
    s = str(text or "").strip().upper()
    if not s:
        return None
    m = _RE_STM_PIN.search(s)
    if m:
        bit = int(m.group(2))
        if 0 <= bit <= 15:
            return f"GPIO{m.group(1).upper()}", bit
    m = _RE_NRF_PIN.search(s)
    if m:
        bit = int(m.group(2))
        if 0 <= bit <= 31:
            return f"P{m.group(1)}", bit
    m = _RE_RK_PIN.search(s)
    if m:
        bank = int(m.group(1))
        grp = ord(m.group(2).upper()) - ord("A")
        idx = int(m.group(3))
        if 0 <= idx <= 7:
            return f"GPIO{bank}", grp * 8 + idx
    m = _RE_GENERIC_GPIO_PIN.search(s)
    if m:
        bit = int(m.group(2))
        if 0 <= bit <= 31:
            return f"GPIO{m.group(1)}", bit
    return None


def _classify_pin_semantic(pin_name: str) -> tuple[str, str] | None:
    norm = _norm_pin(pin_name)
    if not norm:
        return None
    for kind, desc, pat in _PIN_CRITICAL_PATTERNS:
        if pat.match(norm):
            return kind, desc
    return None


def _classify_net_semantic(net_name: str) -> tuple[str, str] | None:
    nm = str(net_name or "").strip()
    if not nm:
        return None
    for kind, desc, pat in _NET_CRITICAL_PATTERNS:
        if pat.search(nm):
            return kind, desc
    return None


class BoardConnectivityIndex:
    """Bounded schematic netlist graph supporting multi-hop physical tracing."""

    def __init__(self, model: dict | None):
        self.model = model if isinstance(model, dict) else {}
        self.comps: dict[str, dict] = {}
        self.nets: list[dict] = []
        self.net_by_id: dict[int, dict] = {}
        self.net_by_name: dict[str, list[dict]] = {}
        self.net_pins: dict[int, list[dict]] = {}
        self.comp_nets: dict[str, list[dict]] = {}
        self.net_hops: dict[int, list[tuple[dict, dict, str]]] = {}
        # Pin / peripheral indices built directly from schematic (no DTS/SVD required).
        self.gpio_pin_nets: dict[tuple[str, int], list[tuple[dict, dict]]] = {}
        self.periph_nets: dict[str, list[dict]] = {}
        self._build()

    @property
    def available(self) -> bool:
        return bool(self.nets)

    def _build(self):
        model = self.model
        for c in (model.get("components") or ()):
            if not isinstance(c, dict):
                continue
            des = safe_text(c.get("designator"), 64, strip=True)
            if not des:
                continue
            cur = self.comps.get(des)
            if cur is None:
                self.comps[des] = {
                    "designator": des,
                    "comment": safe_text(c.get("comment"), 160, strip=True),
                    "pattern": safe_text(c.get("pattern"), 160, strip=True),
                    "sheet": safe_text(c.get("sheet"), 120, strip=True),
                }
            else:
                if not cur["comment"] and c.get("comment"):
                    cur["comment"] = safe_text(c.get("comment"), 160, strip=True)
                if not cur["pattern"] and c.get("pattern"):
                    cur["pattern"] = safe_text(c.get("pattern"), 160, strip=True)

        nl = model.get("sch_netlist") if isinstance(model.get("sch_netlist"), dict) else {}
        raw_nets = [n for n in (nl.get("nets") or []) if isinstance(n, dict)]
        if not raw_nets:
            raw_nets = [n for n in (model.get("nets") or []) if isinstance(n, dict)]
        if not raw_nets and model.get("kind") == "pinout":
            for c in (model.get("components") or ()):
                if not isinstance(c, dict):
                    continue
                p0 = (c.get("pins") or [{}])[0]
                nm = safe_text(p0.get("name") or c.get("comment"), 128, strip=True)
                if nm:
                    raw_nets.append({
                        "name": nm,
                        "pins": [{
                            "designator": safe_text(c.get("designator"), 64, strip=True),
                            "pin": safe_text(p0.get("number"), 32, strip=True),
                            "name": nm,
                        }],
                    })

        self.nets = raw_nets
        for net in self.nets:
            nid = id(net)
            self.net_by_id[nid] = net
            for nm in _net_names(net):
                self.net_by_name.setdefault(nm.upper(), []).append(net)
            pins = [p for p in (net.get("pins") or []) if isinstance(p, dict)]
            self.net_pins[nid] = pins
            for p in pins:
                des = safe_text(p.get("designator"), 64, strip=True)
                if not des:
                    continue
                pn = safe_text(p.get("pin"), 32, strip=True)
                pnm = safe_text(p.get("name"), 128, strip=True)
                self.comp_nets.setdefault(des, []).append({"pin": pn, "name": pnm, "net": net})
                # Index MCU GPIO pins by pin name and net name.
                parsed = parse_gpio_pin_token(pnm)
                if parsed:
                    self.gpio_pin_nets.setdefault(parsed, []).append((net, p))
                    self._add_periph_net(parsed[0], net)
            for nm in _net_names(net):
                parsed_n = parse_gpio_pin_token(nm)
                if parsed_n:
                    self.gpio_pin_nets.setdefault(parsed_n, []).append((net, {"designator": "", "pin": "", "name": nm}))
                    self._add_periph_net(parsed_n[0], net)
                for m in _RE_PERIPH_NET_TAG.finditer(nm.upper()):
                    kind_u, idx_u = m.group(1).upper(), m.group(2)
                    if kind_u in ("UART", "USART", "LPUART"):
                        self._add_periph_net(f"UART{idx_u}", net)
                        self._add_periph_net(f"USART{idx_u}", net)
                    else:
                        self._add_periph_net(f"{kind_u}{idx_u}", net)

        # Build series passive + level-shifter bridge adjacency for bounded multi-hop BFS.
        for des, items in self.comp_nets.items():
            c = self.comps.get(des) or {"designator": des, "comment": "", "pattern": ""}
            distinct = []
            seen_n = set()
            for it in items:
                n = it["net"]
                if n is None or id(n) in seen_n or _net_is_gnd(n) or _net_is_power(n):
                    continue
                seen_n.add(id(n))
                distinct.append(n)
            if (is_resistor(c) or is_ferrite(c)) and len(distinct) == 2 and len(items) == 2:
                a, b = distinct
                kind = "resistor" if is_resistor(c) else "ferrite"
                self.net_hops.setdefault(id(a), []).append((b, c, kind))
                self.net_hops.setdefault(id(b), []).append((a, c, kind))
            elif is_level_shifter(c) and 2 <= len(distinct) <= 20:
                by_chan: dict[str, list[dict]] = {}
                for it in items:
                    n = it["net"]
                    if n is None or _net_is_gnd(n) or _net_is_power(n):
                        continue
                    m = re.match(r"^[ABIO_]*?(\d+)[ABIO_]*$", _norm_pin(it["name"]))
                    if m:
                        by_chan.setdefault(m.group(1), []).append(n)
                for ch_nets in by_chan.values():
                    if len(ch_nets) == 2 and id(ch_nets[0]) != id(ch_nets[1]):
                        self.net_hops.setdefault(id(ch_nets[0]), []).append((ch_nets[1], c, "level_shifter"))
                        self.net_hops.setdefault(id(ch_nets[1]), []).append((ch_nets[0], c, "level_shifter"))

    def _add_periph_net(self, periph: str, net: dict):
        key = str(periph or "").strip().upper()
        if not key:
            return
        bucket = self.periph_nets.setdefault(key, [])
        if all(id(existing) != id(net) for existing in bucket):
            bucket.append(net)

    def _format_net_desc(self, net: dict) -> str:
        nm = safe_text(net.get("name"), 128, strip=True)
        pins = self.net_pins.get(id(net)) or []
        conns = []
        for pp in pins:
            des = safe_text(pp.get("designator"), 32, strip=True)
            pin = safe_text(pp.get("pin"), 24, strip=True)
            if des and des.upper().startswith(("J", "P", "CN", "CON", "TP", "U")):
                tag = f"{des}.{pin}" if pin else des
                if tag not in conns:
                    conns.append(tag)
        return f"{nm} ({', '.join(conns[:2])})" if conns else nm

    def board_pins_map(self, known_peripherals: list[str] | None = None) -> dict[str, list[str]]:
        """Return ``{PERIPHERAL: ['NET (J1.3, U1.30)', ...]}`` from schematic alone."""
        out: dict[str, list[str]] = {}
        wanted = {str(p).strip().upper() for p in (known_peripherals or ()) if str(p).strip()}
        for periph, nets in self.periph_nets.items():
            if wanted and periph not in wanted:
                continue
            rows = []
            for net in nets:
                desc = self._format_net_desc(net)
                if desc and desc not in rows:
                    rows.append(desc)
                if len(rows) >= 8:
                    break
            if rows:
                out[periph] = rows
        return out

    def nets_for_peripheral(self, peripheral: str, bits: list[int] | None = None) -> list[tuple[dict, str]]:
        """Return ``[(net, origin_pin_label)]`` matching a peripheral and optional GPIO bits."""
        pkey = str(peripheral or "").strip().upper()
        if not pkey:
            return []
        found: list[tuple[dict, str]] = []
        seen_ids: set[int] = set()
        if bits:
            for b in bits:
                for net, pin in self.gpio_pin_nets.get((pkey, int(b)), ()):
                    if id(net) not in seen_ids:
                        seen_ids.add(id(net))
                        des = pin.get("designator") or ""
                        pnm = pin.get("name") or f"{pkey}.{b}"
                        origin = f"{des}.{pnm}" if des else pnm
                        found.append((net, origin))
        if not found:
            for net in self.periph_nets.get(pkey, ()):
                if id(net) not in seen_ids:
                    seen_ids.add(id(net))
                    found.append((net, pkey))
        return found[:8]

    def trace_net(self, start_net: dict, *, origin_label: str = "",
                  max_hops: int = MAX_BFS_HOPS) -> list[dict]:
        """Run bounded <=3-hop BFS from ``start_net`` to discover physical targets."""
        if not isinstance(start_net, dict):
            return []
        hops_limit = max(0, min(int(max_hops), MAX_BFS_HOPS))
        start_name = safe_text(start_net.get("name"), 128, strip=True)
        init_path = [p for p in (origin_label, start_name) if p]
        queue: deque[tuple[dict, int, list[str]]] = deque([(start_net, 0, init_path)])
        visited: set[int] = {id(start_net)}
        consequences: list[dict] = []
        seen_keys: set[tuple[str, str, str]] = set()

        while queue and len(visited) <= MAX_BFS_VISITED and len(consequences) < MAX_CONSEQUENCES:
            cur_net, depth, path = queue.popleft()
            cur_name = safe_text(cur_net.get("name"), 128, strip=True)
            net_sem = _classify_net_semantic(cur_name)

            # Inspect every pin attached to this net.
            for pin in (self.net_pins.get(id(cur_net)) or ()):
                des = safe_text(pin.get("designator"), 64, strip=True)
                pnum = safe_text(pin.get("pin"), 32, strip=True)
                pnm = safe_text(pin.get("name"), 96, strip=True)
                if not des:
                    continue
                comp = self.comps.get(des) or {"designator": des, "comment": "", "pattern": ""}
                role = classify_ic_role(comp)
                if is_resistor(comp) or is_ferrite(comp):
                    continue
                # Skip the starting MCU pin itself when it's just the source GPIO.
                if origin_label and origin_label.startswith(des + ".") and depth == 0:
                    continue
                pin_sem = _classify_pin_semantic(pnm)
                is_ext = role in ("connector", "testpoint")
                is_critical_ic = role in ("secure_element", "pmic_power", "flash_memory")
                if not (pin_sem or is_ext or is_critical_ic or net_sem):
                    continue
                target_tag = f"{des}.{pnum}" + (f"({pnm})" if pnm else "")
                if comp.get("comment"):
                    target_tag = f"{target_tag}[{comp['comment'][:40]}]"
                sem_kind = (
                    (pin_sem[0] if pin_sem else "")
                    or (role if is_critical_ic else "")
                    or (net_sem[0] if net_sem else "")
                    or role
                )
                sem_desc = (
                    (pin_sem[1] if pin_sem else "")
                    or (net_sem[1] if net_sem else "")
                    or f"信号到达 {role} 端点 {target_tag}"
                )
                risk = "high" if (
                    sem_kind in ("reset", "power_enable", "secure_element", "boot_strap")
                    or role in ("secure_element", "pmic_power")
                ) else "medium"
                key = (des, pnum, sem_kind)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                full_path = path + [target_tag]
                consequences.append({
                    "kind": sem_kind,
                    "risk": risk,
                    "hops": depth,
                    "net": cur_name,
                    "target_designator": des,
                    "target_pin": pnum,
                    "target_pin_name": pnm,
                    "target_comment": comp.get("comment") or "",
                    "target_role": role,
                    "trace": full_path,
                    "trace_text": " -> ".join(full_path),
                    "reason": sem_desc,
                })

            # If the net name itself carries critical semantics even with no external IC parsed.
            if net_sem and not any(c["net"] == cur_name for c in consequences):
                key = ("NET", cur_name, net_sem[0])
                if key not in seen_keys:
                    seen_keys.add(key)
                    consequences.append({
                        "kind": net_sem[0],
                        "risk": "high" if net_sem[0] in ("reset", "power_enable", "secure_element", "boot_strap") else "medium",
                        "hops": depth,
                        "net": cur_name,
                        "target_designator": "",
                        "target_pin": "",
                        "target_pin_name": "",
                        "target_comment": "",
                        "target_role": "net",
                        "trace": list(path),
                        "trace_text": " -> ".join(path),
                        "reason": net_sem[1],
                    })

            if depth >= hops_limit:
                continue
            for other_net, via_comp, via_kind in (self.net_hops.get(id(cur_net)) or ()):
                oid = id(other_net)
                if oid in visited:
                    continue
                visited.add(oid)
                vdes = safe_text(via_comp.get("designator"), 32, strip=True)
                oname = safe_text(other_net.get("name"), 128, strip=True)
                step = f"{vdes}({via_kind})" if vdes else via_kind
                queue.append((other_net, depth + 1, path + [step, oname]))

        _role_rank = {
            "secure_element": 0,
            "pmic_power": 1,
            "flash_memory": 2,
            "mcu_soc": 3,
            "ic": 4,
            "connector": 5,
            "testpoint": 6,
            "net": 7,
        }
        consequences.sort(key=lambda c: (
            0 if c["risk"] == "high" else 1,
            _role_rank.get(c["target_role"], 8),
            c["hops"],
            c["trace_text"],
        ))
        return consequences[:MAX_CONSEQUENCES]

    def trace_peripheral_write(self, peripheral: str, *, bits: list[int] | None = None,
                               max_hops: int = MAX_BFS_HOPS) -> list[dict]:
        """Trace physical board consequences for a write to ``peripheral`` (and optional GPIO bits)."""
        results: list[dict] = []
        seen: set[str] = set()
        for net, origin in self.nets_for_peripheral(peripheral, bits=bits):
            for item in self.trace_net(net, origin_label=origin, max_hops=max_hops):
                sig = item["trace_text"]
                if sig in seen:
                    continue
                seen.add(sig)
                results.append(item)
                if len(results) >= MAX_CONSEQUENCES:
                    return results
        return results


def build_connectivity_index(model: dict | None) -> BoardConnectivityIndex:
    return BoardConnectivityIndex(model)
