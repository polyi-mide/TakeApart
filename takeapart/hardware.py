"""离线硬件文件分析：Altium Designer .SchDoc / .PcbDoc。

只用项目内 vendored olefile 读取 OLE 复合文档，二进制记录布局参考
Altium 公开格式与社区逆向资料自行实现；不依赖 Altium、KiCad 或任何外部程序。
"""

import csv
import contextvars
import io
import math
import os
import re
import struct
import threading
import zlib
from pathlib import Path

from ._vendor.olefile import OleFileIO
from . import chipdb
from . import lifecycle

MIL_MM = 0.0254
BMIL_MM = MIL_MM / 10000.0
SCH_UNIT_MM = 0.254
# Altium OLE streams are parsed in the main process, so keep their materialized
# buffers below the point where record dictionaries could multiply into a
# system-wide memory spike. Larger boards should be split or opened as KiCad/PDF
# exports for this build.
MAX_OLE_STREAM_BYTES = 128 * 1024 * 1024
MAX_OLE_TOTAL_BYTES = 256 * 1024 * 1024
MAX_OLE_STREAMS = 128
MAX_PROJECT_TEXT_BYTES = 16 * 1024 * 1024
MAX_PROJECT_DOCUMENTS = 64
MAX_PROJECT_DOCUMENT_BYTES = 512 * 1024 * 1024
MAX_PROJECT_TOTAL_DOCUMENT_BYTES = 768 * 1024 * 1024


class _OleReadBudget:
    """Per-document byte and stream budget for untrusted OLE containers."""
    def __init__(self, total=MAX_OLE_TOTAL_BYTES, streams=MAX_OLE_STREAMS):
        self.total = int(total)
        self.streams = int(streams)
        self.used = 0
        self.count = 0

    def reserve(self, size):
        size = max(0, int(size))
        if self.count >= self.streams:
            raise RuntimeError("OLE 流数量超过安全上限")
        if self.used + size > self.total:
            raise RuntimeError(
                "OLE 文档累计读取量超过 %d MiB 安全上限" % (self.total // (1024 * 1024)))
        self.count += 1
        self.used += size

    def refund(self, size):
        self.used = max(0, self.used - max(0, int(size)))


_OLE_BUDGET = contextvars.ContextVar("takeapart_ole_budget", default=None)

PCB_LAYER_COLORS = {
    1: "#d95f5f", 2: "#b07a4a", 3: "#b07a4a", 4: "#b07a4a", 5: "#b07a4a",
    6: "#b07a4a", 7: "#b07a4a", 8: "#b07a4a", 9: "#b07a4a", 10: "#b07a4a",
    11: "#b07a4a", 12: "#b07a4a", 13: "#b07a4a", 14: "#b07a4a", 15: "#b07a4a",
    16: "#b07a4a", 17: "#b07a4a", 18: "#b07a4a", 19: "#b07a4a", 20: "#b07a4a",
    21: "#b07a4a", 22: "#b07a4a", 23: "#b07a4a", 24: "#b07a4a", 25: "#b07a4a",
    26: "#b07a4a", 27: "#b07a4a", 28: "#b07a4a", 29: "#b07a4a", 30: "#b07a4a",
    31: "#b07a4a",
    32: "#5f8fd9", 33: "#e8d96a", 34: "#e8d96a", 35: "#b9b9b9", 36: "#b9b9b9",
    37: "#b07ac8", 38: "#b07ac8", 39: "#7fa7c8", 40: "#7fa7c8", 41: "#7fa7c8",
    42: "#7fa7c8", 43: "#7fa7c8", 44: "#7fa7c8", 45: "#7fa7c8", 46: "#7fa7c8",
    47: "#7fa7c8", 48: "#7fa7c8", 49: "#7fa7c8", 50: "#7fa7c8", 51: "#7fa7c8",
    52: "#7fa7c8", 53: "#7fa7c8", 54: "#7fa7c8", 55: "#8a8a8a", 56: "#d96666",
    57: "#7d8b8f", 58: "#7d8b8f", 59: "#7d8b8f", 60: "#7d8b8f", 61: "#7d8b8f",
    62: "#7d8b8f", 63: "#7d8b8f", 64: "#7d8b8f", 65: "#7d8b8f", 66: "#7d8b8f",
    67: "#7d8b8f", 68: "#7d8b8f", 69: "#7d8b8f", 70: "#7d8b8f", 71: "#7d8b8f",
    72: "#7d8b8f", 73: "#9a9a9a", 74: "#f0b45a", 75: "#6a6a6a",
}

PCB_LAYER_KINDS = {
    1: "copper", 32: "copper", 33: "overlay", 34: "overlay",
    35: "paste", 36: "paste", 37: "solder", 38: "solder",
    39: "plane", 40: "plane", 41: "plane", 42: "plane", 43: "plane",
    44: "plane", 45: "plane", 46: "plane", 47: "plane", 48: "plane",
    49: "plane", 50: "plane", 51: "plane", 52: "plane", 53: "plane",
    54: "plane", 55: "guide", 56: "keepout", 73: "drawing", 74: "multi",
}

DEFAULT_LAYER_NAMES = {
    1: "Top Layer", 32: "Bottom Layer", 33: "Top Overlay", 34: "Bottom Overlay",
    35: "Top Paste", 36: "Bottom Paste", 37: "Top Solder", 38: "Bottom Solder",
    39: "Internal Plane 1", 56: "Keep-Out Layer", 73: "Drill Drawing",
    74: "Multi-Layer",
}
for _lid in range(2, 32):
    DEFAULT_LAYER_NAMES.setdefault(_lid, "Mid-Layer %d" % (_lid - 1))
for _lid in range(39, 55):
    DEFAULT_LAYER_NAMES.setdefault(_lid, "Internal Plane %d" % (_lid - 38))
for _lid in range(57, 73):
    DEFAULT_LAYER_NAMES.setdefault(_lid, "Mechanical %d" % (_lid - 56))
del _lid

# V9_CACHE_LAYER*_LAYERID 的编码：高 16 位是层类别，低字节是类别内序号
V9_SYSTEM_LAYERS = {
    0x06: 33, 0x07: 34, 0x08: 35, 0x09: 36, 0x0A: 37, 0x0B: 38,
    0x0C: 55, 0x0D: 56, 0x0E: 73, 0x0F: 74, 0x10: 75, 0x11: 76,
    0x12: 77, 0x13: 78, 0x14: 79, 0x15: 80, 0x16: 81, 0x17: 82,
}


def _u8(data, off, default=0):
    return data[off] if 0 <= off < len(data) else default


def _ole_read(ole, name, limit=MAX_OLE_STREAM_BYTES):
    """Read one untrusted OLE stream after checking its declared size.

    The vendored OLE reader materializes a stream while opening it, so the
    metadata check must happen before ``openstream``.  This prevents a crafted
    ``.SchDoc``/``.PcbDoc`` from requesting an unbounded allocation.
    """
    try:
        declared = int(ole.get_size(name))
    except Exception as exc:
        raise RuntimeError(f"无法读取 OLE 流 {name}: {exc}") from exc
    if declared < 0 or declared > int(limit):
        raise RuntimeError(f"OLE 流 {name} 超过 {int(limit) // (1024 * 1024)} MiB 安全上限")
    budget = _OLE_BUDGET.get()
    if budget is not None:
        budget.reserve(declared)
    stream = ole.openstream(name)
    try:
        data = stream.read(int(limit) + 1)
    finally:
        try:
            stream.close()
        except Exception:
            pass
    if budget is not None and len(data) < declared:
        budget.refund(declared - len(data))
    if len(data) > int(limit):
        raise RuntimeError(f"OLE 流 {name} 超过安全上限")
    return data


def _i16(data, off, default=0):
    try:
        return struct.unpack_from("<h", data, off)[0]
    except Exception:
        return default


def _u32(data, off, default=0):
    try:
        return struct.unpack_from("<I", data, off)[0]
    except Exception:
        return default


def _i32(data, off, default=0):
    try:
        return struct.unpack_from("<i", data, off)[0]
    except Exception:
        return default


def _f64(data, off, default=0.0):
    try:
        return struct.unpack_from("<d", data, off)[0]
    except Exception:
        return default


def _text(raw):
    if not raw:
        return ""
    if isinstance(raw, str):
        return raw
    for enc in ("utf-8", "gbk", "cp1252", "latin1"):
        try:
            return raw.decode(enc).strip("\x00")
        except Exception:
            continue
    return ""


def _btext(raw):
    """Altium property value：优先 %UTF8% 对应字段，否则按本地编码。"""
    if not raw:
        return ""
    return _text(raw)


def _num(value, default=0.0):
    """解析带单位长度，返回 mm。"""
    if value is None:
        return default
    s = str(value).strip().replace(",", ".")
    m = re.match(r"^([-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)\s*([a-zA-Z\"]*)$", s)
    if not m:
        return default
    try:
        n = float(m.group(1))
    except Exception:
        return default
    unit = (m.group(2) or "").lower()
    if unit in ("mm", "millimeter", "millimetre"):
        return n
    if unit in ("cm",):
        return n * 10.0
    if unit in ("in", "inch", '"'):
        return n * 25.4
    if unit in ("um", "µm"):
        return n / 1000.0
    # 默认按 mil；裸数字在 Board6 多边形里也是 mil
    if unit in ("", "mil", "mils"):
        return n * MIL_MM
    return n * MIL_MM


def _bmil(v):
    return v * BMIL_MM


def _props(text):
    out = {}
    for part in str(text).split("|"):
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().upper()
        if k:
            out[k] = v.strip()
    return out


def _len_records(data):
    """4 字节长度前缀 + 属性文本（Board6 / Nets6 / Components6 / Polygons6）。"""
    pos = 0
    n = len(data)
    guard = 0
    while pos + 4 <= n and guard < 50000:
        ln = _u32(data, pos)
        if ln <= 0 or pos + 4 + ln > n + 16:
            break
        body = data[pos + 4:pos + 4 + ln]
        yield _props(_text(body))
        pos += 4 + ln
        guard += 1


def _type_records(data, wanted=None):
    """1 字节类型 + 4 字节长度 + 二进制 body（Tracks6/Vias6/Arcs6/Fills6/Texts6）。"""
    pos = 0
    n = len(data)
    guard = 0
    while pos + 5 <= n and guard < 50000:
        typ = data[pos]
        ln = _u32(data, pos + 1)
        if ln <= 0 or pos + 5 + ln > n + 8:
            break
        body = data[pos + 5:pos + 5 + ln]
        if wanted is None or typ in wanted:
            yield typ, body
        pos += 5 + ln
        guard += 1


def _layer_kind(layer_id):
    kind = PCB_LAYER_KINDS.get(layer_id)
    if kind:
        return kind
    if 2 <= layer_id <= 31:
        return "copper"
    if 39 <= layer_id <= 54:
        return "plane"
    if 57 <= layer_id <= 72:
        return "mechanical"
    if 75 <= layer_id <= 82:
        return "system"
    return "other"


def _layer_color(layer_id):
    if layer_id in PCB_LAYER_COLORS:
        return PCB_LAYER_COLORS[layer_id]
    if 2 <= layer_id <= 31:
        return "#b07a4a"
    if 39 <= layer_id <= 54:
        return "#7fa7c8"
    if 57 <= layer_id <= 72:
        return "#7d8b8f"
    return "#9aa4a8"


def _v9_layer_id(raw):
    try:
        v = int(str(raw).strip(), 0)
    except Exception:
        return 0
    kind = (v >> 16) & 0xFF
    low = v & 0xFF
    if kind == 0x00:
        if low == 0xFF:
            return 32
        return low if 1 <= low <= 31 else 0
    if kind == 0x01:
        return 38 + low if 1 <= low <= 16 else 0
    if kind == 0x02:
        # 机械 17-32 没有 1-82 内的标准槽位，暂不纳入图层栏
        return 56 + low if 1 <= low <= 16 else 0
    if kind == 0x03:
        return V9_SYSTEM_LAYERS.get(low, 0)
    # 0x04 是介质层，不是可显示的设计层
    return 0


def _v9_layers(board_props):
    """读取 Board6 的 V9_CACHE_LAYER*：Altium 自己的完整图层清单。"""
    out = {}
    for idx in range(512):
        if ("V9_CACHE_LAYER%d_ID" % idx) not in board_props:
            break
        lid = _v9_layer_id(board_props.get("V9_CACHE_LAYER%d_LAYERID" % idx))
        if not lid or lid in out:
            continue
        out[lid] = {
            "id": lid,
            "name": board_props.get("V9_CACHE_LAYER%d_NAME" % idx, ""),
            "used": str(board_props.get("V9_CACHE_LAYER%d_USEDBYPRIMS" % idx, "")
                        ).strip().upper() == "TRUE",
            "mech": str(board_props.get("V9_CACHE_LAYER%d_MECHENABLED" % idx, "")
                        ).strip().upper() == "TRUE",
        }
    return out


def _copper_stack(board_props):
    """按 LAYERnNEXT 邻接表还原铜层顺序，例如 [1, 2, 3, 4, 5, 32]。"""
    try:
        if int(str(board_props.get("LAYER1PREV", "0")).strip()) != 0:
            return []
    except Exception:
        return []
    order = []
    seen = set()
    lid = 1
    while 1 <= lid <= 32 and lid not in seen and len(order) < 32:
        order.append(lid)
        seen.add(lid)
        try:
            nxt = int(str(board_props.get("LAYER%dNEXT" % lid, "0")).strip())
        except Exception:
            nxt = 0
        if nxt == 32:
            order.append(32)
            break
        if not 1 <= nxt <= 31:
            break
        lid = nxt
    return order if len(order) >= 2 else []


def _mech_enabled(board_props, layer_id, cached):
    if cached and cached.get("mech"):
        return True
    return str(board_props.get("LAYER%dMECHENABLED" % layer_id, "")).strip().upper() == "TRUE"


def _arc_points(cx, cy, r, start, end, steps=24):
    delta = (end - start) % 360.0
    if delta < 0.01:
        delta = 360.0
    n = max(2, int(delta / 360.0 * steps) + 1)
    pts = []
    for i in range(n + 1):
        a = math.radians(start + delta * i / n)
        pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
    return pts


def _polygon_points(props):
    pts = []
    i = 0
    while ("VX%d" % i) in props and i < 20000:
        x = _num(props.get("VX%d" % i))
        y = _num(props.get("VY%d" % i))
        k = str(props.get("KIND%d" % i, "0")).strip()
        if k == "1":
            cx = _num(props.get("CX%d" % i))
            cy = _num(props.get("CY%d" % i))
            r = _num(props.get("R%d" % i))
            sa = _num(props.get("SA%d" % i))
            ea = _num(props.get("EA%d" % i))
            if r > 0:
                pts.extend(_arc_points(cx, cy, r, sa, ea, 16))
            else:
                pts.append((x, y))
        else:
            pts.append((x, y))
        i += 1
    return _dedupe(pts)


def _dedupe(points):
    out = []
    for p in points:
        if not out or abs(p[0] - out[-1][0]) > 1e-6 or abs(p[1] - out[-1][1]) > 1e-6:
            out.append(p)
    if len(out) > 1 and abs(out[0][0] - out[-1][0]) < 1e-6 and abs(out[0][1] - out[-1][1]) < 1e-6:
        out.pop()
    return out


def _region_points(body):
    if len(body) < 22:
        return [], {}
    text_len = _u32(body, 18)
    if text_len <= 0 or 22 + text_len > len(body):
        return [], {}
    props = _props(_text(body[22:22 + text_len]))
    tail = body[22 + text_len:]
    if len(tail) < 4:
        return [], props
    count = _u32(tail, 0)
    if count > 200000 or len(tail) < 4 + count * 16:
        return [], props
    pts = []
    for i in range(count):
        x = _f64(tail, 4 + i * 16)
        y = _f64(tail, 12 + i * 16)
        pts.append((x / 10000.0 * MIL_MM, y / 10000.0 * MIL_MM))
    return _dedupe(pts), props


def _extract_preview(ole):
    if not ole.exists("Preview"):
        return None
    try:
        raw = _ole_read(ole, "Preview", 128 * 1024 * 1024).decode("latin1", "ignore")
    except Exception:
        return None
    vals = {}
    for line in raw.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            vals[k.strip().lower()] = v.strip()
    try:
        w = int(vals.get("largeimagewidth", "0"))
        h = int(vals.get("largeimageheight", "0"))
        hexdata = vals.get("largeimage", "")
        if w <= 0 or h <= 0 or not hexdata:
            return None
        # 预览图来自不可信文件：限制尺寸与解压输出，避免解压炸弹
        if w > 8192 or h > 8192:
            return None
        need = w * h * 4
        if need > 64 * 1024 * 1024 or len(hexdata) > 128 * 1024 * 1024:
            return None
        data = zlib.decompressobj().decompress(bytes.fromhex(hexdata), need)
        if len(data) < need:
            return None
        rows = []
        for row in range(h):
            out = bytearray()
            base = (h - 1 - row) * w * 4
            for col in range(w):
                p = base + col * 4
                b0, b1, b2 = data[p], data[p + 1], data[p + 2]
                out.extend((b2, b1, b0))
            rows.append(bytes(out))
        return _png_from_rgb(w, h, rows)
    except Exception:
        return None


def _png_from_rgb(width, height, rows):
    def chunk(tag, payload):
        return (struct.pack(">I", len(payload)) + tag + payload +
                struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF))
    raw = b"".join(b"\x00" + r for r in rows)
    return (b"\x89PNG\r\n\x1a\n" +
            chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(raw, 6)) +
            chunk(b"IEND", b""))


def _sch_records(stream):
    data = stream.read()
    pos = 0
    n = len(data)
    while pos + 4 <= n:
        ln = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        if ln <= 0 or ln > n - pos:
            break
        payload = data[pos:pos + ln]
        pos += ln
        yield 0, payload


def _sch_props(payload):
    out = {}
    utf8 = {}
    for part in payload.split(b"|"):
        if not part or b"=" not in part:
            continue
        k, v = part.split(b"=", 1)
        k = _text(k).upper()
        if not k:
            continue
        out[k] = v
        if k.startswith("%UTF8%"):
            utf8[k[6:]] = _btext(v)
    for k, v in utf8.items():
        out[k] = v.encode("utf-8")
    return out


def _sp(props, key, default=""):
    value = props.get(key)
    if value is None:
        return default
    if isinstance(value, bytes):
        value = _text(value)
    return str(value).rstrip("\x00")


def _sint(props, key, default=0):
    try:
        return int(float(_sp(props, key, str(default))))
    except Exception:
        return default


def _sbool(props, key, default=False):
    v = _sp(props, key).upper()
    if v in ("T", "TRUE", "1"):
        return True
    if v in ("F", "FALSE", "0"):
        return False
    return default


def _sxy(props, key, frac_key=None):
    try:
        v = float(_sp(props, key, "0") or 0)
    except Exception:
        v = 0.0
    if frac_key:
        try:
            v += float(_sp(props, frac_key, "0") or 0) / 100000.0
        except Exception:
            pass
    return v * SCH_UNIT_MM


# ---------------- 调试接口 / 器件识别（PCB → 固件联动的入口） ----------------
# 按网络名与丝印文字找 UART / JTAG / SWD / SPI / BOOT 等调试总线，
# 再把同一组信号的焊盘、位号和坐标列出来，方便在板子上找测试点。

_BUS_SIGNALS = (
    ("SWD", ("SWDIO", "SWCLK", "SWO", "SWD")),
    ("JTAG", ("JTAG", "TCK", "TMS", "TDI", "TDO", "TRST", "NTRST", "SRST", "VTREF")),
    ("UART", ("UART", "USART", "TXD", "RXD", "TX", "RX", "RTS", "CTS", "DTR", "DSR")),
    ("SPI", ("MISO", "MOSI", "SCLK", "SCK", "SPI", "CS", "SS", "SI", "SO", "WP", "HOLD")),
    ("I2C", ("SDA", "SCL", "I2C")),
    ("BOOT", ("BOOTSEL", "BOOT0", "BOOT1", "BOOT", "STRAP", "NRST", "RESET", "RST")),
)
_STRONG_SIGNALS = {
    "SWDIO", "SWCLK", "SWO", "SWD", "JTAG", "TCK", "TMS", "TDI", "TDO", "TRST",
    "NTRST", "SRST", "VTREF", "UART", "USART", "MISO", "MOSI", "SCLK",
    "BOOTSEL", "BOOT0", "BOOT1", "SDA", "SCL", "RTS", "CTS",
}
# 这些前缀的网络名虽然带 TX/RX 或 RST，但属于高速差分/多媒体/外设子系统，不应算成调试串口或主控启动脚
_BUS_EXCLUDE = {
    "UART": (
        "CAN", "LIN", "RS485", "RS232", "USB", "SDIO", "ETH", "MDI", "RMII", "MII",
        "GMAC", "RGMII", "SGMII", "XGMII", "QSGMII", "PCIE", "PCI", "SATA", "SAS",
        "HDMI", "TMDS", "MIPI", "DSI", "CSI", "LVDS", "EDP", "DP", "I2S", "PCM",
        "SPDIF", "SERDES", "JESD", "SFP", "XFI", "PHY",
    ),
    "SPI": ("QSPI", "OSPI"),
}
_PERIPH_RESET_TOKENS = {
    "SIM", "USIM", "CAM", "CAMERA", "MIPI", "CSI", "DSI", "TP", "TOUCH", "CTP",
    "LCD", "LCM", "OLED", "DISP", "HDMI", "EDP", "ETH", "PHY", "GMAC", "RGMII",
    "PCIE", "PCI", "SATA", "NVME", "M2", "USB", "HUB", "TYPEC", "PD", "WIFI",
    "WLAN", "BT", "BLE", "4G", "5G", "LTE", "MODEM", "GPS", "GNSS", "AUDIO",
    "CODEC", "I2S", "PA", "SPK", "AMP", "NPU", "FPGA", "SENSOR", "IMU", "NFC",
    "RFID", "RC522", "MOTOR", "RELAY", "LED", "PANEL",
}
_BUS_SIGNAL_RE = re.compile(
    r"(?<![A-Z0-9])(UART|USART|SWDIO|SWCLK|SWO|JTAG|TCK|TMS|TDI|TDO|TRST|"
    r"MISO|MOSI|SCLK|BOOTSEL|BOOT0|BOOT1|TX|RX|TXD|RXD|SDA|SCL|NRST)(?![A-Z0-9])",
    re.I)

_MCU_HINTS = (
    "STM32", "STM8", "GD32", "AT32", "APM32", "ESP32", "ESP8266", "ESP8285",
    "NRF51", "NRF52", "NRF53", "RP2040", "RP2350", "ATMEGA", "ATTINY", "PIC16",
    "PIC18", "PIC32", "MSP430", "LPC", "SAMD", "STM32MP", "IMX", "I.MX", "AM335",
    "MT762", "MT76", "MTK", "BCM", "RTL8", "RTL9", "HI351", "HI352", "RK33",
    "RK35", "RV1126", "T113", "F1C", "X1000", "CH32", "CH57", "HC32", "MM32",
    "N76", "W60", "CY8", "XMC", "MCF", "COLDFIRE", "RISC-V", "RISCV",
)
_FLASH_HINTS = (
    "W25Q", "W25X", "MX25", "S25FL", "N25Q", "GD25", "EN25", "XT25", "SST25",
    "IS25", "AT25", "FM25", "25Q", "25X", "MT29", "THGBM", "SDIN", "EMMC",
    "NAND", "SPI FLASH", "SPIFLASH",
)
# 芯片族 → 固件载入时优先尝试的架构（只做提示，最终以固件实际识别结果为准）
_MCU_ARCH_HINTS = (
    ("ESP32", "Xtensa / RISC-V"), ("ESP8266", "Xtensa"), ("ESP8285", "Xtensa"),
    ("STM32", "ARM Cortex-M"), ("GD32", "ARM Cortex-M"), ("AT32", "ARM Cortex-M"),
    ("APM32", "ARM Cortex-M"), ("NRF", "ARM Cortex-M"), ("RP2040", "ARM Cortex-M"),
    ("RP2350", "ARM Cortex-M"), ("LPC", "ARM Cortex-M"), ("SAMD", "ARM Cortex-M"),
    ("ATMEGA", "AVR"), ("ATTINY", "AVR"), ("MSP430", "MSP430"), ("PIC", "PIC"),
    ("MT762", "MIPS"), ("MT76", "MIPS / ARM"), ("BCM", "ARM / MIPS"),
    ("RTL8", "MIPS / ARM"), ("RTL9", "MIPS / ARM"), ("HI35", "ARM"),
    ("RK33", "ARM64"), ("RK35", "ARM64"), ("RV1126", "ARM"), ("T113", "ARM / RISC-V"),
    ("F1C", "ARM"), ("X1000", "MIPS"), ("IMX", "ARM"), ("I.MX", "ARM"),
    ("AM335", "ARM"), ("CH32", "RISC-V / ARM Cortex-M"), ("CH57", "RISC-V"),
    ("HC32", "ARM Cortex-M"), ("MM32", "ARM Cortex-M"), ("CY8", "ARM Cortex-M"),
    ("XMC", "ARM Cortex-M"), ("MCF", "ColdFire"), ("COLDFIRE", "ColdFire"),
    ("RISC-V", "RISC-V"), ("RISCV", "RISC-V"),
)


def _arch_hint(matched):
    for key, arch in _MCU_ARCH_HINTS:
        if key in (matched or ""):
            return arch
    return ""


# 外部看门狗 / 带看门狗的监控 IC（型号只作线索，最终以数据手册为准）
_WATCHDOG_IC_HINTS = (
    "TPS3813", "TPS3820", "TPS3823", "TPS3824", "TPS3825", "TPS3828",
    "TPS3850", "TPS3851", "TPS3852",
    "MAX631", "MAX632", "MAX823", "MAX824", "MAX825",
    "MAX6369", "MAX6370", "MAX6371", "MAX6372", "MAX6373", "MAX6374",
    "MAX6746", "MAX6747",
    "CAT823", "CAT824", "CAT825", "CAT1161",
    "APX823", "APX824", "APX825",
    "SP706", "SP708", "SP813",
    "STM6823", "STM6824", "STM6825",
    "MCP131", "MCP132", "MCP133", "MCP134", "MCP135",
    "ADM6316", "ADM6317", "ADM6318", "ADM6326",
    "XC6136", "XC6137",
)
# 仅复位/电压监控（不带看门狗）；若同时存在 WDI/WDO 网络才按看门狗处理
_SUPERVISOR_IC_HINTS = (
    "MAX803", "MAX809", "MAX810", "MAX811", "MAX812",
    "STM809", "STM810", "STM811", "STM812",
    "TPS3808", "TPS3809",
    "MCP130", "APX803", "APX811",
    "XC6108", "XC6118", "XC6119",
    "BD4823", "BD4824", "BD4825", "BD4826", "BD4827", "BD4828",
    "S-808", "S-809",
    "NCP302", "NCP303",
    "DS1233", "DS1813", "DS1818",
    "MC33064", "MC33164", "TL7705",
)

# 板卡外围接口/功能器件：把「板上有哪些物理入口」映射成固件里可能对应的攻击面
_IFACE_RULES = (
    ("ethernet", "以太网 PHY", ("RTL8211", "RTL8201", "KSZ8081", "KSZ9031", "KSZ9021", "KSZ8041",
                               "DP83848", "DP83822", "LAN8720", "LAN8742", "AR8031", "AR8035",
                               "YT8511", "YT8521", "W5500", "ENC28J60", "DM9000")),
    ("wifi_bt", "Wi-Fi / 蓝牙模块", ("ESP32", "ESP8266", "ESP8285", "RTL8723", "RTL8821", "RTL8822",
                                   "RTL8852", "AP6212", "AP6236", "AP6255", "AP6256", "AP6275",
                                   "AP6330", "AP6354", "AP6356", "AP6398", "CYW43455", "BCM43438",
                                   "AIC8800", "MT7663", "QCA9377", "CC2640", "CC2541", "AW-CM")),
    ("cellular", "蜂窝通信模块", ("EC20", "EC25", "EC200", "EC600", "EC800", "RM500", "RG500",
                                 "SIM7600", "SIM800", "SIM7080", "BG96", "ML302",
                                 "AIR724", "AIR780", "N58", "M5310", "ME909", "UC20", "MINI PCIE")),
    ("can", "CAN 收发器", ("TJA1050", "TJA1051", "TJA1042", "TJA1044", "MCP2551", "MCP2515",
                          "SN65HVD", "MAX3051", "SIT1050", "ISO1050", "TCAN33", "TCAN104")),
    ("rs485", "RS-485 / RS-232 收发器", ("MAX485", "SP3485", "MAX3232", "SP3232", "MAX232",
                                        "ADM2483", "MAX13487", "SN75176", "THVD1450", "SIT3485")),
    ("debug_bridge", "USB 转串口 / 调试桥", ("CH340", "CH341", "CH343", "CH9102", "CP2102", "CP2104",
                                            "CP2105", "FT232", "FT2232", "FT230", "FT4232", "PL2303")),
    ("eeprom", "EEPROM", ("AT24C", "24C01", "24C02", "24C04", "24C08", "24C16", "24C32", "24C64",
                         "24C128", "24C256", "24C512", "24LC", "FM24", "M24C", "BL24C")),
    ("rtc", "RTC 实时时钟", ("HYM8563", "PCF8563", "PCF8523", "PCF85063", "DS1302", "DS1307",
                            "DS1337", "DS1338", "DS3231", "RV3028", "RX8025", "ISL1208",
                            "BQ32000", "SD3078", "BM8563")),
    ("gpio_expander", "GPIO / IO 扩展", ("AW9523", "PCA9535", "PCA9555", "PCF8574", "PCF8575",
                                        "TCA9535", "TCA9539", "TCA6408", "TCA6416", "MCP23017",
                                        "MCP23S17", "XL9535", "CH422", "CH423")),
    ("usb_pd", "USB Type-C / PD 控制器", ("FUSB302", "HUSB238", "IP2721", "STUSB4500", "TUSB320",
                                         "WUSB3801", "CH224", "LDR60", "CYPD")),
    ("level_shifter", "电平转换 / 总线缓冲", ("UM3204", "UM3208", "TXS0102", "TXS0104", "TXS0108",
                                           "TXB0104", "TXB0108", "PCA9306", "LSF010", "RS0104", "RS0108")),
    ("secure", "安全芯片 / 安全单元", ("ATECC508", "ATECC608", "OPTIGA", "STSAFE", "SE050", "SE051",
                                      "A71CH", "SLB9645", "TPM2", "RJGT")),
    ("rfid", "NFC / RFID 读卡芯片", ("PN532", "PN5180", "RC522", "MFRC522", "FM17550", "ST25R",
                                     "CLRC663", "TRF7970", "PN7150", "PN7160", "ACR122", "RC663",
                                     "FM11RF08", "MF1S50")),
    ("gnss", "GNSS / GPS 模块", ("NEO-6M", "NEO-7M", "NEO-8M", "NEO-M8", "MAX-M8", "ATGM336H",
                                 "ATGM332D", "L76", "L80", "SIM28", "SIM39", "UM220", "UM980",
                                 "ZED-F9P", "M8030", "MT3333", "MT3339")),
    ("sensor", "传感器（IMU / 环境 / 磁力计）", ("MPU6050", "MPU6500", "MPU9250", "ICM20602",
                                              "ICM42688", "BMI160", "BMI270", "LSM6DS", "LSM303",
                                              "LIS3DH", "ADXL345", "HMC5883", "QMC5883", "MMC5883",
                                              "BME280", "BMP280", "SHT3", "AHT20")),
    ("actuator", "继电器 / 电机驱动 / 执行器", ("ULN2003", "ULN2803", "L298", "L293", "TB6612",
                                              "DRV8825", "DRV8833", "A4988", "BTS7960", "IRLZ44",
                                              "RELAY", "SRD-05", "G5V", "JQC", "HF32F", "SRA-12",
                                              "SOLENOID", "VALVE", "MOTOR")),
    ("pmic", "电源管理 / PMIC", ("AXP192", "AXP223", "AXP288", "AXP305", "PMIC", "TPS65217",
                                 "TPS65910", "DA9063", "RK806", "RK808", "RK809", "RK817", "RK818",
                                 "RK860", "MT6323", "MT6357", "LP87524", "BD71847")),
    ("watchdog", "看门狗 / 监控芯片", _WATCHDOG_IC_HINTS),
    ("supervisor", "复位监控芯片", _SUPERVISOR_IC_HINTS),
)

_CONNECTOR_DES_RE = re.compile(
    r"^(?:J|JP|CN|CON|P|H|XS|TP|TEST|TST|SW|KEY|BTN)\d", re.I)
_INTERNAL_B2B_RE = re.compile(
    r"(?:CON[-_]?B2B|B2B[MF]?\d{2,3}|BOARD[-_ ]?TO[-_ ]?BOARD|SO[-_]?DIMM|MXM\d?)", re.I)
_NON_DEBUG_CONN_RE = re.compile(
    r"(?:ANT[-_]?MHF|IPEX|U\.FL|CR1220|CR2032|CON[_-]?BATTERY|BATTERY[-_ ]?\d+MM)", re.I)
_NON_IC_DES_RE = re.compile(
    r"^(?:M|MH|H|FID|TP|TEST|TST|R|RN|RP|VR|C|EC|CP|TC|L|FB|FL|IND|D|TVS|ESD|ZD|"
    r"Q|VT|MOS|LED|J|JP|CN|CON|P|XS|JK|USB|FPC|SW|KEY|BTN|K|F|FU|Y|X|XTAL|BT|BAT|ANT)\d*$", re.I)
_SHORT_CHIP_HINTS = {"25Q", "25X", "MTK", "BCM", "AVR", "PIC", "NAND", "EMMC",
                     "LPC", "N76", "W60", "MCF", "F1C", "CY8", "XMC"}


def _is_som_b2b_comp(comp):
    """是否为核心板板对板（B2B / SO-DIMM / MXM）内部高密连接器。"""
    if not comp:
        return False
    blob = "%s %s" % (comp.get("comment") or "", comp.get("pattern") or "")
    if _INTERNAL_B2B_RE.search(blob):
        return True
    pins = comp.get("pins") or []
    sheet = str(comp.get("sheet") or "").lower()
    if len(pins) >= 80 and "core" in sheet:
        return True
    return False


def _is_exposed_designator(des, comp=None):
    """位号是否属于连接器/排针/测试点/按键等可从板外直接接触的器件（排除核心板 B2B 座、射频天线座、纽扣电池座）。"""
    if not _CONNECTOR_DES_RE.match(str(des or "").strip()):
        return False
    if comp:
        if _is_som_b2b_comp(comp):
            return False
        blob = "%s %s" % (comp.get("comment") or "", comp.get("pattern") or "")
        if _NON_DEBUG_CONN_RE.search(blob):
            return False
    return True


def _find_interfaces(comps, exclude=()):
    """按器件型号/封装识别网络、工业总线、调试桥、安全芯片等物理接口。"""
    out = []
    seen = set()
    skip = {str(x) for x in exclude or ()}
    for c in comps or []:
        des = str(c.get("designator") or "")
        if des and des in skip:
            continue
        blob = ("%s %s" % (c.get("comment") or "", c.get("pattern") or "")).upper()
        if not blob.strip():
            continue
        for typ, label, hints in _IFACE_RULES:
            hit = _hint_of(blob, hints)
            if not hit:
                continue
            key = (typ, des)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "type": typ, "label": label, "designator": des,
                "model": str(c.get("comment") or c.get("pattern") or hit).strip(),
                "matched": hit,
            })
            break
    out.sort(key=lambda x: (x["type"], x["designator"]))
    return out[:60]


def _net_tokens(name):
    return [t for t in re.split(r"[^A-Za-z0-9]+", str(name or "").upper()) if t]


def _signal_match(token, sig):
    """网络名里的记号与总线信号匹配：TX / TXD / UART1 / UART_TX 都算。"""
    if token == sig:
        return True
    return token.startswith(sig) and token[len(sig):].isdigit()


def _match_bus(name):
    """返回 (总线类型, 命中的信号列表, 分组名)；不匹配返回 None。"""
    tokens = _net_tokens(name)
    if not tokens:
        return None
    for bus, signals in _BUS_SIGNALS:
        exclude = _BUS_EXCLUDE.get(bus, ())
        if any(any(_signal_match(tok, ex) for tok in tokens) for ex in exclude):
            continue
        found = []
        keep = []
        for tok in tokens:
            hit = next((sig for sig in signals if _signal_match(tok, sig)), "")
            if hit:
                found.append(hit)
                if tok != hit:
                    keep.append(tok)  # UART1 -> 保留编号，用作分组名
            else:
                keep.append(tok)
        if not found:
            continue
        # 外设专用复位线（如 SIM_RST、MIPI_CAM_RESET_L、TP_RST_L、PHY_RST）不算主控 BOOT/系统复位调试总线
        if bus == "BOOT" and all(s in ("RST", "RESET") for s in found):
            if any(tok in _PERIPH_RESET_TOKENS or any(tok.startswith(p) and tok[len(p):].isdigit()
                                                      for p in ("CAM", "SIM", "TP", "PHY", "ETH", "USB", "LCD"))
                   for tok in tokens):
                continue
        return bus, found, "_".join(keep)
    return None


def _chip_hint_match(blob, hint):
    """芯片/存储型号子串匹配：短记号要求词边界（如 25X 不能命中 'M3 125X200' 安装孔尺寸）。"""
    if hint not in blob:
        return False
    if hint in ("25Q", "25X"):
        return bool(re.search(r"(?<![A-Z0-9])" + re.escape(hint) + r"\d{2,3}", blob))
    if hint in _SHORT_CHIP_HINTS:
        return bool(re.search(r"(?<![A-Z0-9])" + re.escape(hint) + r"(?![A-RT-Z])", blob))
    return True


def _hint_of(blob, hints):
    for h in hints:
        if _chip_hint_match(blob, h):
            return h
    return ""


def _infer_som_mcu(model, comps):
    """底板（Carrier Board）场景：主控在核心板（SoM）上通过 B2B/金手指接入，从图纸名/工程名/核心板座推断主控。"""
    b2b = [c for c in (comps or []) if _is_som_b2b_comp(c)]
    sources = []
    for s in ((model.get("sch_netlist") or {}).get("sheets") or []):
        sources.append(str(s or ""))
    for d in (model.get("documents") or []):
        sources.append(str(d or ""))
    summ = model.get("summary") or {}
    for k in ("file", "title"):
        if summ.get(k):
            sources.append(str(summ[k]))
    for c in b2b:
        sources.append("%s %s %s" % (c.get("comment") or "", c.get("pattern") or "", c.get("sheet") or ""))
    # Rockchip 典型引脚复用网络名特征（如 UART2_RX_M0_DEBUG + BOOT_SARADC_IN0 + GMAC1_RXD0）
    net_blob = " ".join(str(n.get("name") or "") for n in (model.get("nets") or [])[:1200]).upper()
    for src in sources:
        prof = chipdb.lookup_mcu(src)
        if prof and prof.get("matched_key"):
            des = "/".join(sorted({str(c.get("designator") or "") for c in b2b if c.get("designator")})[:4]) or "SoM"
            c0 = b2b[0] if b2b else {}
            return [{
                "designator": des,
                "comment": "%s 核心板接口（%s）" % (prof.get("family") or prof["matched_key"],
                                                 c0.get("comment") or "SoM/B2B"),
                "pattern": c0.get("pattern") or "SoM",
                "x": round(float(c0.get("x") or 0), 3),
                "y": round(float(c0.get("y") or 0), 3),
                "matched": prof["matched_key"],
                "score": 2,
                "som": True,
                "profile": prof,
                "arch": prof.get("arch_label") or _arch_hint(prof["matched_key"]),
            }]
    if b2b and "BOOT_SARADC" in net_blob and re.search(r"UART\d+_(?:RX|TX)_M\d", net_blob):
        prof = chipdb.lookup_mcu("RK3588" if "GMAC1_" in net_blob else "RK3568")
        if prof:
            des = "/".join(sorted({str(c.get("designator") or "") for c in b2b if c.get("designator")})[:4]) or "SoM"
            c0 = b2b[0]
            return [{
                "designator": des,
                "comment": "%s 核心板接口（引脚复用特征推断）" % (prof.get("family") or "Rockchip"),
                "pattern": c0.get("pattern") or "SoM",
                "x": round(float(c0.get("x") or 0), 3),
                "y": round(float(c0.get("y") or 0), 3),
                "matched": prof.get("matched_key") or "RK35",
                "score": 1,
                "som": True,
                "profile": prof,
                "arch": prof.get("arch_label") or "ARM64",
            }]
    return []


def analyze_debug(model):
    """从已解析的 PCB/原理图模型里找调试接口与 MCU/Flash 候选。"""
    model = model or {}
    pads = model.get("pads") or []
    texts = model.get("texts") or []
    comps = model.get("components") or []
    layer_names = {l.get("id"): l.get("name") for l in model.get("layers") or []}

    comp_by_index = {}
    for c in comps:
        if c.get("index") is not None:
            comp_by_index[c["index"]] = c

    pads_by_net = {}
    for p in pads:
        net = p.get("net_name") or ""
        if net:
            pads_by_net.setdefault(net, []).append(p)

    # 原理图/工程没有焊盘：用网表里的引脚（位号.引脚号）作为连接点
    sch_pins = {}
    for net in (model.get("sch_netlist") or {}).get("nets") or []:
        for p in net.get("pins") or []:
            sch_pins.setdefault(str(net.get("name") or ""), []).append(p)

    groups = {}
    if model.get("kind") == "pinout":
        for c in comps:
            for pin in (c.get("pins") or []):
                pname = str(pin.get("name") or c.get("comment") or "").strip()
                hit = _match_bus(pname)
                if not hit:
                    continue
                bus, signals, prefix = hit
                key = (bus, prefix or bus)
                g = groups.setdefault(key, {"bus": bus, "group": key[1], "signals": {}, "nets": {}})
                for sig in signals:
                    g["signals"][sig] = True
                g["nets"].setdefault(pname, []).append({
                    "designator": c.get("designator") or "",
                    "pad": pin.get("number") or "",
                    "x": 0.0, "y": 0.0,
                    "layer": "PDF P%s" % (c.get("page") or "?"),
                    "hole": 0.0,
                    "pin_name": pin.get("detail") or "",
                })
    for net in model.get("nets") or []:
        name = str(net.get("name") or "")
        hit = _match_bus(name)
        if not hit:
            continue
        bus, signals, prefix = hit
        key = (bus, prefix or bus)
        g = groups.setdefault(key, {"bus": bus, "group": key[1], "signals": {},
                                    "nets": {}})
        for sig in signals:
            g["signals"][sig] = True
        pads_out = []
        for p in pads_by_net.get(name, [])[:60]:
            comp = comp_by_index.get(p.get("component"), {})
            pads_out.append({
                "designator": comp.get("designator") or "",
                "pad": p.get("name") or "",
                "x": round(float(p.get("x") or 0), 3),
                "y": round(float(p.get("y") or 0), 3),
                "layer": layer_names.get(p.get("layer")) or ("Layer %s" % p.get("layer")),
                "hole": round(float(p.get("hole") or 0), 3),
            })
        if not pads_out:
            for p in sch_pins.get(name, [])[:60]:
                pads_out.append({
                    "designator": p.get("designator") or "",
                    "pad": p.get("pin") or "",
                    "x": 0.0, "y": 0.0, "layer": "SCH", "hole": 0.0,
                    "pin_name": p.get("name") or "",
                })
        g["nets"][name] = pads_out

    comp_by_des = {}
    for c in comps:
        d = str(c.get("designator") or "").strip()
        if d and d not in comp_by_des:
            comp_by_des[d] = c

    buses = []
    for g in groups.values():
        signals = sorted(g["signals"])
        nets = [{"name": n, "pads": p} for n, p in sorted(g["nets"].items())]
        strong = any(s in _STRONG_SIGNALS for s in signals)
        paired = (g["bus"] == "UART" and bool({"TX", "TXD"} & set(signals)) and bool({"RX", "RXD"} & set(signals))) or \
                 (g["bus"] == "SWD" and {"SWDIO", "SWCLK"} <= set(signals)) or \
                 (g["bus"] == "JTAG" and {"TCK", "TMS"} <= set(signals))
        if strong or paired:
            confidence = "high"
        elif len(nets) >= 2:
            confidence = "medium"
        else:
            confidence = "low"
        exposed = any(_is_exposed_designator(p.get("designator"), comp_by_des.get(p.get("designator")))
                      for n in nets for p in (n.get("pads") or []))
        buses.append({
            "bus": g["bus"], "group": g["group"], "signals": signals,
            "confidence": confidence, "nets": nets, "exposed": exposed,
            "pad_total": sum(len(n["pads"]) for n in nets),
        })
    order = {b: i for i, (b, _s) in enumerate(_BUS_SIGNALS)}
    buses.sort(key=lambda x: (order.get(x["bus"], 99), -x["pad_total"], x["group"]))

    def find_components(hints):
        out = []
        for c in comps:
            comment = str(c.get("comment") or "")
            pattern = str(c.get("pattern") or "")
            des = str(c.get("designator") or "").strip()
            prefix = re.match(r"^([A-Za-z_]+)", des)
            pstr = prefix.group(1).upper() if prefix else ""
            if pstr and _NON_IC_DES_RE.match(des):
                continue
            blob = (comment + " " + pattern).upper()
            hit = _hint_of(blob, hints)
            if not hit and not pstr:
                hit = _hint_of(des.upper(), hints)
            if not hit:
                continue
            if _chip_hint_match(comment.upper(), hit):
                score = 3
            elif _chip_hint_match(pattern.upper(), hit):
                score = 2
            else:
                score = 1
            out.append({
                "designator": des, "comment": comment, "pattern": pattern,
                "x": round(float(c.get("x") or 0), 3),
                "y": round(float(c.get("y") or 0), 3),
                "matched": hit, "score": score,
            })
        out.sort(key=lambda x: (-x["score"], x["designator"]))
        return out[:60]

    labels = []
    seen = set()
    for t in texts:
        text = str(t.get("text") or "").strip()
        if not text or len(text) > 40:
            continue
        m = _BUS_SIGNAL_RE.search(text)
        if not m or text.upper() in seen:
            continue
        seen.add(text.upper())
        labels.append({
            "text": text, "signal": m.group(1).upper(),
            "x": round(float(t.get("x") or 0), 3),
            "y": round(float(t.get("y") or 0), 3),
            "layer": layer_names.get(t.get("layer")) or ("Layer %s" % t.get("layer")),
        })
        if len(labels) >= 200:
            break

    iface_all = _find_interfaces([c for c in comps if not _NON_IC_DES_RE.match(str(c.get("designator") or "").strip())
                                  or "MINI PCIE" in ("%s %s" % (c.get("comment") or "", c.get("pattern") or "")).upper()])
    non_mcu = {x.get("designator") for x in iface_all
               if x.get("type") in ("ethernet", "cellular", "can", "rs485", "debug_bridge",
                                    "eeprom", "rtc", "gpio_expander", "usb_pd", "level_shifter",
                                    "secure", "watchdog", "supervisor",
                                    "rfid", "gnss", "sensor", "actuator", "pmic")}
    mcu = [c for c in find_components(_MCU_HINTS) if c.get("designator") not in non_mcu]
    for item in mcu:
        prof = chipdb.lookup_mcu(item.get("comment")) or chipdb.lookup_mcu(item.get("pattern"))
        item["profile"] = prof
        item["arch"] = (prof or {}).get("arch_label") or _arch_hint(item.get("matched"))
    if not mcu:
        mcu = _infer_som_mcu(model, comps)
    flash = find_components(_FLASH_HINTS)
    for item in flash:
        cap = chipdb.decode_flash(item.get("comment")) or chipdb.decode_flash(item.get("pattern"))
        if cap:
            item["capacity_bytes"] = cap["capacity_bytes"]
            item["capacity_label"] = cap["capacity_label"]
            item["flash_vendor"] = cap.get("vendor") or ""
            item["flash_series"] = cap.get("series") or ""
    mcu_des = {c.get("designator") for c in mcu}
    interfaces = [x for x in iface_all if x.get("designator") not in mcu_des]

    notes = []
    if not pads:
        notes.append("该文件没有 PCB 焊盘数据（可能是原理图/封装库），接口识别只基于网络名与丝印")
    if not buses:
        notes.append("网络名里没有发现 UART/JTAG/SWD/SPI/BOOT 等调试信号；可在“网络”页手动查看")
    archs = sorted({c["arch"] for c in mcu if c.get("arch")})
    if archs:
        notes.append("固件载入参考架构：" + " / ".join(archs) + "（以固件扫描/载入的实际识别结果为准）")
    profs = [c for c in mcu if c.get("profile")]
    if profs:
        c0 = profs[0]
        pr = c0["profile"]
        bits = [pr.get("core") or "", ("载入参数 " + pr["proc"]) if pr.get("proc") else "",
                ("基址 " + pr["base"]) if pr.get("base") else "",
                ("调试口 " + pr["debug"]) if pr.get("debug") else ""]
        extra = " / ".join(x for x in bits if x)
        if extra:
            notes.append("MCU 档案：%s %s → %s" % (
                c0.get("designator") or "?", c0.get("comment") or c0.get("matched") or "", extra))
    caps = [c for c in flash if c.get("capacity_bytes")]
    if caps:
        notes.append("Flash 容量：" + "、".join(
            "%s %s → %s" % (c.get("designator") or "?", c.get("comment") or c.get("matched") or "",
                            c["capacity_label"]) for c in caps[:4]))
    if interfaces:
        notes.append("接口/功能器件：" + "、".join(
            "%s %s（%s）" % (x.get("designator") or "?", x.get("label") or x.get("type"),
                           x.get("model") or x.get("matched") or "")
            for x in interfaces[:8]))

    return {
        "kind": model.get("kind") or "",
        "buses": buses[:40],
        "mcu": mcu,
        "flash": flash,
        "interfaces": interfaces,
        "labels": labels,
        "notes": notes,
    }


class HardwareEngine:
    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.path = None
        self.kind = ""
        self.model = {}
        self.preview_png = None
        self.svg_text = ""
        self.active_view = ""
        self._base_model = None
        self._base_svg = ""
        self._base_preview = None
        self._pcb_cache = {}
        self._pcb_locate_cache = {}
        self._sheet_svg_cache = {}
        self.error = ""
        # Parsing a board materializes many records and SVG strings in the
        # main process.  Keep open/reset transactional across API worker
        # threads so two local requests cannot overlap and publish a mixed
        # board state or double the peak memory use.
        self._lock = threading.RLock()
        self._debug_cache = None
        self._audit_cache = None
        self._cross_cache = {}

    def reset(self):
        with self._lock:
            return self._reset_locked()

    def _reset_locked(self):
        had_data = bool(self.path or self.model or self._base_model
                        or self._pcb_cache or self._sheet_svg_cache)
        self.path = None
        self.kind = ""
        self.model = {}
        self.preview_png = None
        self.svg_text = ""
        self.active_view = ""
        self._base_model = None
        self._base_svg = ""
        self._base_preview = None
        self._pcb_cache = {}
        self._pcb_locate_cache = {}
        self._sheet_svg_cache = {}
        self.error = ""
        self._debug_cache = None
        self._audit_cache = None
        self._cross_cache = {}
        if had_data:
            lifecycle.trim_process_memory()

    def open(self, path):
        if not self._lock.acquire(blocking=False):
            raise RuntimeError("硬件文件正在打开，请稍候")
        try:
            return self._open_locked(path)
        finally:
            self._lock.release()

    def _open_locked(self, path):
        p = Path(str(path or "")).expanduser()
        if not p.is_file():
            raise RuntimeError("文件不存在：%s" % p)
        suffix = p.suffix.lower()
        if suffix == ".kicad_pro":
            sch_cand = p.with_suffix(".kicad_sch")
            pcb_cand = p.with_suffix(".kicad_pcb")
            if sch_cand.is_file():
                p = sch_cand
                suffix = ".kicad_sch"
            elif pcb_cand.is_file():
                p = pcb_cand
                suffix = ".kicad_pcb"
            else:
                raise RuntimeError("KiCad 工程同目录下未找到同名的 .kicad_sch 或 .kicad_pcb 文件")
        extra = suffix in (".kicad_sch", ".kicad_pcb", ".pdf")
        previous = {
            "path": self.path, "kind": self.kind, "model": self.model,
            "preview_png": self.preview_png, "svg_text": self.svg_text,
            "active_view": self.active_view, "_base_model": self._base_model,
            "_base_svg": self._base_svg, "_base_preview": self._base_preview,
            "_pcb_cache": self._pcb_cache, "_pcb_locate_cache": self._pcb_locate_cache,
            "_sheet_svg_cache": self._sheet_svg_cache, "error": self.error,
            "_debug_cache": self._debug_cache, "_audit_cache": self._audit_cache,
            "_cross_cache": self._cross_cache,
        }
        same_source = bool(previous["path"] and
                          os.path.normcase(os.path.abspath(str(previous["path"]))) ==
                          os.path.normcase(os.path.abspath(str(p))))

        def restore_same_source():
            if same_source:
                for key, value in previous.items():
                    setattr(self, key, value)

        if not extra:
            self.reset()
        else:
            # 先清掉旧板卡状态，再解析新格式。解析失败时也必须保持空状态，
            # 避免界面显示新路径却继续引用上一块板的网表、预览和交叉缓存。
            self.reset()
        if not extra and suffix not in (".schdoc", ".pcbdoc", ".pcblib", ".schlib", ".prjpcb"):
            raise RuntimeError("暂不支持 %s；请选择 Altium、KiCad (.kicad_sch/.kicad_pcb/.kicad_pro) 或 PDF 引脚表" % (suffix or "该类型"))
        try:
            if extra:
                from .hw_import import load
                model, svg = load(p)
                preview = None
            elif suffix == ".prjpcb":
                model, preview, svg = self._load_project(p)
            else:
                budget_token = _OLE_BUDGET.set(_OleReadBudget())
                ole = None
                try:
                    ole = OleFileIO(str(p))
                    streams = {"/".join(x) for x in ole.listdir()}
                    if suffix in (".pcbdoc", ".pcblib") or any(s.startswith("Pads6/") or s.startswith("Tracks6/") for s in streams):
                        model = self._load_pcb(p, ole)
                        preview = None
                        svg = _render_pcb(model)
                    elif suffix == ".schdoc" or "FileHeader" in streams:
                        model, preview, svg = self._load_sch(p, ole)
                    else:
                        raise RuntimeError("这是 OLE 文件，但没有找到 Altium 原理图/PCB 数据流")
                finally:
                    try:
                        if ole is not None:
                            ole.close()
                    except Exception:
                        pass
                    _OLE_BUDGET.reset(budget_token)
        except RuntimeError:
            # Reloading the exact same file is allowed to keep the last good
            # view. Opening a different file leaves the engine empty so a
            # failed parse cannot present stale data as the new target.
            restore_same_source()
            raise
        except Exception as e:
            restore_same_source()
            raise RuntimeError("解析失败：%s" % e)
        self.path = str(p)
        self.kind = model.get("kind", suffix.lstrip("."))
        self.model = model
        self.preview_png = preview
        self.svg_text = svg or ""
        self._base_model = model
        self._base_svg = self.svg_text
        self._base_preview = preview
        self.active_view = "overview" if self.kind == "project" else self.kind
        self.error = ""
        return self.state()

    def _available_views(self):
        base = self._base_model or self.model or {}
        if base.get("kind") != "project":
            return []
        views = [{"id": "overview", "kind": "project", "label": "工程总览"}]
        for s in base.get("_sheets") or []:
            nm = s.get("name") or ""
            if nm:
                views.append({
                    "id": "sch:" + nm, "kind": "sch", "label": "原理图 · " + nm,
                    "name": nm, "components": len(s.get("components") or []),
                })
        for pf in base.get("pcb_files") or []:
            nm = pf.get("name") or ""
            if nm:
                views.append({
                    "id": "pcb:" + nm, "kind": "pcb", "label": "PCB · " + nm,
                    "name": nm, "size": pf.get("size") or 0,
                })
        return views

    @staticmethod
    def _pcb_cache_key(pcb_path):
        """Canonicalize PCB paths before using them as cache keys.

        Project files often refer to the same PCB through a relative path,
        an absolute path, or a case-only spelling on Windows.  Treating each
        spelling as a separate cache entry needlessly retains duplicate board
        models and SVGs.  Resolution is non-strict so a helpful parse error
        is still produced for a missing file by the caller.
        """
        try:
            return str(Path(pcb_path).expanduser().resolve())
        except (OSError, RuntimeError, ValueError):
            return os.path.normcase(os.path.abspath(os.fspath(pcb_path)))

    def _load_cached_pcb(self, pcb_path):
        key = self._pcb_cache_key(pcb_path)
        if key in self._pcb_cache:
            return self._pcb_cache[key]
        if key.lower().endswith(".kicad_pcb"):
            from .hw_import import load as load_hw_import
            pcb_model, pcb_svg = load_hw_import(Path(key))
        else:
            budget_token = _OLE_BUDGET.set(_OleReadBudget())
            ole = None
            try:
                ole = OleFileIO(key)
                pcb_model = self._load_pcb(Path(key), ole)
                pcb_svg = _render_pcb(pcb_model)
            finally:
                try:
                    if ole is not None:
                        ole.close()
                except Exception:
                    pass
                _OLE_BUDGET.reset(budget_token)
        # 单块多层大 PCB 的图元与矢量 SVG 可占上百 MB，只保留当前活跃的 1 块 PCB 缓存
        if len(self._pcb_cache) >= 1:
            self._pcb_cache.clear()
        self._pcb_cache[key] = (pcb_model, pcb_svg)
        return pcb_model, pcb_svg

    def _load_pcb_locate_index(self, pcb_path):
        """轻量提取 PCB 元件与焊盘坐标（跳过 Tracks6/Polygons6/Regions6 及几十 MB 的整板 SVG 渲染），
        专供原理图 ↔ PCB 交叉探针毫秒级低内存查询。"""
        key = self._pcb_cache_key(pcb_path)
        if key in self._pcb_cache:
            full_m, _ = self._pcb_cache[key]
            return {"components": full_m.get("components") or [], "pads": full_m.get("pads") or []}
        if key in self._pcb_locate_cache:
            return self._pcb_locate_cache[key]
        if key.lower().endswith(".kicad_pcb"):
            from .hw_import import load as load_hw_import
            km, _ = load_hw_import(Path(key))
            lite = {"components": km.get("components") or [], "pads": km.get("pads") or []}
            if len(self._pcb_locate_cache) >= 2:
                self._pcb_locate_cache.clear()
            self._pcb_locate_cache[key] = lite
            return lite
        budget_token = _OLE_BUDGET.set(_OleReadBudget(total=256 * 1024 * 1024))
        ole = None
        try:
            ole = OleFileIO(key)
            nets = self._pcb_nets(ole)
            components = self._pcb_components(ole)
            pads = self._pcb_pads(ole, {}, [])
        finally:
            try:
                if ole is not None:
                    ole.close()
            except Exception:
                pass
            _OLE_BUDGET.reset(budget_token)
        net_names = [n["name"] for n in nets]
        for pad in pads:
            raw = pad.get("net", -1)
            pad["net_name"] = net_names[raw + 1] if isinstance(raw, int) and 0 <= raw + 1 < len(net_names) else ""
        if len(self._pcb_locate_cache) >= 2:
            self._pcb_locate_cache.clear()
        lite = {"components": components, "pads": pads}
        self._pcb_locate_cache[key] = lite
        return lite

    def select_view(self, view_id):
        """在 .PrjPcb 工程内切换：工程总览 / 指定原理图页 / 关联 PCB（保持整机网表供审查与联动共用）。"""
        if not self.path or not self._base_model:
            raise RuntimeError("尚未打开硬件工程")
        base = self._base_model
        vid = str(view_id or "").strip()
        if not vid or vid == "overview" or base.get("kind") != "project":
            # 切回工程总览时释放重量级整板 PCB 走线/铜皮/SVG 缓存
            self._pcb_cache.clear()
            self.model = base
            self.svg_text = self._base_svg
            self.preview_png = self._base_preview
            self.active_view = "overview" if base.get("kind") == "project" else base.get("kind", "")
            return self.state()
        if vid.startswith("sch:"):
            # 从 PCB 视图切回原理图页时立即释放几十 MB 的整板 PCB 图元与 SVG
            if self._pcb_cache:
                self._pcb_cache.clear()
            target = vid[4:].strip().lower()
            sheet = next((s for s in (base.get("_sheets") or [])
                          if str(s.get("name") or "").lower() == target), None)
            if sheet is None:
                raise RuntimeError("未找到原理图页：%s" % vid[4:])
            sname = sheet["name"]
            if sname not in self._sheet_svg_cache:
                sw, sh = _sch_sheet_size(sheet.get("sheet_props") or {})
                bbox = _sch_bbox(sheet["components"],
                                 sheet["wires"] + (sheet.get("signal_harnesses") or []),
                                 sheet["labels"] + [dict(name=t["text"], **t) for t in (sheet.get("texts") or [])])
                svg = _render_sch(sw, sh, sheet["components"], sheet["wires"],
                                  sheet["labels"], sheet["texts"], sheet.get("sheet_props") or {},
                                  bbox, harnesses=sheet.get("harnesses"),
                                  signal_harnesses=sheet.get("signal_harnesses"),
                                  ports=sheet.get("ports"))
                prev = None
                if sheet.get("path") and os.path.isfile(sheet["path"]):
                    try:
                        ole = OleFileIO(sheet["path"])
                        try:
                            prev = _extract_preview(ole)
                        finally:
                            ole.close()
                    except Exception:
                        prev = None
                while len(self._sheet_svg_cache) >= 3:
                    self._sheet_svg_cache.pop(next(iter(self._sheet_svg_cache)), None)
                self._sheet_svg_cache[sname] = (svg, prev, bbox, sw, sh)
            svg, prev, bbox, sw, sh = self._sheet_svg_cache[sname]
            # 保留整机 sch_netlist 与 sch_texts，令审查和软硬联动不因切页丢失全局视野
            sheet_nets = []
            for n in (base.get("sch_netlist") or {}).get("nets") or []:
                if sname in (n.get("sheets") or []):
                    sheet_nets.append({"name": n.get("name") or "", "count": int(n.get("pin_total") or 0)})
            m = dict(base)
            m.update({
                "kind": "sch",
                "summary": {
                    "type": "SCH", "file": sname,
                    "sheet": "%s · %.1f × %.1f mm" % (_sp(sheet.get("sheet_props") or {}, "SHEETSTYLE", "Sheet"), sw, sh),
                    "components": len(sheet["components"]),
                    "wires": len(sheet["wires"]), "nets": len(sheet_nets),
                },
                "layers": [{"id": 1, "name": sname, "kind": "overlay", "color": "#8fd3a6"}],
                "components": sheet["components"],
                "nets": sheet_nets or base.get("nets", []),
                "outline": bbox, "extents": _bbox_to_ext(bbox),
                "stats": {
                    "components": len(sheet["components"]), "wires": len(sheet["wires"]),
                    "labels": len(sheet["labels"]), "nets": len(sheet_nets),
                    "sheets": len(base.get("_sheets") or []),
                },
            })
            self.model = m
            self.svg_text = svg
            self.preview_png = prev
            self.active_view = "sch:" + sname
            return self.state()
        if vid.startswith("pcb:"):
            target = vid[4:].strip().lower()
            pf = next((x for x in (base.get("pcb_files") or [])
                       if str(x.get("name") or "").lower() == target), None)
            if pf is None or not os.path.isfile(pf.get("path") or ""):
                raise RuntimeError("未找到关联 PCB 文件：%s" % vid[4:])
            pcb_model, pcb_svg = self._load_cached_pcb(pf["path"])
            m = dict(pcb_model)
            if base.get("sch_netlist"):
                m["sch_netlist"] = base["sch_netlist"]
                m["sch_texts"] = base.get("sch_texts") or []
                m["documents"] = base.get("documents") or []
            self.model = m
            self.svg_text = pcb_svg
            self.preview_png = None
            self.active_view = "pcb:" + pf["name"]
            return self.state()
        raise RuntimeError("未知视图：%s" % vid)

    def locate(self, designator="", net=""):
        """原理图 ↔ PCB 交叉探针：查询元件位号或网络在各页原理图及关联 PCB 上的精确坐标。"""
        if not self.path:
            raise RuntimeError("尚未打开硬件文件")
        base = self._base_model or self.model or {}
        des = str(designator or "").strip().upper()
        net_q = str(net or "").strip().upper()
        if not des and not net_q:
            raise RuntimeError("请提供 designator 或 net")
        # 解析网表别名（例如局部去重名 NET#2 -> 原网络名，或某元件引脚连到的网络）
        net_aliases = {net_q} if net_q else set()
        nl = (base.get("sch_netlist") or self.model.get("sch_netlist") or {})
        for n in nl.get("nets") or []:
            names_up = {str(n.get("name") or "").upper()} | {str(a or "").upper() for a in (n.get("aliases") or [])}
            if net_q and net_q in names_up:
                net_aliases |= {x for x in names_up if x}
                # 去掉 #2 后缀的原始网络名以便在 PCB Nets6 中匹配
                for x in list(net_aliases):
                    if "#" in x:
                        net_aliases.add(x.split("#", 1)[0])
        sch_hits = []
        sheets = list(base.get("_sheets") or [])
        if not sheets and (self.model or {}).get("kind") == "sch":
            sheets = [{"name": os.path.basename(self.path),
                       "sheet_props": {}, "components": self.model.get("components") or [],
                       "labels": []}]
        for s in sheets:
            sname = s.get("name") or ""
            vid = ("sch:" + sname) if base.get("kind") == "project" else "sch"
            if des:
                for c in s.get("components") or []:
                    if str(c.get("designator") or "").strip().upper() == des:
                        sch_hits.append({
                            "view": vid, "sheet": sname, "kind": "component",
                            "designator": c.get("designator"), "comment": c.get("comment") or "",
                            "x": c.get("x"), "y": c.get("y"),
                            "x1": c.get("x1"), "y1": c.get("y1"), "x2": c.get("x2"), "y2": c.get("y2"),
                        })
            if net_aliases:
                matched_pins = []
                for n in nl.get("nets") or []:
                    names_up = {str(n.get("name") or "").upper()} | {str(a or "").upper() for a in (n.get("aliases") or [])}
                    if not (names_up & net_aliases) or sname not in (n.get("sheets") or [sname]):
                        continue
                    for p in n.get("pins") or []:
                        if not p.get("sheet") or p.get("sheet") == sname:
                            matched_pins.append(p)
                if matched_pins:
                    comp_map = {str(c.get("designator") or "").upper(): c for c in (s.get("components") or [])}
                    p0 = matched_pins[0]
                    c0 = comp_map.get(str(p0.get("designator") or "").upper()) or {}
                    sch_hits.append({
                        "view": vid, "sheet": sname, "kind": "net",
                        "net": net, "pin_count": len(matched_pins),
                        "designators": sorted({str(p.get("designator") or "") for p in matched_pins if p.get("designator")})[:12],
                        "x": c0.get("x"), "y": c0.get("y"),
                    })
        pcb_hit = None
        pcb_model = None
        pcb_vid = ""
        if (self.model or {}).get("kind") == "pcb":
            pcb_model = self.model
            pcb_vid = self.active_view or "pcb"
        elif base.get("pcb_files"):
            pf0 = base["pcb_files"][0]
            if os.path.isfile(pf0.get("path") or "") and pf0.get("size", 0) > 64:
                try:
                    pcb_model = self._load_pcb_locate_index(pf0["path"])
                    pcb_vid = "pcb:" + pf0["name"]
                except Exception:
                    pcb_model = None
        if pcb_model:
            comp_by_idx = {c["index"]: c for c in (pcb_model.get("components") or []) if c.get("index") is not None}
            comp_hit = None
            if des:
                comp_hit = next((c for c in (pcb_model.get("components") or [])
                                 if str(c.get("designator") or "").strip().upper() == des), None)
            pads_hit = []
            for p in pcb_model.get("pads") or []:
                c = comp_by_idx.get(p.get("component")) or {}
                cdes = str(c.get("designator") or "").strip()
                pnet = str(p.get("net_name") or "").strip()
                if (des and cdes.upper() == des) or (net_aliases and pnet.upper() in net_aliases):
                    pads_hit.append({
                        "designator": cdes, "pad": p.get("name") or "",
                        "net": pnet, "x": round(float(p.get("x") or 0), 3),
                        "y": round(float(p.get("y") or 0), 3), "layer": p.get("layer"),
                    })
            if comp_hit or pads_hit:
                cx = comp_hit["x"] if comp_hit else (sum(p["x"] for p in pads_hit) / len(pads_hit))
                cy = comp_hit["y"] if comp_hit else (sum(p["y"] for p in pads_hit) / len(pads_hit))
                pcb_hit = {
                    "view": pcb_vid,
                    "designator": comp_hit.get("designator") if comp_hit else "",
                    "layer": comp_hit.get("layer") if comp_hit else "",
                    "x": round(float(cx or 0), 3), "y": round(float(cy or 0), 3),
                    "pad_count": len(pads_hit), "pads": pads_hit[:40],
                }
        return {"designator": designator, "net": net, "sch": sch_hits[:30], "pcb": pcb_hit}

    def state(self):
        # 读取时先取快照：/api/hw/close 可能并发把 path 清空
        path = self.path
        if not path:
            return {"open": False}
        m = self.model or {}
        outline = m.get("outline", [])
        if isinstance(outline, list):
            outline = outline[:20000]
        net_counts = {}
        layer_counts = {}
        for key in ("tracks", "vias", "arcs", "fills", "pads", "regions", "polygons", "graphics"):
            for p in m.get(key) or []:
                name = p.get("net_name") or ""
                if name:
                    net_counts[name] = net_counts.get(name, 0) + 1
                lid = p.get("layer")
                if lid:
                    layer_counts[lid] = layer_counts.get(lid, 0) + 1
        # 原理图/工程：网络计数来自网表的连接引脚数
        for net in m.get("nets") or []:
            if isinstance(net, dict) and net.get("count") is not None:
                name = net.get("name") or ""
                if name and name not in net_counts:
                    net_counts[name] = int(net["count"])
        return {
            "open": True,
            "path": path,
            "name": os.path.basename(path),
            "kind": m.get("kind", self.kind),
            "size": os.path.getsize(path) if os.path.exists(path) else 0,
            "summary": m.get("summary", {}),
            "layers": m.get("layers", []),
            "components": m.get("components", [])[:4000],
            "nets": m.get("nets", [])[:4000],
            "net_counts": net_counts,
            "layer_counts": {str(k): v for k, v in layer_counts.items()},
            "outline": outline,
            "extents": m.get("extents", {}),
            "stats": m.get("stats", {}),
            "documents": m.get("documents", []),
            "views": self._available_views(),
            "active_view": self.active_view,
            "has_netlist": bool(m.get("sch_netlist")),
            "has_preview": bool(self.preview_png),
            "has_svg": bool(self.svg_text),
            "warnings": m.get("warnings", []),
        }

    def svg(self):
        text = self.svg_text
        if not self.path or not text:
            raise RuntimeError("尚未打开硬件文件")
        return text

    def preview(self):
        data = self.preview_png
        if not self.path or not data:
            raise RuntimeError("该文件没有内嵌原理图预览")
        return data

    def debug(self):
        """调试接口与 MCU/Flash 候选；结果按当前文件缓存，打开新文件时清空。"""
        path = self.path
        if not path:
            raise RuntimeError("尚未打开硬件文件")
        target_model = self.model
        # 在工程总览下若有主 PCB 且尚未切到单页，用工程模型（或融合主 PCB 焊盘坐标）输出完整接口信息
        if self._debug_cache is None or getattr(self, "_debug_view", None) != self.active_view:
            self._debug_cache = analyze_debug(target_model)
            self._debug_view = self.active_view
        out = dict(self._debug_cache)
        out["path"] = path
        out["name"] = os.path.basename(path)
        return out

    def audit(self):
        """原理图安全审查（基于网表与器件命名的规则式审查）；结果按当前文件缓存。"""
        path = self.path
        if not path:
            raise RuntimeError("尚未打开硬件文件")
        if not (self.model or {}).get("sch_netlist"):
            raise RuntimeError("审查需要带网表的原理图或工程")
        if self._audit_cache is None:
            from . import hwaudit
            self._audit_cache = hwaudit.audit_schematic(self.model)
        out = dict(self._audit_cache)
        out["path"] = path
        out["name"] = os.path.basename(path)
        return out

    def audit_markdown(self):
        from . import hwaudit
        return hwaudit.render_report(self.audit())

    def cross(self, firmware="", rootfs=""):
        """软硬联动：当前板卡 + 固件文件 + 解包目录联合分析（按参数与文件时间戳缓存）。"""
        path = self.path
        if not path:
            raise RuntimeError("尚未打开硬件文件")
        fw = str(firmware or "").strip().strip('"')
        root = str(rootfs or "").strip().strip('"')

        def stamp(p):
            try:
                st = os.stat(p)
                return (int(getattr(st, "st_mtime_ns", 0)), int(st.st_size))
            except OSError:
                return (0, 0)

        key = (path, fw, stamp(fw) if fw else (0, 0), root, stamp(root) if root else (0, 0))
        hit = self._cross_cache.get(key)
        if hit is None:
            from . import cross as crossmod
            hit = crossmod.analyze_cross(self.model, firmware=fw, rootfs=root, debug=self.debug())
            while len(self._cross_cache) >= 4:
                self._cross_cache.pop(next(iter(self._cross_cache)), None)
            self._cross_cache[key] = hit
        out = dict(hit)
        out["path"] = path
        out["name"] = os.path.basename(path)
        return out

    def cross_markdown(self, firmware="", rootfs=""):
        from . import cross as crossmod
        return crossmod.render_report(self.cross(firmware, rootfs))

    def bom_csv(self):
        """把已解析的元件导出为 CSV（UTF-8 BOM，Excel 可直接打开）。"""
        path = self.path
        if not path:
            raise RuntimeError("尚未打开硬件文件")
        comps = list((self.model or {}).get("components") or [])

        def cell(value):
            text = str(value if value is not None else "")
            # 防 CSV 公式注入：元件型号/封装来自外部板图文件，以 = + - @ 开头会被 Excel 当公式
            if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
                return "'" + text
            return text

        def sort_key(c):
            des = str(c.get("designator") or "")
            m = re.match(r"^([A-Za-z_]+)(\d+)", des)
            if m:
                return (m.group(1).upper(), int(m.group(2)), des)
            return ("~", 0, des)

        if self.kind != "pinout":
            comps.sort(key=sort_key)
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        if (self.model or {}).get("kind") == "pinout":
            writer.writerow(["页码", "引脚号", "引脚名", "封装", "其他列"])
            for c in comps:
                for pin in c["pins"]:
                    writer.writerow([c["page"], cell(pin["number"]), cell(pin["name"]),
                                     cell(pin.get("package")), cell(pin["detail"])])
            return "\ufeff" + buf.getvalue()
        writer.writerow(["位号", "型号/值", "封装", "层", "X(mm)", "Y(mm)", "旋转(度)"])
        for c in comps[:20000]:
            writer.writerow([
                cell(c.get("designator")), cell(c.get("comment")),
                cell(c.get("pattern")), cell(c.get("layer")),
                round(float(c.get("x") or 0), 3), round(float(c.get("y") or 0), 3),
                round(float(c.get("rotation") or 0), 2),
            ])
        return "\ufeff" + buf.getvalue()

    # ------------------------------------------------------------------ PCB
    def _load_pcb(self, path, ole):
        warnings = []
        board_props = {}
        if ole.exists("Board6/Data"):
            for props in _len_records(_ole_read(ole, "Board6/Data")):
                if props:
                    board_props = props
                    break
        # 板框：优先 BoardRegions（真实板形），否则 Board6 的 POLYGON
        outline = []
        contours = []
        if ole.exists("BoardRegions/Data"):
            for typ, body in _type_records(_ole_read(ole, "BoardRegions/Data"), {0x0B}):
                pts, props = _region_points(body)
                if pts and (props.get("OBJECTKIND") == "BoardRegion" or props.get("ISBOARDCUTOUT") == "TRUE" or not contours):
                    contours.append(pts)
        if not contours:
            pts = _polygon_points(board_props) if board_props.get("POLYGONTYPE") == "Polygon" else []
            if pts:
                contours.append(pts)
        if contours:
            outline = contours[0]

        tracks = self._pcb_tracks(ole, board_props, warnings)
        vias = self._pcb_vias(ole, warnings)
        arcs = self._pcb_arcs(ole, warnings)
        fills = self._pcb_fills(ole, warnings)
        pads = self._pcb_pads(ole, board_props, warnings)
        regions = self._pcb_regions(ole, board_props, warnings)
        texts = self._pcb_texts(ole, warnings)
        polygons = self._pcb_polygons(ole, warnings)
        nets = self._pcb_nets(ole)
        components = self._pcb_components(ole)

        net_names = [n["name"] for n in nets]
        for prim in tracks + vias + arcs + fills + pads + regions + texts + polygons:
            raw = prim.get("net", -1)
            prim["net_name"] = net_names[raw + 1] if isinstance(raw, int) and 0 <= raw + 1 < len(net_names) else ""

        layers = self._pcb_layers(board_props, tracks + vias + arcs + fills + pads + regions + texts + polygons)
        ext_points = list(outline or [])
        for t in tracks:
            ext_points.extend([(t["x1"], t["y1"]), (t["x2"], t["y2"])])
        for obj in vias + pads + texts:
            ext_points.append((obj["x"], obj["y"]))
        for f in fills:
            ext_points.extend([(f["x1"], f["y1"]), (f["x2"], f["y2"])])
        for obj in regions + polygons:
            ext_points.extend(obj["points"])
        for a in arcs:
            ext_points.extend([(a["x"] - a["r"], a["y"] - a["r"]),
                               (a["x"] + a["r"], a["y"] + a["r"])])
        extents = _bbox([ext_points])
        if not outline and extents:
            outline = _bbox_outline(extents)
            warnings.append("未找到板框，使用图元包围盒作为视图范围")
        if not extents:
            extents = {"x1": 0, "y1": 0, "x2": 100, "y2": 100}
        stats = {
            "tracks": len(tracks), "vias": len(vias), "arcs": len(arcs),
            "fills": len(fills), "pads": len(pads), "regions": len(regions),
            "texts": len(texts), "polygons": len(polygons),
            "components": len(components), "nets": len(nets), "layers": len(layers),
        }
        summary = {
            "type": "PCB",
            "board": "%.1f × %.1f mm" % (extents["x2"] - extents["x1"], extents["y2"] - extents["y1"]),
            "size": "%.1f × %.1f mm" % (extents["x2"] - extents["x1"], extents["y2"] - extents["y1"]),
            "components": len(components), "nets": len(nets),
            "primitives": sum(stats[k] for k in ("tracks", "vias", "arcs", "fills", "pads", "regions", "texts", "polygons")),
        }
        return {
            "kind": "pcb", "summary": summary, "layers": layers,
            "components": components, "nets": nets, "outline": outline,
            "contours": contours, "extents": extents, "stats": stats,
            "tracks": tracks, "vias": vias, "arcs": arcs, "fills": fills,
            "pads": pads, "regions": regions, "texts": texts,
            "polygons": polygons, "warnings": warnings,
        }

    def _pcb_layers(self, board_props, prims):
        counts = {}
        for p in prims:
            lid = p.get("layer", 0)
            if isinstance(lid, int) and lid > 0:
                counts[lid] = counts.get(lid, 0) + 1
        cache = _v9_layers(board_props)
        stack = _copper_stack(board_props)
        keep = []

        def add(lid):
            if lid and 1 <= lid <= 82 and lid not in keep:
                keep.append(lid)

        # 铜层：层栈顺序优先，其次是带图元但不在栈里的层
        for lid in stack:
            add(lid)
        for lid in range(1, 33):
            if counts.get(lid):
                add(lid)
        # 丝印/阻焊/助焊/钻孔属于标准层，即使没有图元也应在图层栏出现
        for lid in (33, 34, 35, 36, 37, 38, 55, 56, 73, 74):
            add(lid)
        # 内电层：有图元或 Altium 标记为已使用
        for lid in range(39, 55):
            d = cache.get(lid)
            if counts.get(lid) or (d and d.get("used")):
                add(lid)
        # 机械层：启用或有图元
        for lid in range(57, 73):
            d = cache.get(lid)
            if counts.get(lid) or _mech_enabled(board_props, lid, d) or (d and d.get("used")):
                add(lid)

        stack_pos = {lid: i for i, lid in enumerate(stack)}

        def sort_key(lid):
            if lid in stack_pos:
                return (0, stack_pos[lid])
            if 1 <= lid <= 32:
                return (0, 100 + lid)
            if 39 <= lid <= 54:
                return (1, lid)
            if 33 <= lid <= 38:
                return (2, lid)
            if 55 <= lid <= 56:
                return (3, lid)
            if 57 <= lid <= 72:
                return (4, lid)
            return (5, lid)

        out = []
        for lid in sorted(keep, key=sort_key):
            d = cache.get(lid) or {}
            name = (d.get("name") or board_props.get("LAYER%dNAME" % lid)
                    or DEFAULT_LAYER_NAMES.get(lid) or "Layer %d" % lid)
            out.append({
                "id": lid, "name": name,
                "kind": _layer_kind(lid), "color": _layer_color(lid),
                "used": bool(counts.get(lid) or d.get("used")),
            })
        return out

    def _pcb_tracks(self, ole, board_props, warnings):
        if not ole.exists("Tracks6/Data"):
            return []
        out = []
        for typ, body in _type_records(_ole_read(ole, "Tracks6/Data"), {0x04}):
            if len(body) < 33:
                continue
            out.append({
                "layer": _u8(body, 0), "net": _i16(body, 3, -1),
                "component": _i16(body, 7, -1),
                "x1": _bmil(_i32(body, 13)), "y1": _bmil(_i32(body, 17)),
                "x2": _bmil(_i32(body, 21)), "y2": _bmil(_i32(body, 25)),
                "width": max(0.0, _bmil(_i32(body, 29))),
            })
        return out

    def _pcb_vias(self, ole, warnings):
        if not ole.exists("Vias6/Data"):
            return []
        out = []
        for typ, body in _type_records(_ole_read(ole, "Vias6/Data"), {0x03}):
            if len(body) < 29:
                continue
            out.append({
                "layer": 74, "net": _i16(body, 3, -1),
                "x": _bmil(_i32(body, 13)), "y": _bmil(_i32(body, 17)),
                "diameter": max(0.0, _bmil(_i32(body, 21))),
                "hole": max(0.0, _bmil(_i32(body, 25))),
            })
        return out

    def _pcb_arcs(self, ole, warnings):
        if not ole.exists("Arcs6/Data"):
            return []
        out = []
        for typ, body in _type_records(_ole_read(ole, "Arcs6/Data"), {0x01}):
            if len(body) < 45:
                continue
            out.append({
                "layer": _u8(body, 0), "net": _i16(body, 3, -1),
                "x": _bmil(_i32(body, 13)), "y": _bmil(_i32(body, 17)),
                "r": max(0.0, _bmil(_i32(body, 21))),
                "sa": _f64(body, 25), "ea": _f64(body, 33),
                "width": max(0.0, _bmil(_i32(body, 41))),
            })
        return out

    def _pcb_fills(self, ole, warnings):
        if not ole.exists("Fills6/Data"):
            return []
        out = []
        for typ, body in _type_records(_ole_read(ole, "Fills6/Data"), {0x06}):
            if len(body) < 37:
                continue
            out.append({
                "layer": _u8(body, 0), "net": _i16(body, 3, -1),
                "x1": _bmil(_i32(body, 13)), "y1": _bmil(_i32(body, 17)),
                "x2": _bmil(_i32(body, 21)), "y2": _bmil(_i32(body, 25)),
                "rotation": _f64(body, 29),
            })
        return out

    def _pcb_pads(self, ole, board_props, warnings):
        if not ole.exists("Pads6/Data"):
            return []
        data = _ole_read(ole, "Pads6/Data")
        out = []
        pos = 0
        guard = 0
        while pos + 10 < len(data) and guard < 100000:
            guard += 1
            if data[pos] != 0x02:
                pos += 1
                continue
            tpos = pos + 1
            blocks = []
            bad = False
            for _ in range(6):
                if tpos + 4 > len(data):
                    bad = True
                    break
                ln = _u32(data, tpos)
                if ln < 0 or tpos + 4 + ln > len(data):
                    bad = True
                    break
                blocks.append(data[tpos + 4:tpos + 4 + ln])
                tpos += 4 + ln
            if bad or len(blocks) < 6:
                pos += 1
                continue
            starts4 = pos + 5 + sum(4 + len(b) for b in blocks[:4])
            base = starts4 - 23
            if base < 0 or base + 90 > len(data):
                pos = max(pos + 1, tpos)
                continue
            name = _text(blocks[0][1:]) if blocks[0] else ""
            out.append({
                "name": name,
                "layer": _u8(data, base + 23),
                "net": _i16(data, base + 26, -1),
                "component": _i16(data, base + 30, -1),
                "x": _bmil(_i32(data, base + 36)),
                "y": _bmil(_i32(data, base + 40)),
                "w": max(0.0, _bmil(_i32(data, base + 44))),
                "h": max(0.0, _bmil(_i32(data, base + 48))),
                "hole": max(0.0, _bmil(_i32(data, base + 68))),
                "shape": _u8(data, base + 72, 1),
                "rotation": _f64(data, base + 75),
                "plated": bool(_u8(data, base + 83, 1)),
            })
            pos = tpos
        return out

    def _pcb_regions(self, ole, board_props, warnings):
        if not ole.exists("Regions6/Data"):
            return []
        out = []
        for typ, body in _type_records(_ole_read(ole, "Regions6/Data"), {0x0B}):
            pts, props = _region_points(body)
            if not pts:
                continue
            layer_name = (props.get("V7_LAYER") or props.get("LAYER") or "").strip()
            layer = _layer_id_by_name(board_props, layer_name)
            out.append({
                "layer": layer, "net": _safe_int(props.get("NET"), -1),
                "points": pts, "name": props.get("NAME", ""),
                "kind": props.get("KIND", ""),
            })
        return out

    def _pcb_texts(self, ole, warnings):
        if not ole.exists("Texts6/Data"):
            return []
        data = _ole_read(ole, "Texts6/Data")
        out = []
        pos = 0
        guard = 0
        while pos + 5 <= len(data) and guard < 100000:
            guard += 1
            if data[pos] != 0x05:
                pos += 1
                continue
            fontlen = _u32(data, pos + 1)
            body = pos + 5
            if fontlen <= 0 or body + fontlen + 4 > len(data):
                break
            textlen = _u32(data, body + fontlen)
            if textlen <= 0 or textlen > 2000000 or body + fontlen + 4 + textlen > len(data):
                pos = body + fontlen + 4
                continue
            raw = data[body + fontlen + 5:body + fontlen + 4 + textlen]
            text = _text(raw)
            out.append({
                "layer": _u8(data, body, 33),
                "x": _bmil(_i32(data, body + 13)),
                "y": _bmil(_i32(data, body + 17)),
                "height": max(0.0, _bmil(_i32(data, body + 21))),
                "rotation": _f64(data, body + 27),
                "text": text,
                "component": _i16(data, body + 7, -1),
                # 记录标志：+40 为注释文字（受元件 COMMENTON 控制），+35 为镜像（底面向）
                "is_comment": bool(_u8(data, body + 40, 0)),
                "mirror": bool(_u8(data, body + 35, 0)),
            })
            pos = body + fontlen + 4 + textlen
        return out

    def _pcb_polygons(self, ole, warnings):
        if not ole.exists("Polygons6/Data"):
            return []
        out = []
        for props in _len_records(_ole_read(ole, "Polygons6/Data")):
            pts = _polygon_points(props)
            if not pts:
                continue
            out.append({
                "layer": _layer_id_by_name({}, props.get("LAYER", "TOP")),
                "net": _safe_int(props.get("NET"), -1),
                "points": pts, "name": props.get("NAME", ""),
                "solid": props.get("HATCHSTYLE", "") == "Solid",
            })
        return out

    def _pcb_nets(self, ole):
        out = []
        if ole.exists("Nets6/Data"):
            for props in _len_records(_ole_read(ole, "Nets6/Data")):
                name = props.get("NAME", "")
                if name:
                    out.append({"name": name})
        return out

    def _pcb_components(self, ole):
        out = []
        if not ole.exists("Components6/Data"):
            return out
        for idx, props in enumerate(_len_records(_ole_read(ole, "Components6/Data"))):
            des = props.get("SOURCEDESIGNATOR") or props.get("DESIGNATOR") or ""
            out.append({
                "index": idx,
                "designator": des,
                "pattern": props.get("PATTERN") or props.get("FOOTPRINT") or "",
                "comment": props.get("COMMENT") or props.get("SOURCELIBREFERENCE") or "",
                "x": _num(props.get("X")), "y": _num(props.get("Y")),
                "layer": props.get("LAYER") or "TOP",
                "rotation": _safe_float(props.get("ROTATION")),
                # 位号/注释文字的显示开关：Altium 中为 FALSE 时默认不显示在画布上
                "name_on": props.get("NAMEON") or "",
                "comment_on": props.get("COMMENTON") or "",
            })
        return out

    # ------------------------------------------------------------------ SCH
    def _load_sch(self, path, ole):
        warnings = []
        data = _sch_sheet_data(path, ole)
        sheet_props = data["sheet_props"]
        sheet_w, sheet_h = _sch_sheet_size(sheet_props)
        components = data["components"]
        wires, labels, texts = data["wires"], data["labels"], data["texts"]
        bbox = _sch_bbox(components, wires, labels)
        preview = _extract_preview(ole)
        if preview is None:
            warnings.append("没有内嵌预览图，使用简化矢量图；复杂图形可能与 Altium 显示略有差异")
        svg = _render_sch(sheet_w, sheet_h, components, wires, labels, texts, sheet_props, bbox,
                          harnesses=data.get("harnesses"),
                          signal_harnesses=data.get("signal_harnesses"),
                          ports=data.get("ports"))
        netlist = build_sch_netlist([data])
        warnings.extend(netlist.get("warnings") or [])
        nets = _nets_from_netlist(netlist)
        summary = {
            "type": "SCH",
            "sheet": "%s · %.3f × %.3f mm" % (_sp(sheet_props, "SHEETSTYLE", "?"), sheet_w, sheet_h),
            "components": len(components), "wires": len(wires),
            "labels": len(labels), "nets": len(nets),
            "title": _sp(sheet_props, "TITLE", ""),
            "revision": _sp(sheet_props, "REVISION", ""),
            "file": os.path.basename(str(path)),
        }
        layers = [
            {"id": 1, "name": "原理图", "kind": "overlay", "color": "#8fd3a6"},
        ]
        stats = {"components": len(components), "wires": len(wires),
                 "labels": len(labels), "texts": len(texts),
                 "nets": len(nets), "pins": int((netlist.get("stats") or {}).get("pins") or 0)}
        return ({
            "kind": "sch", "summary": summary, "layers": layers,
            "components": components, "nets": nets,
            "outline": bbox, "extents": _bbox_to_ext(bbox), "stats": stats,
            "warnings": warnings,
            "sch_netlist": netlist, "sch_texts": _sch_audit_texts([data]),
        }, preview, svg)


def _safe_int(v, default=-1):
    try:
        return int(float(str(v).strip().replace("mil", "")))
    except Exception:
        return default


def _safe_float(v, default=0.0):
    try:
        return float(str(v).strip().replace("mil", "").replace("mm", ""))
    except Exception:
        return default


def _layer_id_by_name(board_props, name):
    s = str(name or "").strip().upper()
    aliases = {
        "TOP": 1, "TOP LAYER": 1, "BOTTOM": 32, "BOTTOM LAYER": 32,
        "TOPOVERLAY": 33, "TOP OVERLAY": 33, "BOTTOMOVERLAY": 34,
        "BOTTOM OVERLAY": 34, "TOPPASTE": 35, "BOTTOMPASTE": 36,
        "TOPSOLDER": 37, "BOTTOMSOLDER": 38, "KEEPOUT": 56,
        "KEEP-OUT LAYER": 56, "MULTILAYER": 74, "MULTI-LAYER": 74,
    }
    if s in aliases:
        return aliases[s]
    m = re.match(r"MID(?:-LAYER)?\s*(\d+)", s)
    if m:
        return int(m.group(1)) + 1
    m = re.match(r"INTERNAL\s*PLANE\s*(\d+)", s)
    if m:
        return int(m.group(1)) + 38
    m = re.match(r"MECHANICAL\s*(\d+)", s)
    if m:
        return int(m.group(1)) + 56
    m = re.match(r"LAYER\s*(\d+)", s)
    if m:
        return int(m.group(1))
    for lid in range(1, 83):
        if board_props.get("LAYER%dNAME" % lid, "").upper() == s:
            return lid
    return 1


def _bbox(groups):
    xs = []
    ys = []
    for group in groups:
        for p in group or []:
            if not p or len(p) < 2:
                continue
            xs.append(p[0])
            ys.append(p[1])
    if not xs:
        return None
    x1, x2 = min(xs), max(xs)
    y1, y2 = min(ys), max(ys)
    return {"x1": x1, "y1": y1, "x2": x2, "y2": y2}


def _bbox_to_ext(b):
    if not b:
        return {}
    return b


def _bbox_outline(b):
    return [(b["x1"], b["y1"]), (b["x2"], b["y1"]), (b["x2"], b["y2"]), (b["x1"], b["y2"])]


def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").
            replace(">", "&gt;").replace('"', "&quot;"))


def _layer_group(layer_id, layers):
    info = next((l for l in layers if l["id"] == layer_id), None)
    if not info:
        info = {"id": layer_id, "name": "Layer %d" % layer_id,
                "kind": "other", "color": _layer_color(layer_id)}
    return info


_PCB_TEXT_SCALE = 1.45  # Altium 字高是大写高度；Consolas 字宽 0.55em，放大后接近 Altium 笔画字体字宽（约 0.8×字高）


def _pcb_text_value(raw, comp):
    """解析 PCB 文字里的特殊字符串（.Designator/.Comment 等），返回最终显示文本。"""
    s = str(raw or "").strip()
    if not s:
        return ""
    if comp and s.startswith("."):
        key = s.lstrip(".").strip().lower()
        if key == "designator":
            s = str(comp.get("designator") or "").strip()
        elif key in ("comment", "value"):
            s = str(comp.get("comment") or "").strip()
        elif key in ("footprint", "pattern"):
            s = str(comp.get("pattern") or "").strip()
    return s


def _pcb_text_svg(t, text, X, Y, comp_name="", hidden=False):
    """渲染一条 PCB 文字：以坐标为中心、统一成可读方向（0/180 水平，90/270 垂直），多行拆成 tspan。"""
    lines = [ln.strip() for ln in re.split(r"\r\n|\r|\n", text) if ln.strip()]
    if not lines:
        return ""
    lines = [ln[:120] for ln in lines[:8]]
    fs = max(0.25, float(t.get("height") or 1.0) * _PCB_TEXT_SCALE)
    col = _layer_color(t["layer"])
    rot = float(t.get("rotation") or 0) % 360.0
    # 部分导出工具把同方向文字存成 0/180 或 90/270：统一成水平/垂直可读方向，避免倒置
    if rot <= 1.0 or abs(rot - 180.0) <= 1.0 or rot >= 359.0:
        rot = 0.0
    elif abs(rot - 90.0) <= 1.0 or abs(rot - 270.0) <= 1.0:
        rot = 90.0
    cx, cy = X(t["x"]), Y(t["y"])
    line_h = fs * 1.18
    y0 = cy - (len(lines) - 1) * line_h / 2.0
    attrs = ('class="%s" fill="%s" font-size="%.3f" text-anchor="middle" '
             'dominant-baseline="central"' % ("hwtext hwhidden" if hidden else "hwtext", col, fs))
    if comp_name:
        attrs += ' data-comp="%s"' % _esc(comp_name)
    if rot:
        attrs += ' transform="rotate(%.2f %.3f %.3f)"' % (-rot, cx, cy)
    if len(lines) == 1:
        return '<text x="%.3f" y="%.3f" %s>%s</text>' % (cx, y0, attrs, _esc(lines[0]))
    spans = "".join('<tspan x="%.3f" y="%.3f">%s</tspan>' % (cx, y0 + i * line_h, _esc(ln))
                    for i, ln in enumerate(lines))
    return '<text %s>%s</text>' % (attrs, spans)


def _render_pcb(m):
    ext = m["extents"]
    minx, maxx = ext["x1"], ext["x2"]
    miny, maxy = ext["y1"], ext["y2"]
    if maxx - minx < 1:
        maxx = minx + 1
    if maxy - miny < 1:
        maxy = miny + 1
    pad = max(1.0, max(maxx - minx, maxy - miny) * 0.04)
    minx -= pad
    maxx += pad
    miny -= pad
    maxy += pad
    w = maxx - minx
    h = maxy - miny
    def X(x):
        return round(x - minx, 4)
    def Y(y):
        return round(maxy - y, 4)
    layers = m["layers"]
    out = []
    out.append('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.3f %.3f" '
               'preserveAspectRatio="xMidYMid meet" class="hwsvg" data-coord="board" '
               'data-min-x="%.4f" data-max-y="%.4f">' % (w, h, minx, maxy))
    out.append('<defs><clipPath id="boardClip"><path d="%s" fill-rule="evenodd"/></clipPath></defs>' %
               _poly_path(m.get("contours") or [m.get("outline") or []], X, Y))
    out.append('<style>'
               '.hwsvg{background:#0b1013}'
               '.hwsvg text{font-family:Consolas,monospace}'
               '.hwsvg .hwtext{paint-order:stroke;stroke:#0b1013;stroke-width:.16em;stroke-opacity:.78;stroke-linejoin:round}'
               '.hwsvg .hwhidden{display:none}'
               '.hwsvg.hwshowhidden .hwhidden{display:inline}'
               '.hwsvg .board{fill:#101a1e;stroke:#8fd3a6;stroke-width:.18}'
               '.hwsvg .hwLayer{transition:opacity .12s}'
               '</style>')
    out.append('<rect x="0" y="0" width="%.3f" height="%.3f" fill="#0b1013"/>' % (w, h))
    contours = m.get("contours") or []
    if contours:
        out.append('<path class="board" d="%s" fill-rule="evenodd"/>' % _poly_path(contours, X, Y))
    else:
        out.append('<rect class="board" x="%.3f" y="%.3f" width="%.3f" height="%.3f"/>' %
                   (X(m["extents"]["x1"]), Y(m["extents"]["y2"]),
                    m["extents"]["x2"] - m["extents"]["x1"], m["extents"]["y2"] - m["extents"]["y1"]))
    # 先画铜/丝印/机械，再画孔和元件文字
    groups = {}
    comp_by_idx = {c["index"]: c for c in m["components"] if c.get("index") is not None}
    comp_des = {i: (c.get("designator") or "") for i, c in comp_by_idx.items()}
    def add(lid, body):
        groups.setdefault(int(lid or 1), []).append(body)

    for t in m["tracks"]:
        col = _layer_color(t["layer"])
        cname = comp_des.get(t.get("component"), "")
        add(t["layer"], '<line data-net="%s" data-comp="%s" x1="%.3f" y1="%.3f" x2="%.3f" y2="%.3f" stroke="%s" '
                        'stroke-width="%.3f" stroke-linecap="round"/>' %
            (_esc(t.get("net_name", "")), _esc(cname), X(t["x1"]), Y(t["y1"]), X(t["x2"]), Y(t["y2"]),
             col, max(0.03, t["width"])))
    for a in m["arcs"]:
        col = _layer_color(a["layer"])
        p1 = (a["x"] + a["r"] * math.cos(math.radians(a["sa"])),
              a["y"] + a["r"] * math.sin(math.radians(a["sa"])))
        delta = (a["ea"] - a["sa"]) % 360.0 or 360.0
        p2 = (a["x"] + a["r"] * math.cos(math.radians(a["sa"] + delta)),
              a["y"] + a["r"] * math.sin(math.radians(a["sa"] + delta)))
        large = 1 if delta > 180 else 0
        add(a["layer"], '<path data-net="%s" d="M %.3f %.3f A %.3f %.3f 0 %d 0 %.3f %.3f" fill="none" '
                        'stroke="%s" stroke-width="%.3f" stroke-linecap="round"/>' %
            (_esc(a.get("net_name", "")), X(p1[0]), Y(p1[1]), abs(a["r"]), abs(a["r"]), large,
             X(p2[0]), Y(p2[1]), col, max(0.03, a["width"])))
    for poly in m["polygons"]:
        pts = " ".join("%.3f,%.3f" % (X(x), Y(y)) for x, y in poly["points"])
        col = _layer_color(poly["layer"])
        add(poly["layer"], '<polygon data-net="%s" points="%s" fill="%s" fill-opacity="%.2f" stroke="%s" stroke-width="0.05"/>' %
            (_esc(poly.get("net_name", "")), pts, col, 0.42 if poly.get("solid") else 0.12, col))
    for r in m["regions"]:
        pts = " ".join("%.3f,%.3f" % (X(x), Y(y)) for x, y in r["points"])
        col = _layer_color(r["layer"])
        add(r["layer"], '<polygon data-net="%s" points="%s" fill="%s" fill-opacity="0.30" stroke="%s" stroke-width="0.04"/>' %
            (_esc(r.get("net_name", "")), pts, col, col))
    for f in m["fills"]:
        x1, x2, y1, y2 = X(f["x1"]), X(f["x2"]), Y(f["y1"]), Y(f["y2"])
        cx, cy = (x1 + x2) / 2, (y1 + y2) / 2
        pts = "%.3f,%.3f %.3f,%.3f %.3f,%.3f %.3f,%.3f" % (x1, y1, x2, y1, x2, y2, x1, y2)
        add(f["layer"], '<polygon data-net="%s" points="%s" fill="%s" fill-opacity="0.45" transform="rotate(%.2f %.3f %.3f)"/>' %
            (_esc(f.get("net_name", "")), pts, _layer_color(f["layer"]), -f.get("rotation", 0), cx, cy))
    for v in m["vias"]:
        col = "#f0b45a"
        r = max(0.08, v["diameter"] / 2)
        add(74, '<circle data-net="%s" cx="%.3f" cy="%.3f" r="%.3f" fill="%s"/>' %
            (_esc(v.get("net_name", "")), X(v["x"]), Y(v["y"]), r, col))
        if v["hole"] > 0:
            add(74, '<circle cx="%.3f" cy="%.3f" r="%.3f" fill="#0b1013"/>' %
                (X(v["x"]), Y(v["y"]), max(0.03, v["hole"] / 2)))
    for p in m["pads"]:
        lid = p["layer"] if p["layer"] else 1
        col = "#f0b45a" if lid == 74 else _layer_color(lid)
        body = _pad_svg(p, X, Y, col)
        cname = comp_des.get(p.get("component"), "")
        if p.get("kicad_pad"):
            body = '<g data-comp="%s" data-net="%s">%s</g>' % (_esc(cname), _esc(p.get("net_name", "")), body)
        elif cname:
            body = '<g data-comp="%s">%s</g>' % (_esc(cname), body)
        add(lid, body)
    # Texts6 已包含真实丝印/装配文字（含位号、型号、引脚号与 .Designator 等特殊字符串）：
    # 解析后按真实位置渲染；受元件 NAMEON/COMMENTON 控制而隐藏的标注默认不显示（可在界面切换查看）
    annotated, resolved_all = set(), set()
    for t in m["texts"]:
        ci = t.get("component")
        comp = comp_by_idx.get(ci) if isinstance(ci, int) and ci >= 0 else None
        raw = str(t.get("text") or "").strip()
        hidden = False
        if comp is not None:
            des = str(comp.get("designator") or "").strip()
            com = str(comp.get("comment") or "").strip()
            name_off = str(comp.get("name_on") or "").upper() == "FALSE"
            comment_off = str(comp.get("comment_on") or "").upper() == "FALSE"
            if (t.get("is_comment") or (com and raw == com)) and comment_off:
                hidden = True
            elif des and raw == des and name_off:
                hidden = True
        text = _pcb_text_value(t.get("text"), comp)
        if not text:
            continue
        resolved_all.add(text)
        if comp is not None:
            annotated.add(ci)
        cname = comp_des.get(ci, "") if isinstance(ci, int) and ci >= 0 else ""
        node = _pcb_text_svg(t, text, X, Y, cname, hidden)
        if node:
            add(t["layer"], node)
    for c in m["components"]:
        des = str(c.get("designator") or "").strip()
        if not des or c.get("index") in annotated or des in resolved_all:
            continue
        add(33, '<text class="hwtext" data-comp="%s" x="%.3f" y="%.3f" font-size="0.9" fill="#f3e8b0" '
                'text-anchor="middle" dominant-baseline="central">%s</text>' %
            (_esc(des), X(c["x"]), Y(c["y"]), _esc(des)))
    # 图层顺序：底层先画，顶层最后
    order = sorted(groups.keys(), key=lambda x: (x not in (32, 2, 39), x))
    for lid in order:
        info = _layer_group(lid, layers)
        out.append('<g class="hwLayer" data-layer="%d" data-name="%s">' %
                   (lid, _esc(info["name"])))
        out.extend(groups[lid])
        out.append('</g>')
    out.append('</svg>')
    return "".join(out)


def _poly_path(contours, X, Y):
    d = []
    for pts in contours:
        if not pts:
            continue
        d.append("M %.3f %.3f" % (X(pts[0][0]), Y(pts[0][1])))
        for x, y in pts[1:]:
            d.append("L %.3f %.3f" % (X(x), Y(y)))
        d.append("Z")
    return " ".join(d)


def _pad_svg(p, X, Y, color):
    x, y = X(p["x"]), Y(p["y"])
    w, h = max(0.02, p["w"]), max(0.02, p["h"])
    rot = -float(p.get("rotation") or 0)
    shape = p.get("shape", 1)
    if shape == 1 or (shape not in (2, 3, 9) and abs(w - h) < 1e-6):
        body = '<ellipse cx="%.3f" cy="%.3f" rx="%.3f" ry="%.3f" fill="%s"/>' % (x, y, w / 2, h / 2, color)
    elif shape == 3:
        pts = _octagon(x, y, w / 2, h / 2)
        body = '<polygon points="%s" fill="%s" transform="rotate(%.2f %.3f %.3f)"/>' % (pts, color, rot, x, y)
        rot = 0
    elif shape == 9:
        body = '<rect x="%.3f" y="%.3f" width="%.3f" height="%.3f" rx="%.3f" fill="%s"/>' % (
            x - w / 2, y - h / 2, w, h, min(w, h) * 0.2, color)
    else:
        body = '<rect x="%.3f" y="%.3f" width="%.3f" height="%.3f" fill="%s"/>' % (
            x - w / 2, y - h / 2, w, h, color)
    if rot:
        body = body.replace("/>", ' transform="rotate(%.2f %.3f %.3f)"/>' % (rot, x, y))
    if p.get("hole", 0) > 0:
        body += '<circle cx="%.3f" cy="%.3f" r="%.3f" fill="#0b1013"/>' % (x, y, max(0.03, p["hole"] / 2))
    return body


def _octagon(cx, cy, rx, ry):
    pts = []
    for i in range(8):
        a = math.radians(22.5 + i * 45)
        pts.append("%.3f,%.3f" % (cx + rx * math.cos(a), cy + ry * math.sin(a)))
    return " ".join(pts)


# ------------------------------------------------------------------ SCH helpers
SCH_STYLES = {
    0: ("A4", 1150, 760), 1: ("A3", 1550, 1110), 2: ("A2", 2230, 1570),
    3: ("A1", 3150, 2230), 4: ("A0", 4460, 3150), 5: ("A", 950, 750),
    6: ("B", 1500, 950), 7: ("C", 2000, 1500), 8: ("D", 3200, 2000),
    9: ("E", 4200, 3200), 10: ("Letter", 1100, 850), 11: ("Legal", 1400, 850),
    12: ("Tabloid", 1700, 1100),
}


def _sch_sheet_size(props):
    style = _sint(props, "SHEETSTYLE", 0)
    _, w, h = SCH_STYLES.get(style, ("A4", 1150, 760))
    if _sbool(props, "USECUSTOMSHEET"):
        w = _sint(props, "CUSTOMX", w)
        h = _sint(props, "CUSTOMY", h)
    if _sint(props, "WORKSPACEORIENTATION", 0):
        w, h = h, w
    return w * SCH_UNIT_MM, h * SCH_UNIT_MM


def _walk(objs):
    for obj in objs:
        yield obj
        yield from _walk(obj.get("children") or [])


def _sch_components(objs):
    out = []
    for obj in _walk(objs):
        p = obj["props"]
        if _sint(p, "RECORD", -1) != 1:
            continue
        rows = list(_walk(obj.get("children") or []))
        designator = ""
        comment = ""
        label_pos = None
        comment_pos = None
        pins = []
        prims = []
        prim_pts = []
        for child in rows:
            cp = child["props"]
            rec = _sint(cp, "RECORD", -1)
            if rec == 34 and not designator:
                designator = _sp(cp, "TEXT") or _sp(cp, "NAME")
                if designator:
                    label_pos = (_sxy(cp, "LOCATION.X", "LOCATION.X_FRAC"),
                                 _sxy(cp, "LOCATION.Y", "LOCATION.Y_FRAC"))
            elif rec == 41:
                name = _sp(cp, "NAME").lower()
                if name in ("comment", "value", "partnumber") and not comment:
                    comment = _sp(cp, "TEXT") or _sp(cp, "VALUE")
                    if comment:
                        comment_pos = (_sxy(cp, "LOCATION.X", "LOCATION.X_FRAC"),
                                       _sxy(cp, "LOCATION.Y", "LOCATION.Y_FRAC"))
            elif rec == 2:
                px = _sxy(cp, "LOCATION.X", "LOCATION.X_FRAC")
                py = _sxy(cp, "LOCATION.Y", "LOCATION.Y_FRAC")
                plen = _sint(cp, "PINLENGTH", 0) * SCH_UNIT_MM
                cong = _sint(cp, "PINCONGLOMERATE", 0)
                angle = (cong & 3) * 90
                dx, dy = math.cos(math.radians(angle)) * plen, math.sin(math.radians(angle)) * plen
                pins.append({
                    "name": _sp(cp, "NAME"), "number": _sp(cp, "DESIGNATOR"),
                    "x": px, "y": py, "x2": px + dx, "y2": py + dy,
                })
                prim_pts.append((px, py))
                prim_pts.append((px + dx, py + dy))
            elif rec == 13:
                x1 = _sxy(cp, "LOCATION.X", "LOCATION.X_FRAC")
                y1 = _sxy(cp, "LOCATION.Y", "LOCATION.Y_FRAC")
                x2 = _sxy(cp, "CORNER.X", "CORNER.X_FRAC")
                y2 = _sxy(cp, "CORNER.Y", "CORNER.Y_FRAC")
                prims.append({"t": "line", "x1": x1, "y1": y1, "x2": x2, "y2": y2})
                prim_pts.extend([(x1, y1), (x2, y2)])
            elif rec in (6, 7):
                n = _sint(cp, "LOCATIONCOUNT", 0)
                pts = [(_sxy(cp, "X%d" % i, "X%d_FRAC" % i),
                        _sxy(cp, "Y%d" % i, "Y%d_FRAC" % i))
                       for i in range(1, min(n, 2000) + 1)]
                if len(pts) >= 2:
                    prims.append({"t": "poly", "pts": pts, "fill": rec == 7})
                    prim_pts.extend(pts)
            elif rec in (12, 14):
                x1 = _sxy(cp, "LOCATION.X", "LOCATION.X_FRAC")
                y1 = _sxy(cp, "LOCATION.Y", "LOCATION.Y_FRAC")
                x2 = _sxy(cp, "CORNER.X", "CORNER.X_FRAC")
                y2 = _sxy(cp, "CORNER.Y", "CORNER.Y_FRAC")
                prims.append({"t": "rect", "x1": x1, "y1": y1, "x2": x2, "y2": y2})
                prim_pts.extend([(x1, y1), (x2, y2)])
            elif rec == 10:
                cx = _sxy(cp, "LOCATION.X", "LOCATION.X_FRAC")
                cy = _sxy(cp, "LOCATION.Y", "LOCATION.Y_FRAC")
                rx = abs(_sxy(cp, "CORNER.X", "CORNER.X_FRAC") - cx)
                ry = abs(_sxy(cp, "CORNER.Y", "CORNER.Y_FRAC") - cy)
                prims.append({"t": "ellipse", "x": cx, "y": cy, "rx": rx, "ry": ry})
                prim_pts.extend([(cx - rx, cy - ry), (cx + rx, cy + ry)])
        if not designator:
            designator = _sp(p, "DESIGNATOR") or _sp(p, "SOURCEDESIGNATOR")
        if not comment:
            comment = _sp(p, "COMMENT") or _sp(p, "COMPONENTDESCRIPTION")
        loc = (_sxy(p, "LOCATION.X", "LOCATION.X_FRAC"),
               _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC"))
        if loc != (0.0, 0.0):
            prim_pts.append(loc)
        if prim_pts:
            b = _bbox([prim_pts])
            x1, y1, x2, y2 = b["x1"], b["y1"], b["x2"], b["y2"]
            if x2 - x1 < 1.0:
                x1 -= 0.5
                x2 += 0.5
            if y2 - y1 < 1.0:
                y1 -= 0.5
                y2 += 0.5
        else:
            x1 = x2 = loc[0]
            y1 = y2 = loc[1]
        out.append({
            "designator": designator, "comment": comment,
            "pattern": _sp(p, "LIBREFERENCE") or _sp(p, "FOOTPRINT"),
            "x": round((x1 + x2) / 2, 2), "y": round((y1 + y2) / 2, 2),
            "x1": round(x1, 2), "y1": round(y1, 2), "x2": round(x2, 2), "y2": round(y2, 2),
            "label_x": round(label_pos[0], 2) if label_pos else None,
            "label_y": round(label_pos[1], 2) if label_pos else None,
            "comment_x": round(comment_pos[0], 2) if comment_pos else None,
            "comment_y": round(comment_pos[1], 2) if comment_pos else None,
            "layer": "TOP", "rotation": 0, "prims": prims[:1200], "pins": pins[:400],
        })
    return out


def _sch_wires_labels(objs):
    wires, labels, texts = [], [], []
    for obj in _walk(objs):
        p = obj["props"]
        rec = _sint(p, "RECORD", -1)
        if rec == 27:
            n = _sint(p, "LOCATIONCOUNT", 0)
            pts = []
            for i in range(1, min(n, 2000) + 1):
                pts.append((_sxy(p, "X%d" % i, "X%d_FRAC" % i),
                            _sxy(p, "Y%d" % i, "Y%d_FRAC" % i)))
            if len(pts) >= 2:
                wires.append({"points": pts, "color": _sp(p, "COLOR", "")})
        elif rec in (25, 17, 18, 4):
            name = _sp(p, "TEXT") or _sp(p, "NAME")
            if name:
                labels.append({
                    "name": name, "record": rec,
                    "x": round(_sxy(p, "LOCATION.X", "LOCATION.X_FRAC"), 2),
                    "y": round(_sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC"), 2),
                })
        elif rec in (8,):
            t = _sp(p, "TEXT")
            if t:
                texts.append({"text": t, "x": _sxy(p, "LOCATION.X"), "y": _sxy(p, "LOCATION.Y")})
    return wires, labels, texts


def _sch_bbox(components, wires, labels):
    pts = []
    for c in components:
        pts.extend([(c["x1"], c["y1"]), (c["x2"], c["y2"])])
        for kx, ky, text in (("label_x", "label_y", c.get("designator")),
                             ("comment_x", "comment_y", c.get("comment"))):
            if c.get(kx) is not None and c.get(ky) is not None:
                pts.append((c[kx], c[ky]))
                pts.append((c[kx] + max(2.5, len(str(text or "")) * 1.5), c[ky] + 2.2))
    for w in wires:
        pts.extend(w["points"])
    for l in labels:
        pts.append((l["x"], l["y"]))
        pts.append((l["x"] + max(2.5, len(str(l["name"])) * 1.5), l["y"] + 2.2))
    b = _bbox([pts])
    return b or {"x1": 0, "y1": 0, "x2": 100, "y2": 100}


def _sch_nets(labels):
    names = {}
    for l in labels:
        n = l["name"]
        names[n] = names.get(n, 0) + 1
    return [{"name": k, "count": v} for k, v in sorted(names.items(), key=lambda kv: (-kv[1], kv[0]))]


# ------------------------------------------------------------------ 原理图连通性（网表）
# 按几何坐标把导线、引脚连接点、网络标号、电源端口、端口、跨页连接器与 Sheet Entry 连成网表；
# 再按 Altium 规则合并：网络标号同页同名、电源/跨页连接器全局同名、Sheet Symbol 的 Entry 对应子图同名 Port。
_SCH_GRID = 0.01  # mm，坐标量化精度（Altium 原理图 1 单位 = 0.254 mm）
_SCH_TOL = 0.03   # mm，点落在导线上的判定容差
_SCH_MAX_NETS = 30000
_SCH_MAX_PINS_PER_NET = 600
_SCH_MAX_TOTAL_PINS = 200000  # 网表常驻内存的引脚条目总预算（pin_total 仍保留真实计数）


class _UF:
    """小型并查集（路径压缩）。"""

    def __init__(self):
        self.parent = {}

    def find(self, a):
        p = self.parent
        if a not in p:
            p[a] = a
            return a
        root = a
        while p[root] != root:
            root = p[root]
        while p[a] != root:
            p[a], a = root, p[a]
        return root

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra
        return ra


def _pkey(x, y):
    return (int(round(float(x) / _SCH_GRID)), int(round(float(y) / _SCH_GRID)))


def _pt_seg_dist(px, py, x1, y1, x2, y2):
    dx, dy = x2 - x1, y2 - y1
    if dx == 0.0 and dy == 0.0:
        return math.hypot(px - x1, py - y1)
    t = ((px - x1) * dx + (py - y1) * dy) / (dx * dx + dy * dy)
    t = max(0.0, min(1.0, t))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


class _SegGrid:
    """导线段空间网格：让每个引脚/端点只检查附近几条导线，避免 O(点×线)。"""

    CELL = 2.54

    def __init__(self, segs, tol=_SCH_TOL):
        self.segs = segs
        self.tol = tol
        self.cells = {}
        for i, (x1, y1, x2, y2, _key) in enumerate(segs):
            cx1 = int(math.floor((min(x1, x2) - tol) / self.CELL))
            cx2 = int(math.floor((max(x1, x2) + tol) / self.CELL))
            cy1 = int(math.floor((min(y1, y2) - tol) / self.CELL))
            cy2 = int(math.floor((max(y1, y2) + tol) / self.CELL))
            if (cx2 - cx1 + 1) * (cy2 - cy1 + 1) > 20000:
                continue  # 异常超长线段不建索引（按设计不会出现）
            for cx in range(cx1, cx2 + 1):
                for cy in range(cy1, cy2 + 1):
                    self.cells.setdefault((cx, cy), []).append(i)

    def near(self, x, y):
        cx = int(math.floor(x / self.CELL))
        cy = int(math.floor(y / self.CELL))
        seen = set()
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for i in self.cells.get((cx + dx, cy + dy), ()):
                    if i in seen:
                        continue
                    seen.add(i)
                    x1, y1, x2, y2, key = self.segs[i]
                    if _pt_seg_dist(x, y, x1, y1, x2, y2) <= self.tol:
                        yield key


def _dedupe_names(names, limit=40):
    out = []
    for n in names or []:
        s = str(n or "").strip()
        if s and s not in out:
            out.append(s)
        if len(out) >= limit:
            break
    return out


def _pin_sort_key(pin):
    s = str(pin or "")
    m = re.match(r"^(\D*)(\d+)(.*)$", s)
    if m:
        return (m.group(1), int(m.group(2)), m.group(3))
    return (s, 0, "")


def build_sch_netlist(sheets, *, case_sensitive=False, annotate=False):
    """从多页原理图提取结果构建整机网表。

    sheets 每项字段：name、components（含 pins[{name,number,x,y}]）、wires[{points}]、
    netlabels/power/ports/offsheet[{name,x,y}]、junctions/no_erc[(x,y)]、
    sheet_symbols[{name,filename,entries[{name,x,y}]}]。
    """
    sheets = [s for s in (sheets or []) if isinstance(s, dict)]
    names = [str(s.get("name") or ("Sheet%d" % (i + 1))) for i, s in enumerate(sheets)]
    warnings = []
    sheet_local = []      # 每页的本地网表（已按同页同名标签/端口/电源合并）
    entry_maps = []       # 每页 (symbol_idx, entry_name_upper) -> 本地网下标

    for si, sheet in enumerate(sheets):
        uf = _UF()
        segs = []
        for w in sheet.get("wires") or []:
            pts = w.get("points") or []
            for i in range(len(pts) - 1):
                x1, y1 = float(pts[i][0]), float(pts[i][1])
                x2, y2 = float(pts[i + 1][0]), float(pts[i + 1][1])
                ka, kb = _pkey(x1, y1), _pkey(x2, y2)
                uf.union(ka, kb)
                segs.append((x1, y1, x2, y2, ka))
        grid = _SegGrid(segs)

        attach = []  # (x, y, kind, payload)
        for c in sheet.get("components") or []:
            des = str(c.get("designator") or "")
            for p in c.get("pins") or []:
                # Altium 引脚 LOCATION 是靠近器件体的一端，电气连接点是 PINLENGTH 延伸后的 x2/y2
                px = p.get("x2", p.get("x"))
                py = p.get("y2", p.get("y"))
                attach.append((float(px or 0), float(py or 0), "pin",
                               {"designator": des, "pin": str(p.get("number") or ""),
                                "name": str(p.get("name") or "")}))
        for lab in sheet.get("netlabels") or []:
            if lab.get("name"):
                attach.append((float(lab.get("x") or 0), float(lab.get("y") or 0), "label", str(lab["name"])))
        for pwr in sheet.get("power") or []:
            if pwr.get("name"):
                attach.append((float(pwr.get("x") or 0), float(pwr.get("y") or 0), "power", str(pwr["name"])))
        for port in sheet.get("ports") or []:
            if not port.get("name"):
                continue
            px = float(port.get("x") or 0)
            py = float(port.get("y") or 0)
            pw = float(port.get("width") or 0)
            if port.get("harness_type"):
                continue  # Signal Harness 端口代表多芯线束束口，不把各芯导线短接成同一电气节点
            attach.append((px, py, "port", str(port["name"])))
            if pw > 0.01:
                attach.append((px + pw, py, "port", str(port["name"])))
        for hc_idx, hc in enumerate(sheet.get("harnesses") or []):
            for e in hc.get("entries") or []:
                if e.get("name"):
                    attach.append((float(e.get("x") or 0), float(e.get("y") or 0), "harness_entry",
                                   {"hc": hc_idx, "name": str(e["name"])}))
        for off in sheet.get("offsheet") or []:
            if off.get("name"):
                attach.append((float(off.get("x") or 0), float(off.get("y") or 0), "offsheet", str(off["name"])))
        for j in sheet.get("junctions") or []:
            attach.append((float(j[0]), float(j[1]), "junction", None))
        for ne in sheet.get("no_erc") or []:
            attach.append((float(ne[0]), float(ne[1]), "no_erc", None))
        for sym_idx, sym in enumerate(sheet.get("sheet_symbols") or []):
            for e in sym.get("entries") or []:
                if e.get("name"):
                    attach.append((float(e.get("x") or 0), float(e.get("y") or 0), "entry",
                                   {"symbol": sym_idx, "name": str(e["name"])}))

        # 附着点挂到所在导线；导线端点落在其他导线上也算连接（T 型连接）
        for x, y, kind, payload in attach:
            k = _pkey(x, y)
            uf.find(k)
            for seg_key in grid.near(x, y):
                uf.union(k, seg_key)
        for x1, y1, x2, y2, ka in segs:
            for seg_key in grid.near(x1, y1):
                uf.union(ka, seg_key)
            for seg_key in grid.near(x2, y2):
                uf.union(ka, seg_key)

        clusters = {}

        def cluster(k):
            r = uf.find(k)
            return clusters.setdefault(r, {"pins": [], "labels": [], "power": [], "ports": [],
                                           "offsheet": [], "entries": [], "harness_entries": [],
                                           "no_erc": False})

        for x, y, kind, payload in attach:
            c = cluster(_pkey(x, y))
            if kind == "pin":
                c["pins"].append(dict(payload, sheet=names[si]))
            elif kind == "label":
                c["labels"].append(payload)
            elif kind == "power":
                c["power"].append(payload)
            elif kind == "port":
                c["ports"].append(payload)
            elif kind == "offsheet":
                c["offsheet"].append(payload)
            elif kind == "entry":
                c["entries"].append(payload)
            elif kind == "harness_entry":
                c["harness_entries"].append(payload)
            elif kind == "no_erc":
                c["no_erc"] = True

        # Signal Harness 束口拓扑：把本页 Signal Harness 粗线、Harness Connector 鼻端与 Harness Port 连成束，
        # 使每个 Harness Connector 获得束标识（Port 名称与 HarnessType），供跨页按 (束标识, Entry 名) 一一配对。
        hc_bundles = {}
        harnesses_here = sheet.get("harnesses") or []
        if harnesses_here:
            huf = _UF()
            hsegs = []
            for sh in sheet.get("signal_harnesses") or []:
                pts = sh.get("points") or []
                for i in range(len(pts) - 1):
                    x1, y1 = float(pts[i][0]), float(pts[i][1])
                    x2, y2 = float(pts[i + 1][0]), float(pts[i + 1][1])
                    ka, kb = _pkey(x1, y1), _pkey(x2, y2)
                    huf.union(ka, kb)
                    hsegs.append((x1, y1, x2, y2, ka))
            # 某些图纸用普通导线或直接贴靠连接 Harness Connector 鼻端与 Port
            for x1, y1, x2, y2, ka in segs:
                huf.union(ka, _pkey(x2, y2))
            hgrid = _SegGrid(hsegs + segs)
            hport_pts = []
            for port in sheet.get("ports") or []:
                ht = str(port.get("harness_type") or "").strip()
                nm = str(port.get("name") or "").strip()
                if not (ht or nm):
                    continue
                px, py, pw = float(port.get("x") or 0), float(port.get("y") or 0), float(port.get("width") or 0)
                keys_b = [k for k in (nm.upper(), ht.upper()) if k]
                for pt_x in ((px, px + pw) if pw > 0.01 else (px,)):
                    pk = _pkey(pt_x, py)
                    huf.find(pk)
                    for sk in hgrid.near(pt_x, py):
                        huf.union(pk, sk)
                    hport_pts.append((pk, keys_b))
            for hc_idx, hc in enumerate(harnesses_here):
                nx, ny = float(hc.get("nose_x") or 0), float(hc.get("nose_y") or 0)
                nk = _pkey(nx, ny)
                huf.find(nk)
                for sk in hgrid.near(nx, ny):
                    huf.union(nk, sk)
                bkeys = []
                ht = str(hc.get("harness_type") or "").strip().upper()
                if ht:
                    bkeys.append(ht)
                nr = huf.find(nk)
                for pk, pkeys in hport_pts:
                    if huf.find(pk) == nr:
                        for k in pkeys:
                            if k not in bkeys:
                                bkeys.append(k)
                hc_bundles[hc_idx] = bkeys

        if annotate:
            # Keep references until the final (deduplicated) net names are known.
            for wire in sheet["wires"]:
                cluster(_pkey(*wire["points"][0])).setdefault("objects", []).append(wire)
            for comp in sheet["components"]:
                for pin in comp["pins"]:
                    cluster(_pkey(pin["x2"], pin["y2"])).setdefault("objects", []).append(pin)
            for label in sheet["netlabels"] + sheet["power"]:
                cluster(_pkey(label["x"], label["y"])).setdefault("objects", []).append(label)

        # 同页内：同名网络标号 / 端口 / 电源 / 跨页连接器 / Sheet Entry 视为同一网络
        # （Altium 按网络名连接；不同页的局部网络要到全局阶段再区分）
        uf2 = _UF()
        owner = {}
        for r, c in clusters.items():
            uf2.find(r)
            names_here = list(c["labels"]) + list(c["power"]) + list(c["ports"]) + list(c["offsheet"]) \
                + [str(e.get("name") or "") for e in c["entries"] if e.get("name")]
            for name in names_here:
                key = name if case_sensitive else name.upper()
                if key in owner:
                    uf2.union(r, owner[key])
                else:
                    owner[key] = r
        local_nets = []
        root_to_local = {}
        entry_map = {}
        harness_entry_list = []
        for r, c in clusters.items():
            gr = uf2.find(r)
            li = root_to_local.get(gr)
            if li is None:
                li = len(local_nets)
                root_to_local[gr] = li
                local_nets.append({"pins": [], "labels": [], "power": [], "ports": [],
                                   "offsheet": [], "entries": [], "no_erc": False})
            ln = local_nets[li]
            if annotate:
                ln.setdefault("objects", []).extend(c.get("objects", []))
            ln["pins"].extend(c["pins"])
            ln["labels"].extend(c["labels"])
            ln["power"].extend(c["power"])
            ln["ports"].extend(c["ports"])
            ln["offsheet"].extend(c["offsheet"])
            ln["no_erc"] = ln["no_erc"] or c["no_erc"]
            for e in c["entries"]:
                ln["entries"].append(str(e["name"]))
                entry_map[(e["symbol"], str(e["name"]).upper())] = li
            for he in c["harness_entries"]:
                ename = str(he.get("name") or "").strip().upper()
                for bk in hc_bundles.get(he.get("hc"), ()):
                    if bk and ename:
                        harness_entry_list.append((bk, ename, li))
        sheet_local.append(local_nets)
        entry_maps.append(entry_map)
        sheet["_harness_entries_resolved"] = harness_entry_list

    guf = _UF()

    def gnode(si, li):
        return (si, li)

    # 电源端口与跨页连接器：全工程同名相连
    for kind in ("power", "offsheet"):
        owner = {}
        for si, local_nets in enumerate(sheet_local):
            for li, ln in enumerate(local_nets):
                for name in ln[kind]:
                    key = name if case_sensitive else name.upper()
                    if key in owner:
                        guf.union(gnode(si, li), owner[key])
                    else:
                        owner[key] = gnode(si, li)

    # 平坦设计（工程里没有 Sheet Symbol）：网络标号与普通 Port 跨页同名相连
    has_hierarchy = any(sheet.get("sheet_symbols") for sheet in sheets)
    if not has_hierarchy:
        for kind in ("labels", "ports"):
            owner = {}
            for si, local_nets in enumerate(sheet_local):
                for li, ln in enumerate(local_nets):
                    for name in ln[kind]:
                        key = name if case_sensitive else name.upper()
                        if key in owner:
                            guf.union(gnode(si, li), owner[key])
                        else:
                            owner[key] = gnode(si, li)

    # Signal Harness 跨页配对：相同 (束名/HarnessType, Entry 名) 在不同页的线束入口一一连通
    h_owner = {}
    for si, sheet in enumerate(sheets):
        for bk, ename, li in sheet.pop("_harness_entries_resolved", ()):
            hk = (bk, ename)
            if hk in h_owner:
                guf.union(gnode(si, li), h_owner[hk])
            else:
                h_owner[hk] = gnode(si, li)

    # 层次连接：父页 Sheet Symbol 的 Sheet Entry ↔ 子页同名 Port
    by_base = {}
    for si, name in enumerate(names):
        by_base.setdefault(os.path.basename(name.replace("\\", "/")).lower(), []).append(si)
    for si, sheet in enumerate(sheets):
        for sym_idx, sym in enumerate(sheet.get("sheet_symbols") or []):
            fn = str(sym.get("filename") or "").strip()
            child = None
            if fn:
                base = os.path.basename(fn.replace("\\", "/")).lower()
                cands = by_base.get(base) or []
                if cands:
                    child = cands[0]
            if child is None:
                sn = os.path.basename(str(sym.get("name") or "")).lower()
                for ci, cname in enumerate(names):
                    cbase = os.path.splitext(os.path.basename(cname))[0].lower()
                    if sn and (cbase == sn or cname.lower() == sn):
                        child = ci
                        break
            if child is None:
                if fn:
                    warnings.append("Sheet Symbol %s 引用的子图 %s 未找到" % (sym.get("name") or sym_idx, fn))
                continue
            for e in sym.get("entries") or []:
                ename = str(e.get("name") or "").upper()
                if not ename:
                    continue
                parent_li = entry_maps[si].get((sym_idx, ename))
                if parent_li is None:
                    continue
                for cli, cln in enumerate(sheet_local[child]):
                    if any(str(p).upper() == ename for p in cln["ports"]):
                        guf.union(gnode(si, parent_li), gnode(child, cli))

    groups = {}
    for si, local_nets in enumerate(sheet_local):
        for li, ln in enumerate(local_nets):
            root = guf.find(gnode(si, li))
            g = groups.setdefault(root, {"pins": [], "labels": [], "power": [], "ports": [],
                                         "offsheet": [], "entries": [], "no_erc": False,
                                         "sheets": set()})
            if annotate:
                g.setdefault("objects", []).extend(ln["objects"])
            g["pins"].extend(ln["pins"])
            g["labels"].extend(ln["labels"])
            g["power"].extend(ln["power"])
            g["ports"].extend(ln["ports"])
            g["offsheet"].extend(ln["offsheet"])
            g["entries"].extend(ln["entries"])
            g["no_erc"] = g["no_erc"] or ln["no_erc"]
            if ln["pins"] or ln["labels"] or ln["power"] or ln["ports"] or ln["offsheet"] or ln["entries"]:
                g["sheets"].add(names[si])

    nets = []
    pin_budget = _SCH_MAX_TOTAL_PINS
    for idx, g in enumerate(groups.values()):
        seen = set()
        pins = []
        for p in g["pins"]:
            k = (p.get("designator"), p.get("pin"), p.get("sheet"))
            if k in seen:
                continue
            seen.add(k)
            pins.append(p)
        pins.sort(key=lambda p: (str(p.get("designator") or ""), _pin_sort_key(p.get("pin"))))
        stored = pins[:_SCH_MAX_PINS_PER_NET]
        if pin_budget > 0:
            stored = stored[:pin_budget]
            pin_budget -= len(stored)
        else:
            stored = []
        power_names = _dedupe_names(g["power"])
        label_names = _dedupe_names(g["labels"])
        port_names = _dedupe_names(g["ports"])
        entry_names = _dedupe_names(g["entries"])
        off_names = _dedupe_names(g["offsheet"])
        name = ""
        for cand in (power_names, label_names, port_names, entry_names, off_names):
            if cand:
                name = cand[0]
                break
        if not name:
            name = "N$%d" % (idx + 1)
        aliases = []
        for arr in (power_names, label_names, port_names, entry_names, off_names):
            for n in arr:
                if n not in aliases:
                    aliases.append(n)
        nets.append({
            "name": name,
            "pins": stored,
            "pin_total": len(pins),
            "aliases": aliases[:40],
            "power": bool(power_names),
            "power_names": power_names[:20],
            "sheets": sorted(x for x in g["sheets"] if x)[:40],
            "no_erc": bool(g["no_erc"]),
        })
    # 不同页的局部网络（同名网络标号但不相连）显示名去重，原名称保留在 aliases 里
    used = {}
    for net in nets:
        base = net["name"]
        n = used.get(base, 0)
        used[base] = n + 1
        if n:
            net["name"] = "%s#%d" % (base, n + 1)
    if annotate:
        for group, net in zip(groups.values(), nets):
            for obj in group["objects"]:
                obj["net_name"] = net["name"]
    nets.sort(key=lambda n: (0 if n["power"] else 1, n["name"].upper()))
    if len(nets) > _SCH_MAX_NETS:
        warnings.append("网络数量超过上限 %d，仅保留前 %d 个" % (_SCH_MAX_NETS, _SCH_MAX_NETS))
        nets = nets[:_SCH_MAX_NETS]
    total_pins = sum(int(n.get("pin_total") or 0) for n in nets)
    stats = {
        "sheets": len(sheets),
        "nets": len(nets),
        "pins": total_pins,
        "power_nets": sum(1 for n in nets if n.get("power")),
        "labeled": sum(1 for n in nets if len(n.get("aliases") or []) > 0),
        "unconnected_pins": sum(1 for n in nets if (n.get("pin_total") or 0) <= 1
                                and not (n.get("aliases") or n.get("power"))),
    }
    return {"sheets": names, "nets": nets, "stats": stats, "warnings": warnings}


def _nets_from_netlist(netlist):
    """把网表压成前端/状态接口用的轻量网络列表（名称 + 连接引脚数）。"""
    out = []
    for n in (netlist or {}).get("nets") or []:
        out.append({"name": n.get("name") or "",
                    "count": int(n.get("pin_total") or len(n.get("pins") or []))})
    return out


def _sch_tree(ole):
    """读取 SchDoc 的 FileHeader/Additional，按 OWNERINDEX 还原对象树。"""
    records = []
    try:
        records = list(_sch_records(io.BytesIO(_ole_read(ole, "FileHeader"))))
    except Exception:
        records = []
    if not records:
        raise RuntimeError("SchDoc 缺少 FileHeader")
    # 记录 0 是格式头，记录 1 是图纸对象；OWNERINDEX 直接对应记录下标
    objs = []
    for i, (typ, payload) in enumerate(records):
        if i == 0:
            objs.append(None)
        else:
            objs.append({"props": _sch_props(payload), "children": []})
    sheet = objs[1] if len(objs) > 1 and objs[1] else None
    sheet_props = sheet["props"] if sheet else {}
    if sheet:
        for i in range(2, len(objs)):
            obj = objs[i]
            # OWNERINDEX 以图纸为 0、跳过格式头，因此记录下标 = OWNERINDEX + 1
            idx = _sint(obj["props"], "OWNERINDEX", -1) + 1
            owner = objs[idx] if 0 <= idx < len(objs) and objs[idx] and objs[idx] is not obj else sheet
            owner["children"].append(obj)
    roots = [sheet] if sheet else []
    if ole.exists("Additional"):
        try:
            add = []
            for k, (typ, payload) in enumerate(_sch_records(io.BytesIO(_ole_read(ole, "Additional")))):
                if k == 0:
                    pr0 = _sch_props(payload)
                    if "RECORD" not in pr0:
                        add.append(None)
                        continue
                add.append({"props": _sch_props(payload), "children": []})
            for j, obj in enumerate(add):
                if not obj or "RECORD" not in obj["props"]:
                    continue
                if _sbool(obj["props"], "OWNERINDEXADDITIONALLIST"):
                    idx = _sint(obj["props"], "OWNERINDEX", 0) + 1
                    owner = add[idx] if 0 <= idx < len(add) and add[idx] and add[idx] is not obj else sheet
                else:
                    idx = _sint(obj["props"], "OWNERINDEX", -1) + 1
                    owner = objs[idx] if 0 <= idx < len(objs) and objs[idx] and objs[idx] is not obj else sheet
                if owner:
                    owner["children"].append(obj)
        except Exception:
            pass
    return sheet_props, roots


def _sch_connectivity(roots):
    """提取连通性图元：导线、网络标号、电源端口、端口、跨页连接器、线束（Signal Harness）、节点、No ERC、层次图符。"""
    out = {"netlabels": [], "power": [], "ports": [], "offsheet": [], "junctions": [],
           "no_erc": [], "sheet_symbols": [], "harnesses": [], "signal_harnesses": [],
           "text_values": [], "params": []}
    seen_entries = set()
    for obj in _walk(roots):
        p = obj["props"]
        rec = _sint(p, "RECORD", -1)
        if rec in (25, 4):
            name = _sp(p, "TEXT") or _sp(p, "NAME")
            if name:
                out["netlabels"].append({"name": name,
                                         "x": _sxy(p, "LOCATION.X", "LOCATION.X_FRAC"),
                                         "y": _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC")})
        elif rec == 17:
            name = _sp(p, "TEXT") or _sp(p, "NAME")
            if name:
                out["power"].append({"name": name,
                                     "x": _sxy(p, "LOCATION.X", "LOCATION.X_FRAC"),
                                     "y": _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC")})
        elif rec == 18:
            name = _sp(p, "NAME") or _sp(p, "TEXT")
            if name:
                out["ports"].append({
                    "name": name,
                    "x": _sxy(p, "LOCATION.X", "LOCATION.X_FRAC"),
                    "y": _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC"),
                    "width": _sxy(p, "WIDTH", "WIDTH_FRAC"),
                    "height": _sxy(p, "HEIGHT", "HEIGHT_FRAC") or (10.0 * SCH_UNIT_MM),
                    "harness_type": _sp(p, "HARNESSTYPE"),
                })
        elif rec == 215:
            hx = _sxy(p, "LOCATION.X", "LOCATION.X_FRAC")
            hy = _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC")
            hw = _sxy(p, "XSIZE", "XSIZE_FRAC")
            hh = _sxy(p, "YSIZE", "YSIZE_FRAC")
            hside = _sint(p, "HARNESSCONNECTORSIDE", 0)
            prim = _sxy(p, "PRIMARYCONNECTIONPOSITION", "PRIMARYCONNECTIONPOSITION_FRAC")
            htype = ""
            hentries = []
            for child in (obj.get("children") or []):
                cp = child["props"]
                crec = _sint(cp, "RECORD", -1)
                if crec == 217 and not htype:
                    htype = _sp(cp, "TEXT") or _sp(cp, "NAME")
                elif crec == 216:
                    en = _sp(cp, "NAME") or _sp(cp, "TEXT")
                    if en:
                        eside = _sint(cp, "SIDE", 0)
                        try:
                            dist = float(_sp(cp, "DISTANCEFROMTOP", "0") or 0) * 10.0 * SCH_UNIT_MM
                        except Exception:
                            dist = 0.0
                        hentries.append({
                            "name": en,
                            "x": hx + (hw if eside == 1 else 0.0),
                            "y": hy - dist,
                            "side": eside,
                        })
            out["harnesses"].append({
                "x": hx, "y": hy, "w": hw, "h": hh, "side": hside,
                "nose_x": hx + (hw if hside == 1 else 0.0), "nose_y": hy - prim,
                "harness_type": htype, "entries": hentries,
            })
        elif rec == 218:
            n = _sint(p, "LOCATIONCOUNT", 0)
            pts = [(_sxy(p, "X%d" % i, "X%d_FRAC" % i),
                    _sxy(p, "Y%d" % i, "Y%d_FRAC" % i))
                   for i in range(1, min(n, 2000) + 1)]
            if len(pts) >= 2:
                out["signal_harnesses"].append({"points": pts})
        elif rec == 19:
            name = _sp(p, "TEXT") or _sp(p, "NAME")
            if name:
                out["offsheet"].append({"name": name,
                                        "x": _sxy(p, "LOCATION.X", "LOCATION.X_FRAC"),
                                        "y": _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC")})
        elif rec == 29:
            out["junctions"].append((_sxy(p, "LOCATION.X", "LOCATION.X_FRAC"),
                                     _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC")))
        elif rec == 22:
            out["no_erc"].append((_sxy(p, "LOCATION.X", "LOCATION.X_FRAC"),
                                  _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC")))
        elif rec == 15:
            x = _sxy(p, "LOCATION.X", "LOCATION.X_FRAC")
            y = _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC")
            w = _sxy(p, "XSIZE", "XSIZE_FRAC")
            h = _sxy(p, "YSIZE", "YSIZE_FRAC")
            sym = {"name": _sp(p, "SHEETNAME") or _sp(p, "NAME") or "",
                   "filename": _sp(p, "FILENAME") or _sp(p, "FILESHEETNAME") or _sp(p, "FILE") or "",
                   "x1": min(x, x + w), "y1": min(y, y + h),
                   "x2": max(x, x + w), "y2": max(y, y + h), "entries": []}
            for child in _walk(obj.get("children") or []):
                cp = child["props"]
                if _sint(cp, "RECORD", -1) == 16:
                    en = _sp(cp, "NAME") or _sp(cp, "TEXT")
                    if en:
                        ex = _sxy(cp, "LOCATION.X", "LOCATION.X_FRAC")
                        ey = _sxy(cp, "LOCATION.Y", "LOCATION.Y_FRAC")
                        sym["entries"].append({"name": en, "x": ex, "y": ey})
                        seen_entries.add((round(ex, 3), round(ey, 3)))
            out["sheet_symbols"].append(sym)
        elif rec == 8:
            t = _sp(p, "TEXT")
            if t:
                out["text_values"].append(t)
        elif rec == 41:
            name = _sp(p, "NAME")
            text = _sp(p, "TEXT") or _sp(p, "VALUE")
            if text and name:
                out["params"].append({"name": name, "text": text})
    # 个别导出工具不会把 Sheet Entry 挂在 Sheet Symbol 下：按几何位置（落在图符边框附近）补挂
    for obj in _walk(roots):
        p = obj["props"]
        if _sint(p, "RECORD", -1) != 16:
            continue
        ex = _sxy(p, "LOCATION.X", "LOCATION.X_FRAC")
        ey = _sxy(p, "LOCATION.Y", "LOCATION.Y_FRAC")
        if (round(ex, 3), round(ey, 3)) in seen_entries:
            continue
        en = _sp(p, "NAME") or _sp(p, "TEXT")
        if not en:
            continue
        best, best_d = None, 1e9
        for sym in out["sheet_symbols"]:
            if sym["x1"] - 1.5 <= ex <= sym["x2"] + 1.5 and sym["y1"] - 1.5 <= ey <= sym["y2"] + 1.5:
                d = min(abs(ex - sym["x1"]), abs(ex - sym["x2"]),
                        abs(ey - sym["y1"]), abs(ey - sym["y2"]))
                if d < best_d:
                    best, best_d = sym, d
        if best is not None:
            best["entries"].append({"name": en, "x": ex, "y": ey})
            seen_entries.add((round(ex, 3), round(ey, 3)))
    return out


def _sch_sheet_data(path, ole):
    """解析一页原理图：渲染数据 + 连通性图元。"""
    sheet_props, roots = _sch_tree(ole)
    components = _sch_components(roots)
    wires, labels, texts = _sch_wires_labels(roots)
    conn = _sch_connectivity(roots)
    data = {"name": os.path.basename(str(path)), "path": str(path), "sheet_props": sheet_props,
            "components": components, "wires": wires, "labels": labels, "texts": texts}
    data.update(conn)
    return data


_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(pass|pwd|secret|key|token|psk|ssid|wifi|user|login|cred|serial|\bsn\b|mac|密码|口令|密钥)")


def _sch_audit_texts(sheets):
    """收集供安全审查扫描的文本：图纸文本、敏感参数、元件型号/注释。"""
    out = []
    for s in sheets:
        name = s.get("name") or ""
        for t in s.get("text_values") or []:
            t = str(t or "").strip()
            if t:
                out.append({"sheet": name, "text": t})
        for par in s.get("params") or []:
            pn = str(par.get("name") or "")
            pt = str(par.get("text") or "").strip()
            if pt and pn and _SENSITIVE_PARAM_RE.search(pn) and pn.lower() not in ("currenttime", "currentdate"):
                out.append({"sheet": name, "text": "%s=%s" % (pn, pt)})
        for c in s.get("components") or []:
            des = str(c.get("designator") or "")
            for field in ("comment", "pattern"):
                val = str(c.get(field) or "").strip()
                if val:
                    out.append({"sheet": name, "text": ("%s %s=%s" % (des, field, val)) if des else val})
        if len(out) >= 4000:
            break
    return out[:4000]


def _render_sch(w, h, components, wires, labels, texts, sheet_props, bbox=None,
                harnesses=None, signal_harnesses=None, ports=None):
    if bbox and bbox.get("x2", 0) > bbox.get("x1", 0) and bbox.get("y2", 0) > bbox.get("y1", 0):
        x1, y1, x2, y2 = bbox["x1"], bbox["y1"], bbox["x2"], bbox["y2"]
        pad = max(2.0, max(x2 - x1, y2 - y1) * 0.06)
        vx, vw = x1 - pad, (x2 - x1) + pad * 2
        vy, vh = h - (y2 + pad), (y2 - y1) + pad * 2
    else:
        vx, vy, vw, vh = 0.0, 0.0, w, h
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="%.3f %.3f %.3f %.3f" '
           'preserveAspectRatio="xMidYMid meet" class="hwsvg" data-coord="sch" '
           'data-sheet-h="%.3f">' % (vx, vy, vw, vh, h)]
    out.append('<defs><pattern id="hwgrid" width="2.54" height="2.54" patternUnits="userSpaceOnUse">'
               '<path d="M 2.54 0 L 0 0 0 2.54" fill="none" stroke="#16242a" stroke-width=".06"/>'
               '</pattern></defs>')
    out.append('<style>.hwsvg{background:#0e1417}.hwsvg text{font-family:Consolas,monospace}'
               '.hwsvg .wire{stroke:#8fd3a6;stroke-width:.35;fill:none}'
               '.hwsvg .harnesswire{stroke:#5da8e8;stroke-width:.85;fill:none;stroke-linecap:round}'
               '.hwsvg .harnessbox{fill:#142330;fill-opacity:.72;stroke:#5da8e8;stroke-width:.32}'
               '.hwsvg .portbox{fill:#242117;stroke:#e8d96a;stroke-width:.28}'
               '.hwsvg .symline{stroke:#d8bc68;stroke-width:.3;fill:none;stroke-linecap:round;stroke-linejoin:round}'
               '.hwsvg .symfill{fill:#d8bc68;fill-opacity:.32;stroke:#d8bc68;stroke-width:.25;stroke-linejoin:round}'
               '.hwsvg .compbox{fill:#1b2a30;stroke:#d8bc68;stroke-width:.28}'
               '.hwsvg .lbl{fill:#e8d96a;font-size:2.2px}'
               '.hwsvg .compname{fill:#f3e8b0;font-size:2.6px}'
               '.hwsvg .compvalue{fill:#9fb7a8;font-size:2.0px}'
               '.hwsvg .pin{stroke:#9fb7a8;stroke-width:.25;stroke-linecap:round}'
               '.hwsvg .pinnum{fill:#71877c;font-size:1.35px}</style>')
    out.append('<rect x="%.3f" y="%.3f" width="%.3f" height="%.3f" fill="#0e1417"/>' % (vx, vy, vw, vh))
    out.append('<rect x="%.3f" y="%.3f" width="%.3f" height="%.3f" fill="url(#hwgrid)"/>' % (vx, vy, vw, vh))
    out.append('<rect x=".6" y=".6" width="%.3f" height="%.3f" fill="none" stroke="#2c403a" stroke-width=".25"/>' %
               (max(0.0, w - 1.2), max(0.0, h - 1.2)))
    out.append('<g class="hwLayer" data-layer="1" data-name="原理图">')
    # 原理图坐标原点在左下角，SVG 原点在左上角
    def Y(y):
        return h - y
    for sh in (signal_harnesses or []):
        pts = sh["points"]
        d = "M %.3f %.3f" % (pts[0][0], Y(pts[0][1]))
        for x, y in pts[1:]:
            d += " L %.3f %.3f" % (x, Y(y))
        out.append('<path class="harnesswire" d="%s"/>' % d)
    for hc in (harnesses or []):
        hx, hy, hw, hh = hc["x"], hc["y"], max(1.0, hc["w"]), max(1.0, hc["h"])
        out.append('<rect class="harnessbox" x="%.3f" y="%.3f" width="%.3f" height="%.3f" rx=".6"/>' %
                   (hx, Y(hy), hw, hh))
        if hc.get("harness_type"):
            out.append('<text class="lbl" fill="#7fc2f7" x="%.3f" y="%.3f">%s</text>' %
                       (hx + 0.5, Y(hy) - 0.7, _esc(hc["harness_type"])))
        for he in hc.get("entries") or []:
            tx = he["x"] + (0.6 if he.get("side") == 0 else -1.8)
            out.append('<text class="pinnum" fill="#9bcaf2" x="%.3f" y="%.3f">%s</text>' %
                       (tx, Y(he["y"]) + 0.45, _esc(he["name"])))
    for pt in (ports or []):
        pw = float(pt.get("width") or 0)
        ph = float(pt.get("height") or 2.54)
        if pw > 0.2:
            out.append('<rect class="portbox" x="%.3f" y="%.3f" width="%.3f" height="%.3f" rx=".4"/>' %
                       (pt["x"], Y(pt["y"]) - ph / 2, pw, ph))
    for wire in wires:
        pts = wire["points"]
        d = "M %.3f %.3f" % (pts[0][0], Y(pts[0][1]))
        for x, y in pts[1:]:
            d += " L %.3f %.3f" % (x, Y(y))
        attr = ' data-net="%s"' % _esc(wire["net_name"]) if wire.get("net_name") else ""
        out.append('<path class="wire"%s d="%s"/>' % (attr, d))
    for c in components:
        x1, y1, x2, y2 = c["x1"], c["y1"], c["x2"], c["y2"]
        label = c.get("designator") or c.get("pattern") or "?"
        out.append('<g class="comp" data-comp="%s">' % _esc(label))
        for prim in c.get("prims") or []:
            t = prim.get("t")
            if t == "line":
                out.append('<line class="symline" x1="%.3f" y1="%.3f" x2="%.3f" y2="%.3f"/>' %
                           (prim["x1"], Y(prim["y1"]), prim["x2"], Y(prim["y2"])))
            elif t == "poly":
                pts = prim.get("pts") or []
                if len(pts) >= 2:
                    cls = "symfill" if prim.get("fill") else "symline"
                    d = "M %.3f %.3f" % (pts[0][0], Y(pts[0][1]))
                    for x, y in pts[1:]:
                        d += " L %.3f %.3f" % (x, Y(y))
                    out.append('<path class="%s" d="%s%s"/>' % (cls, d, " Z" if prim.get("fill") else ""))
            elif t == "rect":
                rx1, rx2 = sorted((prim["x1"], prim["x2"]))
                ry1, ry2 = sorted((prim["y1"], prim["y2"]))
                out.append('<rect class="compbox" x="%.3f" y="%.3f" width="%.3f" height="%.3f"/>' %
                           (rx1, Y(ry2), max(0.05, rx2 - rx1), max(0.05, ry2 - ry1)))
            elif t == "ellipse":
                out.append('<ellipse class="compbox" cx="%.3f" cy="%.3f" rx="%.3f" ry="%.3f"/>' %
                           (prim["x"], Y(prim["y"]), max(0.05, prim["rx"]), max(0.05, prim["ry"])))
        if not (c.get("prims") or []):
            out.append('<rect class="compbox" x="%.3f" y="%.3f" width="%.3f" height="%.3f"/>' %
                       (x1, Y(y2), max(0.8, x2 - x1), max(0.8, y2 - y1)))
        for pin in c.get("pins", []):
            attr = ' data-net="%s"' % _esc(pin["net_name"]) if pin.get("net_name") else ""
            out.append('<line class="pin"%s x1="%.3f" y1="%.3f" x2="%.3f" y2="%.3f"/>' %
                       (attr, pin["x"], Y(pin["y"]), pin["x2"], Y(pin["y2"])))
            num = pin.get("number") or ""
            if num:
                mx, my = (pin["x"] + pin["x2"]) / 2, (pin["y"] + pin["y2"]) / 2
                dx, dy = pin["x2"] - pin["x"], pin["y2"] - pin["y"]
                ln = math.hypot(dx, dy) or 1.0
                ox, oy = -dy / ln * 0.55, dx / ln * 0.55
                out.append('<text class="pinnum" x="%.3f" y="%.3f" text-anchor="middle">%s</text>' %
                           (mx + ox, Y(my + oy) + 0.45, _esc(num)))
        lx = c.get("label_x")
        ly = c.get("label_y")
        if lx is None or ly is None:
            lx, ly = x1 + 0.4, y2 - 0.5
        out.append('<text class="compname" x="%.3f" y="%.3f">%s</text>' %
                   (lx, Y(ly) - 0.45, _esc(label)))
        if c.get("comment"):
            cx = c.get("comment_x")
            cy = c.get("comment_y")
            if cx is None or cy is None:
                cx, cy = lx, ly - 2.4
            out.append('<text class="compvalue" x="%.3f" y="%.3f">%s</text>' %
                       (cx, Y(cy) - 0.45, _esc(c["comment"][:60])))
        out.append('</g>')
    for l in labels:
        out.append('<text class="lbl" data-net="%s" x="%.3f" y="%.3f">%s</text>' %
                   (_esc(l.get("net_name") or l["name"]), l["x"], Y(l["y"]) - 0.5, _esc(l["name"])))
    for t in texts:
        out.append('<text class="lbl" x="%.3f" y="%.3f">%s</text>' % (t["x"], Y(t["y"]) - 0.5, _esc(t["text"][:80])))
    out.append('</g>')
    out.append('</svg>')
    return "".join(out)


def _resolve_proj_doc(base: Path, rel: str):
    base = base.resolve()
    raw = Path(rel.replace("\\", "/"))
    p = (base / raw).resolve() if not raw.is_absolute() else raw.resolve()
    try:
        p.relative_to(base)
    except ValueError:
        return None
    if p.is_file():
        return p
    want = os.path.basename(rel.replace("\\", "/")).lower()
    search_dirs = [base]
    for sub in ("SCH", "PCB", "sch", "pcb", "Schematic", "Layout"):
        d = base / sub
        if d.is_dir() and d not in search_dirs:
            search_dirs.append(d)
    for d in search_dirs:
        try:
            for q in d.iterdir():
                if q.is_file() and q.name.lower() == want:
                    return q
        except OSError:
            continue
    return None


# ------------------------------------------------------------------ project
def _load_project_impl(path):
    project_path = Path(path).resolve()
    try:
        project_size = project_path.stat().st_size
    except OSError as exc:
        raise RuntimeError("无法读取工程文件：%s" % exc) from exc
    if project_size > MAX_PROJECT_TEXT_BYTES:
        raise RuntimeError("工程文件超过 %d MiB 安全上限" % (MAX_PROJECT_TEXT_BYTES // (1024 * 1024)))
    text = project_path.read_text(encoding="utf-8", errors="replace")
    docs = []
    seen_docs = set()
    docs_truncated = False
    base = project_path.parent
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" in line and not line.startswith(";"):
            k, v = line.split("=", 1)
            k_low = k.strip().lower()
            v = v.strip()
            # 只提取真正的 DocumentPath=... 条目，排除 Configuration_Item* 等打印配置行
            if k_low != "documentpath" and not section.startswith("document"):
                continue
            if k_low == "documentpath" and v.lower().endswith((".schdoc", ".pcbdoc", ".pcblib", ".schlib")):
                if v not in seen_docs:
                    if len(docs) >= MAX_PROJECT_DOCUMENTS:
                        docs_truncated = True
                        continue
                    seen_docs.add(v)
                    docs.append(v)
    warnings = []
    if not docs:
        docs = [project_path.with_suffix(ext).name for ext in (".SchDoc", ".PcbDoc")
                if project_path.with_suffix(ext).is_file()]
        warnings.append("工程缺少 DocumentPath，仅尝试加载同名原理图和 PCB")
    if docs_truncated:
        warnings.append("工程文档超过 %d 份，仅处理前 %d 份" % (MAX_PROJECT_DOCUMENTS, MAX_PROJECT_DOCUMENTS))
    parsed = []
    pcb_files = []
    seen_resolved_docs = set()
    total_document_bytes = 0
    for rel in docs:
        low = rel.lower()
        if low.endswith(".pcbdoc"):
            rp = _resolve_proj_doc(base, rel)
            if rp is not None:
                doc_key = os.path.normcase(os.path.abspath(str(rp)))
                if doc_key in seen_resolved_docs:
                    continue
                seen_resolved_docs.add(doc_key)
                try:
                    sz = rp.stat().st_size
                except OSError:
                    sz = 0
                pcb_files.append({"name": rp.name, "path": str(rp), "size": sz})
            continue
        if not low.endswith(".schdoc"):
            continue
        p = _resolve_proj_doc(base, rel)
        if p is None:
            warnings.append("工程引用的原理图不存在：%s" % rel)
            continue
        doc_key = os.path.normcase(os.path.abspath(str(p)))
        if doc_key in seen_resolved_docs:
            continue
        seen_resolved_docs.add(doc_key)
        try:
            doc_size = int(p.stat().st_size)
            if doc_size > MAX_PROJECT_DOCUMENT_BYTES:
                warnings.append("跳过 %s：文档超过 %d MiB 安全上限" % (
                    rel, MAX_PROJECT_DOCUMENT_BYTES // (1024 * 1024)))
                continue
            if total_document_bytes + doc_size > MAX_PROJECT_TOTAL_DOCUMENT_BYTES:
                warnings.append("跳过 %s：工程文档累计读取量超过 %d MiB 安全上限" % (
                    rel, MAX_PROJECT_TOTAL_DOCUMENT_BYTES // (1024 * 1024)))
                continue
            total_document_bytes += doc_size
            ole = OleFileIO(str(p))
            try:
                parsed.append(_sch_sheet_data(p, ole))
            finally:
                try:
                    ole.close()
                except Exception:
                    pass
        except Exception as e:
            warnings.append("解析 %s 失败：%s" % (rel, e))
    # 主 PCB（体积最大）排在前面，便于交叉探针默认对齐主电路板
    pcb_files.sort(key=lambda x: (-int(x.get("size") or 0), x.get("name") or ""))
    netlist = build_sch_netlist(parsed) if parsed else {"sheets": [], "nets": [], "stats": {}, "warnings": []}
    warnings.extend(netlist.get("warnings") or [])
    components = []
    for s in parsed:
        sname = s.get("name") or ""
        for c in s.get("components") or []:
            cc = dict(c)
            cc["sheet"] = sname
            components.append(cc)
    nets = _nets_from_netlist(netlist)
    stats = {
        "documents": len(docs), "sheets": len(parsed),
        "pcbs": len(pcb_files),
        "components": len(components), "nets": len(nets),
        "pins": int((netlist.get("stats") or {}).get("pins") or 0),
        "wires": sum(len(s.get("wires") or []) for s in parsed),
        "labels": sum(len(s.get("labels") or []) for s in parsed),
    }
    summary = {
        "type": "PROJECT", "file": os.path.basename(str(path)),
        "documents": len(docs), "sheets": len(parsed), "pcbs": len(pcb_files),
        "components": len(components), "nets": len(nets),
    }
    audit_texts = _sch_audit_texts(parsed)
    # 网表与审查文本构建完毕后，丢弃单页原理图中仅供连通性计算使用的临时图元，降低多页工程常驻内存
    for s in parsed:
        for transient_key in ("junctions", "no_erc", "sheet_symbols", "offsheet", "text_values", "params"):
            s.pop(transient_key, None)
    model = {
        "kind": "project", "summary": summary,
        "layers": [], "components": components, "nets": nets, "outline": [],
        "extents": {"x1": 0, "y1": 0, "x2": 1, "y2": 1},
        "stats": stats, "warnings": warnings, "documents": docs,
        "pcb_files": pcb_files, "_sheets": parsed,
        "sch_netlist": netlist, "sch_texts": audit_texts,
    }
    rows = []
    for s in parsed:
        rows.append("[原理图] %s · 器件 %d · 导线 %d · 线束 %d" % (
            s.get("name") or "?", len(s.get("components") or []),
            len(s.get("wires") or []), len(s.get("harnesses") or [])))
    for pf in pcb_files:
        rows.append("[PCB] %s · %.1f KB" % (pf["name"], (pf.get("size") or 0) / 1024.0))
    if not rows:
        rows = list(docs) or ["工程中没有找到原理图/PCB 文档"]
    h = 120 + 22 * min(len(rows), 28)
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 %d" data-coord="none">' % h,
             '<rect width="800" height="%d" fill="#0e1417"/>' % h,
             '<text x="30" y="46" fill="#e8d96a" font-family="Consolas" font-size="22">Altium 多页工程（上方下拉可切换任意原理图页或关联 PCB）</text>',
             '<text x="30" y="76" fill="#9fb7a8" font-family="Consolas" font-size="13">'
             + _esc("%d 个工程文档 · %d 页原理图 · %d 块 PCB · %d 个器件 · %d 个整机网络" % (
                 len(docs), len(parsed), len(pcb_files), len(components), len(nets))) + '</text>']
    for i, row in enumerate(rows[:28]):
        col = "#7fc2f7" if row.startswith("[PCB]") else "#8fd3a6"
        parts.append('<text x="30" y="%d" fill="%s" font-family="Consolas" font-size="13">%s</text>'
                     % (106 + i * 22, col, _esc(row)))
    parts.append('</svg>')
    return model, None, "".join(parts)


def _load_project_scoped(self, path):
    token = _OLE_BUDGET.set(_OleReadBudget())
    try:
        return _load_project_impl(path)
    finally:
        _OLE_BUDGET.reset(token)


HardwareEngine._load_project = _load_project_scoped
