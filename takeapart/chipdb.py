"""芯片档案与 Flash 容量解码（离线、纯数据）。

给硬件分析的 MCU / Flash 候选补充可操作的档案：
- MCU：厂商 / 系列 / 内核 / 建议 Ghidra 架构（proc，与 ghidra_worker.LANG_MAP 对齐）/
  裸镜像基址 / 调试接口 / qemu-user 架构 / 说明
- SPI NOR、NAND、eMMC：按型号数字解码容量

所有结论来自型号字符串匹配，只作为载入与排查线索，实际参数以数据手册为准。
"""

import re

from . import chip_kb
from .safe_text import safe_text

# 统一归一化：只保留大写字母与数字（"I.MX6" -> "IMX6"，"ESP32-C3" -> "ESP32C3"）
_NORM_RE = re.compile(r"[^A-Z0-9]+")


def _norm(text):
    # Chip names often originate in untrusted schematic/provider fields. Use
    # the shared scalar boundary so a hostile __str__ or huge object cannot
    # execute or allocate before the short lookup key is formed.
    return _NORM_RE.sub("", safe_text(text, 256, strip=True, clean=True).upper())


# Compatibility snapshot loaded from the versioned Chip Family KB packs
# (``takeapart/chip_kb/*.json`` plus external ``TAKEAPART_CHIP_KB_DIRS`` packs).
_MCU_RULES = tuple(chip_kb.mcu_rules())

# 固件里出现这些家族记号时给出的线索（用于板上没有可识别 MCU 型号的情况）
FIRMWARE_TOKENS = (
    "STM32F0", "STM32F1", "STM32F2", "STM32F3", "STM32F4", "STM32F7", "STM32H7",
    "STM32G0", "STM32G4", "STM32L0", "STM32L1", "STM32L4", "STM32MP", "STM8",
    "GD32F1", "GD32F3", "GD32F4", "GD32VF1", "AT32F4", "AT32F0", "APM32", "MM32",
    "HC32", "CH32V", "CH32F", "CH57", "CH58",
    "ESP32", "ESP8266", "ESP8285", "NRF51", "NRF52", "NRF53", "NRF91",
    "RP2040", "RP2350", "ATMEGA", "ATTINY", "MSP430", "PIC32", "PIC18",
    "LPC17", "LPC18", "LPC43", "LPC54", "LPC55", "SAMD", "SAML", "SAME",
    "IMXRT", "IMX6", "IMX8", "AM335", "MT7620", "MT7621", "MT7628", "MT7688",
    "MT7622", "MT798", "RTL838", "RTL8197", "HI3516", "HI3518", "HI3520",
    "HI3559", "RK3399", "RK3328", "RK356", "RK358", "RV1126", "T113",
    "F1C100", "F1C200", "X1000", "X1500", "XMC", "CY8",
)


def lookup_mcu(text):
    """按型号/注释字符串查 MCU 档案（来自版本化可插拔芯片家族知识库）；未命中返回 None。"""
    return chip_kb.lookup_mcu(text)


def mcu_profiles():
    """返回全部档案（调试/测试用）。"""
    return [dict(p) for _k, p in chip_kb.mcu_rules()]


# ------------------------------ Flash 容量解码 ------------------------------

def _size_label(n):
    n = int(n or 0)
    if n >= 1024 ** 3 and n % (1024 ** 3) == 0:
        return "%d GB" % (n // (1024 ** 3))
    if n >= 1024 ** 2:
        mb = n / 1048576.0
        return ("%d MB" % int(mb)) if mb == int(mb) else ("%.1f MB" % mb)
    if n >= 1024:
        kb = n / 1024.0
        return ("%d KB" % int(kb)) if kb == int(kb) else ("%.1f KB" % kb)
    return "%d B" % n


# 前缀按长度/具体度排序：vendor 专用的放前面，通用 25Q 最后
_NOR_PREFIXES = (
    ("SST25VF", "Microchip", "SST25VF"), ("SST26VF", "Microchip", "SST26VF"),
    ("GD25LQ", "GigaDevice", "GD25LQ"), ("GD25Q", "GigaDevice", "GD25Q"),
    ("GD25B", "GigaDevice", "GD25B"), ("GD25W", "GigaDevice", "GD25W"),
    ("IS25LP", "ISSI", "IS25LP"), ("IS25WP", "ISSI", "IS25WP"), ("IS25LQ", "ISSI", "IS25LQ"),
    ("MX25L", "Macronix", "MX25L"), ("MX25U", "Macronix", "MX25U"), ("MX25R", "Macronix", "MX25R"),
    ("AT25SF", "Renesas/Adesto", "AT25SF"), ("AT25DF", "Renesas/Adesto", "AT25DF"),
    ("S25FL", "Infineon/Cypress", "S25FL"), ("S25HS", "Infineon/Cypress", "S25HS"),
    ("EN25Q", "Eon", "EN25Q"), ("EN25F", "Eon", "EN25F"), ("EN25T", "Eon", "EN25T"),
    ("XT25F", "XMC", "XT25F"), ("XT25Q", "XMC", "XT25Q"),
    ("FM25Q", "Fudan Micro", "FM25Q"), ("FM25F", "Fudan Micro", "FM25F"),
    ("MT25Q", "Micron", "MT25Q"), ("N25Q", "Micron", "N25Q"),
    ("BY25Q", "Boyamicro", "BY25Q"), ("ZB25VQ", "Zbit", "ZB25VQ"), ("P25Q", "Puya", "P25Q"),
    ("TH25Q", "TH", "TH25Q"), ("GM25Q", "GigaDevice", "GM25Q"),
    ("W25Q", "Winbond", "W25Q"), ("W25X", "Winbond", "W25X"),
    ("25Q", "SPI NOR", "25Q"), ("25X", "SPI NOR", "25X"),
)
_PREFIX_RE = "|".join(re.escape(p) for p, _v, _s in _NOR_PREFIXES)
# 型号里的容量代码（按“先长后短”排列，避免 128 被拆成 12 或 80 被拆成 8）
_CODE_RE = r"(512|256|128|064|032|016|080|081|161|321|641|116|132|164|80|40|20|10|16|32|64|01|00)"
_NOR_RE = re.compile(r"(?<![A-Z0-9])(%s)%s" % (_PREFIX_RE, _CODE_RE))
_NAND_RE = re.compile(r"(MT29F)(\d+)G(\d+)")
_EMMC_RE = re.compile(r"(?<![A-Z0-9])(THGBM|SDIN|MTFC)[A-Z0-9-]*?(\d{1,3})G")
_EMMC_KLM_RE = re.compile(r"(?<![A-Z0-9])(KLM)(\d{1,3})G")

_MBIT_TABLE = {
    "80": 8, "40": 4, "20": 2, "10": 1,
    "16": 16, "32": 32, "64": 64, "128": 128, "256": 256, "512": 512,
    "01": 1024, "00": 1024, "08": 8,
    "064": 64, "032": 32, "016": 16, "080": 8, "081": 8,
    "161": 16, "321": 32, "641": 64,
    "116": 16, "132": 32, "164": 64,
}
_VENDOR_OF = {p: v for p, v, _s in _NOR_PREFIXES}
_SERIES_OF = {p: s for p, _v, s in _NOR_PREFIXES}


def _decode_nor(match):
    prefix, code = match.group(1), match.group(2)
    mbit = _MBIT_TABLE.get(code)
    if mbit is None:
        return None
    if code == "01" and prefix not in ("W25Q", "N25Q", "MT25Q", "GD25Q", "IS25LP", "IS25WP"):
        return None
    cap = mbit * 1024 * 1024 // 8
    return {
        "kind": "spi-nor",
        "token": prefix + code,
        "series": _SERIES_OF.get(prefix, prefix),
        "vendor": _VENDOR_OF.get(prefix, ""),
        "mbit": mbit,
        "capacity_bytes": cap,
        "capacity_label": _size_label(cap),
        "note": "",
    }


def decode_flash(text):
    """从 Flash 型号/注释解码容量；识别不到返回 None。"""
    raw = safe_text(text, 256, strip=True, clean=True).upper()
    if not raw:
        return None
    # 1) SPI NOR（W25Q64 / GD25Q128 / MX25L256 / S25FL / N25Q / SST25VF016B ...）
    m = _NOR_RE.search(raw)
    if m:
        out = _decode_nor(m)
        if out:
            return out
    # 2) Micron NAND：MT29F4G08 -> 4 Gbit = 512 MB
    m = _NAND_RE.search(raw)
    if m:
        gbit = int(m.group(2))
        if 1 <= gbit <= 4096:
            cap = gbit * 1024 ** 3 // 8
            return {
                "kind": "nand", "token": m.group(0), "series": m.group(1),
                "vendor": "Micron", "mbit": gbit * 1024,
                "capacity_bytes": cap, "capacity_label": _size_label(cap),
                "note": "NAND 标称容量（按 Gbit 换算）",
            }
    # 3) eMMC：KLM8G / SDIN...-8G / THGBM... / MTFC4G ...
    m = _EMMC_RE.search(raw) or _EMMC_KLM_RE.search(raw)
    if m:
        gb = int(m.group(2))
        if 1 <= gb <= 1024:
            cap = gb * 1024 ** 3
            return {
                "kind": "emmc", "token": m.group(0), "series": m.group(1),
                "vendor": "", "mbit": gb * 8 * 1024,
                "capacity_bytes": cap, "capacity_label": _size_label(cap),
                "note": "eMMC 标称容量",
            }
    return None
