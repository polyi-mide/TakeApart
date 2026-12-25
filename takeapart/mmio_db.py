"""MCU 内存映射与外设 MMIO 寄存器档案（离线、纯数据）。

用途：
1. Ghidra 载入裸机固件（.bin）时自动补齐未初始化的 SRAM 段与 volatile 外设 MMIO 段，
   并为常见外设寄存器打上符号名（如 IWDG_KR、USART1_DR、GPIOB_BSRR），避免反编译器
   把外设轮询当死循环优化掉或只显示裸十六进制常量。
2. 软硬联动（cross.py）在无符号、零字符串的裸机固件里直接按常量池/外设基址命中定位
   看门狗喂狗、串口通信、GPIO 控制、Flash 读保护（RDP/APPROTECT）与反调试（DHCSR）线索。
"""

import struct

# 通用 Cortex-M 系统控制空间（SCS：SysTick / NVIC / SCB / CoreDebug）
_CORTEX_M_REGIONS = (
    ("SRAM", 0x20000000, 0x00080000, True, True, False, False),
    ("PERIPH", 0x40000000, 0x20000000, True, True, False, True),
    ("CORTEX_M_SCS", 0xE000E000, 0x00010000, True, True, False, True),
)

_CORTEX_M_SCS_REGS = (
    (0xE000E010, "SYST_CSR", "SysTick", "timer", "SysTick 控制与状态"),
    (0xE000E014, "SYST_RVR", "SysTick", "timer", "SysTick 重装载值"),
    (0xE000ED00, "SCB_CPUID", "SCB", "system", "CPU ID 基址寄存器"),
    (0xE000ED04, "SCB_ICSR", "SCB", "system", "中断控制及状态"),
    (0xE000ED08, "SCB_VTOR", "SCB", "boot", "向量表偏移（Bootloader 跳转标志）"),
    (0xE000ED0C, "SCB_AIRCR", "SCB", "reset", "应用中断及软复位控制"),
    (0xE000EDF0, "DCB_DHCSR", "CoreDebug", "protection", "调试停机控制（常用于固件反调试检测 C_DEBUGEN）"),
)

# STM32F1 / GD32F1 / AT32F403 / APM32F1 / CH32V1-V2-V3（青稞 RV32 兼容同款 APB1/APB2 外设基址）
_STM32F1_REGS = (
    # Watchdog
    (0x40003000, "IWDG_KR", "IWDG", "watchdog", "独立看门狗键寄存器（0xAAAA 喂狗 / 0xCCCC 启动 / 0x5555 解锁）"),
    (0x40003004, "IWDG_PR", "IWDG", "watchdog", "独立看门狗预分频"),
    (0x40003008, "IWDG_RLR", "IWDG", "watchdog", "独立看门狗重装载值"),
    (0x4000300C, "IWDG_SR", "IWDG", "watchdog", "独立看门狗状态"),
    (0x40002C00, "WWDG_CR", "WWDG", "watchdog", "窗口看门狗控制"),
    (0x40002C04, "WWDG_CFR", "WWDG", "watchdog", "窗口看门狗配置"),
    # RTC / BKP
    (0x40002800, "RTC_CRH", "RTC", "rtc", "RTC 控制高位"),
    (0x40002804, "RTC_CRL", "RTC", "rtc", "RTC 控制低位"),
    (0x40006C00, "BKP_BASE", "BKP", "backup", "备份寄存器与侵入检测（TAMPER）基址"),
    (0x40006C30, "BKP_CR", "BKP", "tamper", "侵入检测（TAMPER）引脚控制"),
    # UART / USART
    (0x40013800, "USART1_SR", "USART1", "uart", "USART1 状态（PA9/PA10 或 PB6/PB7）"),
    (0x40013804, "USART1_DR", "USART1", "uart", "USART1 数据收发寄存器"),
    (0x40013808, "USART1_BRR", "USART1", "uart", "USART1 波特率"),
    (0x4001380C, "USART1_CR1", "USART1", "uart", "USART1 控制1"),
    (0x40004400, "USART2_SR", "USART2", "uart", "USART2 状态（PA2/PA3）"),
    (0x40004404, "USART2_DR", "USART2", "uart", "USART2 数据收发寄存器"),
    (0x40004408, "USART2_BRR", "USART2", "uart", "USART2 波特率"),
    (0x40004800, "USART3_SR", "USART3", "uart", "USART3 状态（PB10/PB11）"),
    (0x40004804, "USART3_DR", "USART3", "uart", "USART3 数据收发寄存器"),
    # GPIOA..GPIOE
    (0x40010800, "GPIOA_CRL", "GPIOA", "gpio", "GPIOA 配置低（PA0..PA7）"),
    (0x40010804, "GPIOA_CRH", "GPIOA", "gpio", "GPIOA 配置高（PA8..PA15）"),
    (0x40010808, "GPIOA_IDR", "GPIOA", "gpio", "GPIOA 输入数据"),
    (0x4001080C, "GPIOA_ODR", "GPIOA", "gpio", "GPIOA 输出数据"),
    (0x40010810, "GPIOA_BSRR", "GPIOA", "gpio", "GPIOA 置位/复位"),
    (0x40010C00, "GPIOB_CRL", "GPIOB", "gpio", "GPIOB 配置低（PB0..PB7）"),
    (0x40010C08, "GPIOB_IDR", "GPIOB", "gpio", "GPIOB 输入数据"),
    (0x40010C0C, "GPIOB_ODR", "GPIOB", "gpio", "GPIOB 输出数据"),
    (0x40010C10, "GPIOB_BSRR", "GPIOB", "gpio", "GPIOB 置位/复位"),
    (0x40011000, "GPIOC_CRL", "GPIOC", "gpio", "GPIOC 配置低"),
    (0x40011008, "GPIOC_IDR", "GPIOC", "gpio", "GPIOC 输入数据（PC13 常接防拆/按键）"),
    (0x4001100C, "GPIOC_ODR", "GPIOC", "gpio", "GPIOC 输出数据"),
    (0x40011010, "GPIOC_BSRR", "GPIOC", "gpio", "GPIOC 置位/复位"),
    (0x40011408, "GPIOD_IDR", "GPIOD", "gpio", "GPIOD 输入数据"),
    (0x4001140C, "GPIOD_ODR", "GPIOD", "gpio", "GPIOD 输出数据"),
    # SPI / I2C / CAN / USB
    (0x40013000, "SPI1_CR1", "SPI1", "spi", "SPI1 控制（常接外部 SPI Flash W25Q/GD25）"),
    (0x40013008, "SPI1_SR", "SPI1", "spi", "SPI1 状态"),
    (0x4001300C, "SPI1_DR", "SPI1", "spi", "SPI1 数据寄存器"),
    (0x40003800, "SPI2_CR1", "SPI2", "spi", "SPI2 控制"),
    (0x4000380C, "SPI2_DR", "SPI2", "spi", "SPI2 数据寄存器"),
    (0x40005400, "I2C1_CR1", "I2C1", "i2c", "I2C1 控制（常接 EEPROM / RTC / 传感器）"),
    (0x40005410, "I2C1_DR", "I2C1", "i2c", "I2C1 数据寄存器"),
    (0x40005800, "I2C2_CR1", "I2C2", "i2c", "I2C2 控制"),
    (0x40006400, "CAN1_MCR", "CAN1", "fieldbus", "CAN1 主控制寄存器"),
    (0x40005C00, "USB_EP0R", "USB", "usb", "USB 全速设备寄存器基址"),
    # Flash / Option Bytes / RCC
    (0x40021000, "RCC_CR", "RCC", "system", "时钟控制寄存器"),
    (0x40021024, "RCC_CSR", "RCC", "reset", "复位源标志（可区分看门狗复位/引脚复位/上电复位）"),
    (0x40022000, "FLASH_ACR", "FLASH", "flash", "内部 Flash 访问控制"),
    (0x40022004, "FLASH_KEYR", "FLASH", "flash", "内部 Flash 解锁键（IAP 升级标志）"),
    (0x40022008, "FLASH_OPTKEYR", "FLASH", "protection", "选项字节解锁（RDP 读保护修改）"),
    (0x40022010, "FLASH_CR", "FLASH", "flash", "内部 Flash 编程/擦除控制"),
    (0x4002201C, "FLASH_OBR", "FLASH", "protection", "选项字节与读保护（RDPRT）状态"),
    (0x1FFFF800, "OPT_RDP_USER", "OB", "protection", "STM32F1 选项字节（RDP 读出保护配置区）"),
)

_STM32F4_REGS = (
    (0x40003000, "IWDG_KR", "IWDG", "watchdog", "独立看门狗键寄存器"),
    (0x40003004, "IWDG_PR", "IWDG", "watchdog", "独立看门狗预分频"),
    (0x40002C00, "WWDG_CR", "WWDG", "watchdog", "窗口看门狗控制"),
    (0x40002800, "RTC_TR", "RTC", "rtc", "RTC 时间与备份域基址"),
    (0x40002840, "RTC_TAFCR", "RTC", "tamper", "RTC 防拆检测配置"),
    (0x40002850, "RTC_BKP0R", "RTC", "backup", "RTC 备份寄存器 0"),
    (0x40011000, "USART1_SR", "USART1", "uart", "USART1 状态"),
    (0x40011004, "USART1_DR", "USART1", "uart", "USART1 数据寄存器"),
    (0x40004400, "USART2_SR", "USART2", "uart", "USART2 状态"),
    (0x40004404, "USART2_DR", "USART2", "uart", "USART2 数据寄存器"),
    (0x40004800, "USART3_SR", "USART3", "uart", "USART3 状态"),
    (0x40011400, "USART6_SR", "USART6", "uart", "USART6 状态"),
    (0x40020000, "GPIOA_MODER", "GPIOA", "gpio", "GPIOA 模式"),
    (0x40020010, "GPIOA_IDR", "GPIOA", "gpio", "GPIOA 输入"),
    (0x40020014, "GPIOA_ODR", "GPIOA", "gpio", "GPIOA 输出"),
    (0x40020018, "GPIOA_BSRR", "GPIOA", "gpio", "GPIOA 置位/复位"),
    (0x40020400, "GPIOB_MODER", "GPIOB", "gpio", "GPIOB 模式"),
    (0x40020410, "GPIOB_IDR", "GPIOB", "gpio", "GPIOB 输入"),
    (0x40020414, "GPIOB_ODR", "GPIOB", "gpio", "GPIOB 输出"),
    (0x40020418, "GPIOB_BSRR", "GPIOB", "gpio", "GPIOB 置位/复位"),
    (0x40020800, "GPIOC_MODER", "GPIOC", "gpio", "GPIOC 模式"),
    (0x40020810, "GPIOC_IDR", "GPIOC", "gpio", "GPIOC 输入"),
    (0x40020814, "GPIOC_ODR", "GPIOC", "gpio", "GPIOC 输出"),
    (0x40013000, "SPI1_CR1", "SPI1", "spi", "SPI1 控制"),
    (0x4001300C, "SPI1_DR", "SPI1", "spi", "SPI1 数据"),
    (0x40005400, "I2C1_CR1", "I2C1", "i2c", "I2C1 控制"),
    (0x40006400, "CAN1_MCR", "CAN1", "fieldbus", "CAN1 控制"),
    (0x50000000, "OTG_FS_GOTGCTL", "USB_OTG_FS", "usb", "USB OTG FS 基址"),
    (0x40023874, "RCC_CSR", "RCC", "reset", "复位标志寄存器"),
    (0x40023C04, "FLASH_KEYR", "FLASH", "flash", "内部 Flash 解锁键"),
    (0x40023C08, "FLASH_OPTKEYR", "FLASH", "protection", "选项字节解锁（RDP 等级配置）"),
    (0x40023C14, "FLASH_OPTCR", "FLASH", "protection", "选项字节控制（RDP / 写保护）"),
)

_NRF52_REGIONS = (
    ("SRAM", 0x20000000, 0x00040000, True, True, False, False),
    ("FICR_UICR", 0x10000000, 0x00002000, True, True, False, True),
    ("PERIPH", 0x40000000, 0x20000000, True, True, False, True),
    ("CORTEX_M_SCS", 0xE000E000, 0x00010000, True, True, False, True),
)

_NRF52_REGS = (
    (0x40010000, "NRF_WDT_TASKS_START", "WDT", "watchdog", "nRF52 看门狗启动"),
    (0x40010504, "NRF_WDT_CRV", "WDT", "watchdog", "nRF52 看门狗超时计数"),
    (0x40010600, "NRF_WDT_RR0", "WDT", "watchdog", "nRF52 看门狗喂狗寄存器 RR0（写入 0x6E524635）"),
    (0x40002000, "NRF_UART0_BASE", "UART0", "uart", "nRF52 UART0 / UARTE0 基址"),
    (0x40002518, "NRF_UART0_RXD", "UART0", "uart", "nRF52 UART0 接收数据"),
    (0x4000251C, "NRF_UART0_TXD", "UART0", "uart", "nRF52 UART0 发送数据"),
    (0x40003000, "NRF_SPIM0_TWIM0", "SPI0/TWI0", "spi", "nRF52 SPI0 / I2C0 基址"),
    (0x50000504, "NRF_P0_OUT", "P0", "gpio", "nRF52 GPIO P0 输出"),
    (0x50000510, "NRF_P0_IN", "P0", "gpio", "nRF52 GPIO P0 输入"),
    (0x4001E504, "NRF_NVMC_CONFIG", "NVMC", "flash", "nRF52 Flash 写/擦使能"),
    (0x10001208, "NRF_UICR_APPROTECT", "UICR", "protection", "nRF52 SWD 调试读保护（APPROTECT）"),
)

_RP2040_REGIONS = (
    ("SRAM", 0x20000000, 0x00042000, True, True, False, False),
    ("APB_PERIPH", 0x40000000, 0x00100000, True, True, False, True),
    ("USB_PERIPH", 0x50100000, 0x00020000, True, True, False, True),
    ("SIO", 0xD0000000, 0x00001000, True, True, False, True),
    ("CORTEX_M_SCS", 0xE000E000, 0x00010000, True, True, False, True),
)

_RP2040_REGS = (
    (0x40058000, "RP_WATCHDOG_CTRL", "WATCHDOG", "watchdog", "RP2040 看门狗控制"),
    (0x40058004, "RP_WATCHDOG_LOAD", "WATCHDOG", "watchdog", "RP2040 看门狗喂狗装载"),
    (0x40034000, "RP_UART0_DR", "UART0", "uart", "RP2040 UART0 数据寄存器"),
    (0x40038000, "RP_UART1_DR", "UART1", "uart", "RP2040 UART1 数据寄存器"),
    (0x4003C000, "RP_SPI0_BASE", "SPI0", "spi", "RP2040 SPI0 基址"),
    (0x40044000, "RP_I2C0_BASE", "I2C0", "i2c", "RP2040 I2C0 基址"),
    (0xD0000004, "RP_SIO_GPIO_IN", "SIO", "gpio", "RP2040 GPIO 输入读取"),
    (0xD0000010, "RP_SIO_GPIO_OUT", "SIO", "gpio", "RP2040 GPIO 输出控制"),
)

_CH32V_REGIONS = (
    ("SRAM", 0x20000000, 0x00020000, True, True, False, False),
    ("PERIPH", 0x40000000, 0x20000000, True, True, False, True),
    ("PFIC_SCS", 0xE000E000, 0x00010000, True, True, False, True),
)


def profile_for(family_or_proc: str, lang_id: str = "", base: int = 0):
    """根据芯片家族名或 Ghidra 语言 ID 选择对应的内存段与 MMIO 寄存器清单。"""
    key = (str(family_or_proc or "") + " " + str(lang_id or "")).upper()
    if "NRF5" in key or "NRF9" in key:
        return {"family": "nRF52", "regions": _NRF52_REGIONS,
                "regs": _NRF52_REGS + _CORTEX_M_SCS_REGS}
    if "RP2040" in key or "RP2350" in key or base == 0x10000000:
        return {"family": "RP2040", "regions": _RP2040_REGIONS,
                "regs": _RP2040_REGS + _CORTEX_M_SCS_REGS}
    if any(k in key for k in ("STM32F4", "STM32F2", "STM32F7", "GD32F4")):
        return {"family": "STM32F4/GD32F4", "regions": _CORTEX_M_REGIONS,
                "regs": _STM32F4_REGS + _CORTEX_M_SCS_REGS}
    if any(k in key for k in ("CH32V", "GD32VF", "RISCV:LE:32")):
        return {"family": "CH32V/RV32", "regions": _CH32V_REGIONS,
                "regs": _STM32F1_REGS}
    if any(k in key for k in ("STM32", "GD32", "AT32", "APM32", "MM32", "HC32",
                              "CH32F", "CORTEX", "ARMV7-M", "ARMV7M")):
        return {"family": "STM32F1/Cortex-M", "regions": _CORTEX_M_REGIONS,
                "regs": _STM32F1_REGS + _CORTEX_M_SCS_REGS}
    return None


def pin_to_gpio_periph(pin_name: str):
    """把原理图引脚名（如 PA9、PB5/TIM3_CH2、P0.13、GPIO12）映射为外设组与引脚号。"""
    import re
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


def scan_raw_mmio(data: bytes, family_or_proc: str = "", base: int = 0x08000000):
    """在无符号裸机固件（.bin）中快速扫描 32 位小端外设基址/寄存器常量池与 Cortex-M 向量表。

    即使固件没有任何 ASCII 字符串，也能定位看门狗（IWDG/WWDG/WDT）、UART、SPI、I2C、
    Flash 读保护（OPT/APPROTECT）与反调试（DHCSR）引用偏移。
    """
    if not data or len(data) < 16 or data[:4] == b"\x7fELF" or data[:2] == b"MZ":
        return None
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
        base = base or inferred_base
        prof = profile_for("RP2040" if inferred_base == 0x10000000 else "STM32F1", "", base)
    if prof is None:
        return None

    # 建立按 1KB 外设块对齐的快速查找表 + 精确寄存器表
    exact = {}
    block_map = {}
    for addr, name, periph, cat, desc in prof["regs"]:
        exact[addr] = (name, periph, cat, desc)
        blk = addr & 0xFFFFFC00
        block_map.setdefault(blk, (periph, cat, addr, name, desc))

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
            rname, periph, cat, desc = info
        else:
            binfo = block_map.get(val & 0xFFFFFC00)
            if binfo is None or abs(val - binfo[2]) > 0x80:
                continue
            periph, cat, _base_a, _r0, desc = binfo
            rname = "%s+0x%x" % (periph, val - (val & 0xFFFFFC00))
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
        }
    return {
        "family": prof["family"],
        "vector_table": vec_info,
        "iwdg_magic": iwdg_feed_magic,
        "hits": hits,
    }
