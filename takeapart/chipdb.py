"""芯片档案与 Flash 容量解码（离线、纯数据）。

给硬件分析的 MCU / Flash 候选补充可操作的档案：
- MCU：厂商 / 系列 / 内核 / 建议 Ghidra 架构（proc，与 ghidra_worker.LANG_MAP 对齐）/
  裸镜像基址 / 调试接口 / qemu-user 架构 / 说明
- SPI NOR、NAND、eMMC：按型号数字解码容量

所有结论来自型号字符串匹配，只作为载入与排查线索，实际参数以数据手册为准。
"""

import re

from .safe_text import safe_text

# 统一归一化：只保留大写字母与数字（"I.MX6" -> "IMX6"，"ESP32-C3" -> "ESP32C3"）
_NORM_RE = re.compile(r"[^A-Z0-9]+")


def _norm(text):
    # Chip names often originate in untrusted schematic/provider fields. Use
    # the shared scalar boundary so a hostile __str__ or huge object cannot
    # execute or allocate before the short lookup key is formed.
    return _NORM_RE.sub("", safe_text(text, 256, strip=True, clean=True).upper())


def _p(family, vendor, core, arch_label, proc, base="", debug="", qemu="", note=""):
    return {
        "family": family,
        "vendor": vendor,
        "core": core,
        "arch_label": arch_label,
        "proc": proc,
        "base": base,
        "debug": debug,
        "qemu": qemu,
        "note": note,
    }


_ST_M4 = "ARM Cortex-M4F"
_ST_M7 = "ARM Cortex-M7"
_ST_M33 = "ARM Cortex-M33"
_SWD = "SWD / JTAG"

# 顺序敏感：越具体的系列越靠前（STM32F1 先于 STM32，ESP32C3 先于 ESP32，MT7628 先于 MT76）
_MCU_RULES = (
    # ---- STMicroelectronics ----
    ("STM32MP", _p("STM32MP1", "STMicroelectronics", "ARM Cortex-A7 + Cortex-M4", "ARM", "ARM:ARMv7",
                   "", "UART / USB OTG", "arm", "MPU 运行 Linux，固件通常在 eMMC / 外部 Flash 的分区里")),
    ("STM32H7", _p("STM32H7", "STMicroelectronics", _ST_M7, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32F7", _p("STM32F7", "STMicroelectronics", _ST_M7, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32F4", _p("STM32F4", "STMicroelectronics", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32F3", _p("STM32F3", "STMicroelectronics", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32F2", _p("STM32F2", "STMicroelectronics", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32F1", _p("STM32F1", "STMicroelectronics", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32F0", _p("STM32F0", "STMicroelectronics", "ARM Cortex-M0", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32G4", _p("STM32G4", "STMicroelectronics", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32G0", _p("STM32G0", "STMicroelectronics", "ARM Cortex-M0+", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32L5", _p("STM32L5", "STMicroelectronics", _ST_M33, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD,
                   "", "Cortex-M33（ARMv8-M），Ghidra 可尝试 ARM:LE:32:Cortex")),
    ("STM32L4", _p("STM32L4", "STMicroelectronics", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32L1", _p("STM32L1", "STMicroelectronics", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32L0", _p("STM32L0", "STMicroelectronics", "ARM Cortex-M0+", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32U5", _p("STM32U5", "STMicroelectronics", _ST_M33, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD,
                   "", "Cortex-M33（ARMv8-M），Ghidra 可尝试 ARM:LE:32:Cortex")),
    ("STM32WB", _p("STM32WB", "STMicroelectronics", "ARM Cortex-M4F + Cortex-M0+", "ARM Cortex-M", "ARM:ARMv7-M",
                   "0x08000000", _SWD)),
    ("STM32WL", _p("STM32WL", "STMicroelectronics", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32C0", _p("STM32C0", "STMicroelectronics", "ARM Cortex-M0+", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM32", _p("STM32", "STMicroelectronics", "ARM Cortex-M", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("STM8", _p("STM8", "STMicroelectronics", "STM8", "STM8", "", "", "SWIM", "",
                "Ghidra 没有 STM8 语言，需要外部工具分析")),
    # ---- GigaDevice ----
    ("GD32VF1", _p("GD32VF1", "GigaDevice", "RISC-V (Nuclei N200)", "RISC-V", "riscv32", "0x08000000", "JTAG", "",
                   "RV32IMAC（按 32 位 RISC-V 载入）")),
    ("GD32F4", _p("GD32F4", "GigaDevice", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("GD32F3", _p("GD32F3", "GigaDevice", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("GD32F1", _p("GD32F1", "GigaDevice", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("GD32E23", _p("GD32E23", "GigaDevice", "ARM Cortex-M23", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("GD32", _p("GD32", "GigaDevice", "ARM Cortex-M", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    # ---- Artery / APM / MindMotion / Huada ----
    ("AT32F4", _p("AT32F4", "Artery", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("AT32F0", _p("AT32F0", "Artery", "ARM Cortex-M0+", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("AT32", _p("AT32", "Artery", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("APM32F4", _p("APM32F4", "Geehy", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("APM32F1", _p("APM32F1", "Geehy", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("APM32", _p("APM32", "Geehy", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("MM32", _p("MM32", "MindMotion", "ARM Cortex-M0/M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("HC32", _p("HC32", "Huada (HDSC)", "ARM Cortex-M0+/M4", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD,
                "", "Flash 基址按数据手册确认（常见 0x00000000）")),
    # ---- WCH ----
    ("CH32V3", _p("CH32V3", "WCH", "RISC-V RV32 (QingKe V4F)", "RISC-V", "riscv32", "0x08000000",
                  "WCH-Link (SWD) / JTAG", "", "RV32IMACF（按 32 位 RISC-V 载入）")),
    ("CH32V2", _p("CH32V2", "WCH", "RISC-V RV32 (QingKe V4B)", "RISC-V", "riscv32", "0x08000000",
                  "WCH-Link (SWD) / JTAG", "", "RV32IMAC（按 32 位 RISC-V 载入）")),
    ("CH32V1", _p("CH32V1", "WCH", "RISC-V RV32 (QingKe V3A)", "RISC-V", "riscv32", "0x08000000",
                  "WCH-Link (SWD) / JTAG", "", "RV32IMAC（按 32 位 RISC-V 载入）")),
    ("CH32V", _p("CH32V", "WCH", "RISC-V RV32", "RISC-V", "riscv32", "0x08000000",
                 "WCH-Link (SWD) / JTAG", "", "按 32 位 RISC-V 载入")),
    ("CH32F", _p("CH32F", "WCH", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x08000000", _SWD)),
    ("CH32", _p("CH32", "WCH", "RISC-V / ARM Cortex-M", "RISC-V", "riscv32", "0x08000000", "WCH-Link / SWD")),
    ("CH57", _p("CH57", "WCH", "RISC-V RV32 (QingKe V4A)", "RISC-V", "riscv32", "0x00000000", "WCH-Link (SWD)",
                "", "按 32 位 RISC-V 载入")),
    ("CH58", _p("CH58", "WCH", "RISC-V RV32 (QingKe V4A)", "RISC-V", "riscv32", "0x00000000", "WCH-Link (SWD)",
                "", "按 32 位 RISC-V 载入")),
    # ---- Espressif ----
    ("ESP32C3", _p("ESP32-C3", "Espressif", "RISC-V RV32IMC", "RISC-V", "riscv32", "",
                   "UART0 / JTAG (USB Serial/JTAG)", "", "ESP 固件多为带头的多段镜像，建议先扫描切分再定位代码段")),
    ("ESP32C6", _p("ESP32-C6", "Espressif", "RISC-V RV32 + Wi-Fi 6/BLE", "RISC-V", "riscv32", "",
                   "UART0 / JTAG (USB Serial/JTAG)", "", "ESP 固件多为带头的多段镜像，建议先扫描切分再定位代码段")),
    ("ESP32H2", _p("ESP32-H2", "Espressif", "RISC-V RV32 (BLE/802.15.4)", "RISC-V", "riscv32", "",
                   "UART0 / JTAG", "", "ESP 固件多为带头的多段镜像，建议先扫描切分再定位代码段")),
    ("ESP32S3", _p("ESP32-S3", "Espressif", "Xtensa LX7", "Xtensa", "XTENSA", "",
                   "UART0 / JTAG (USB Serial/JTAG)", "", "ESP 固件多为带头的多段镜像，建议先扫描切分再定位代码段")),
    ("ESP32S2", _p("ESP32-S2", "Espressif", "Xtensa LX7", "Xtensa", "XTENSA", "",
                   "UART0 / JTAG (USB Serial/JTAG)", "", "ESP 固件多为带头的多段镜像，建议先扫描切分再定位代码段")),
    ("ESP32", _p("ESP32", "Espressif", "Xtensa LX6 (双核)", "Xtensa", "XTENSA", "",
                 "UART0 / JTAG", "", "ESP 固件多为带头的多段镜像；IROM 常映射在 0x400D0000、IRAM 在 0x40080000")),
    ("ESP8266", _p("ESP8266", "Espressif", "Xtensa LX106", "Xtensa", "XTENSA", "",
                   "UART0 / GPIO0 下载模式", "", "Flash 从 0x1000 起映射到 0x40200000，裸镜像载入前需跳过 0x1000 头部")),
    ("ESP8285", _p("ESP8285", "Espressif", "Xtensa LX106", "Xtensa", "XTENSA", "",
                   "UART0 / GPIO0 下载模式", "", "同 ESP8266，内置 1 MB Flash")),
    # ---- Nordic ----
    ("NRF53", _p("NRF53", "Nordic", _ST_M33, "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", "SWD",
                 "", "Cortex-M33（ARMv8-M），Ghidra 可尝试 ARM:LE:32:Cortex")),
    ("NRF52", _p("NRF52", "Nordic", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", "SWD")),
    ("NRF51", _p("NRF51", "Nordic", "ARM Cortex-M0", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", "SWD")),
    ("NRF91", _p("NRF91", "Nordic", _ST_M33, "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", "SWD")),
    ("NRF", _p("NRF", "Nordic", "ARM Cortex-M", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", "SWD")),
    # ---- Raspberry Pi ----
    ("RP2040", _p("RP2040", "Raspberry Pi", "ARM Cortex-M0+ (双核)", "ARM Cortex-M", "ARM:ARMv7-M",
                  "0x10000000", "SWD (SWCLK/SWDIO) / BOOTSEL", "",
                  "Boot ROM 在 0x00000000，外部 Flash 映射在 0x10000000")),
    ("RP2350", _p("RP2350", "Raspberry Pi", "ARM Cortex-M33 / RISC-V Hazard3", "ARM Cortex-M", "ARM:ARMv7-M",
                  "0x10000000", "SWD / BOOTSEL", "", "Flash 映射在 0x10000000")),
    # ---- NXP ----
    ("LPC55", _p("LPC55", "NXP", _ST_M33, "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("LPC54", _p("LPC54", "NXP", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("LPC17", _p("LPC17", "NXP", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("LPC11", _p("LPC11", "NXP", "ARM Cortex-M0", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("LPC13", _p("LPC13", "NXP", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("LPC8", _p("LPC8", "NXP", "ARM Cortex-M0+", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("LPC", _p("LPC", "NXP", "ARM Cortex-M", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("SAMD", _p("SAMD", "Microchip", "ARM Cortex-M0+/M4F", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("SAML", _p("SAML", "Microchip", "ARM Cortex-M0+/M4F", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("SAME", _p("SAME", "Microchip", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("SAM4", _p("SAM4", "Microchip", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("SAM3", _p("SAM3", "Microchip", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("SAM", _p("SAM", "Microchip", "ARM Cortex-M", "ARM Cortex-M", "ARM:ARMv7-M", "0x00000000", _SWD)),
    ("MIMXRT", _p("i.MX RT", "NXP", _ST_M7, "ARM Cortex-M", "ARM:ARMv7-M", "0x60000000", "JTAG / SWD",
                  "", "FlexSPI NOR 映射在 0x60000000，RAM 在 0x20000000")),
    ("IMXRT", _p("i.MX RT", "NXP", _ST_M7, "ARM Cortex-M", "ARM:ARMv7-M", "0x60000000", "JTAG / SWD",
                 "", "FlexSPI NOR 映射在 0x60000000，RAM 在 0x20000000")),
    ("IMX8", _p("i.MX 8", "NXP", "ARM Cortex-A53/A72", "ARM64", "ARM:ARMv8-A", "", "UART / USB OTG",
                "aarch64", "运行 Linux，固件在 eMMC / NAND 分区或启动镜像里")),
    ("IMX7", _p("i.MX 7", "NXP", "ARM Cortex-A7 + Cortex-M4", "ARM", "ARM:ARMv7", "", "UART / USB OTG", "arm")),
    ("IMX6", _p("i.MX 6", "NXP", "ARM Cortex-A9", "ARM", "ARM:ARMv7", "", "UART / USB OTG", "arm",
                "运行 Linux，固件在 eMMC / NAND 分区或启动镜像里")),
    ("IMX", _p("i.MX", "NXP", "ARM Cortex-A/M", "ARM", "ARM:ARMv7")),
    # ---- TI ----
    ("MSP430", _p("MSP430", "Texas Instruments", "MSP430 (16 位)", "MSP430", "msp430", "",
                  "Spy-Bi-Wire / JTAG", "", "Ghidra 没有 MSP430 语言，可查看反汇编/伪 C")),
    ("AM335", _p("AM335x", "Texas Instruments", "ARM Cortex-A8", "ARM", "ARM:ARMv7", "", "UART / JTAG", "arm")),
    # ---- Microchip ----
    ("PIC32", _p("PIC32", "Microchip", "MIPS32 M4K/microAptiv", "MIPS", "mipsl", "0x9D000000", "ICSP / JTAG",
                 "", "PIC32 虚拟地址 0x9D000000（物理 0x1D000000）")),
    ("PIC16", _p("PIC16", "Microchip", "PIC16 (8 位)", "PIC", "", "", "ICSP")),
    ("PIC18", _p("PIC18", "Microchip", "PIC18 (8 位)", "PIC", "", "", "ICSP")),
    ("PIC", _p("PIC", "Microchip", "PIC (8 位)", "PIC", "", "", "ICSP")),
    ("ATMEGA", _p("ATmega", "Microchip", "AVR (8 位)", "AVR", "AVR", "", "ISP / debugWIRE")),
    ("ATTINY", _p("ATtiny", "Microchip", "AVR (8 位)", "AVR", "AVR", "", "ISP / debugWIRE")),
    ("AVR", _p("AVR", "Microchip", "AVR (8 位)", "AVR", "AVR", "", "ISP")),
    # ---- Infineon / Cypress ----
    ("XMC", _p("XMC", "Infineon", _ST_M4, "ARM Cortex-M", "ARM:ARMv7-M", "", _SWD)),
    ("CY8", _p("PSoC", "Infineon/Cypress", "ARM Cortex-M0/M3/M4", "ARM Cortex-M", "ARM:ARMv7-M", "", _SWD)),
    # ---- Nuvoton / WinnerMicro ----
    ("N76E", _p("N76E", "Nuvoton", "8051 (1T)", "8051", "8051", "", "ISP / ICP")),
    ("N76", _p("N76", "Nuvoton", "8051 (1T)", "8051", "8051", "", "ISP / ICP")),
    ("NUC", _p("NUC", "Nuvoton", "ARM Cortex-M0/M4", "ARM Cortex-M", "ARM:ARMv7-M", "", _SWD)),
    ("W600", _p("W600", "WinnerMicro", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "", "UART 下载 / SWD")),
    ("W60", _p("W60", "WinnerMicro", "ARM Cortex-M3", "ARM Cortex-M", "ARM:ARMv7-M", "", "UART 下载 / SWD")),
    # ---- MediaTek ----
    ("MT7622", _p("MT7622", "MediaTek", "ARM Cortex-A53", "ARM64", "ARM:ARMv8-A", "", "UART / JTAG", "aarch64",
                  "运行 Linux，从 Flash 里的 uImage / rootfs 分析")),
    ("MT798", _p("MT798x", "MediaTek", "ARM Cortex-A53", "ARM64", "ARM:ARMv8-A", "", "UART / JTAG", "aarch64",
                 "运行 Linux，从 Flash 里的 uImage / rootfs 分析")),
    ("MT7621", _p("MT7621", "MediaTek", "MIPS 1004Kc (双核)", "MIPS", "mipsl", "0x80000000", "UART / JTAG",
                  "mipsel", "运行 Linux，从 Flash 里的 uImage / rootfs 分析")),
    ("MT7620", _p("MT7620", "MediaTek", "MIPS 24KEc", "MIPS", "mipsl", "0x80000000", "UART / JTAG",
                  "mipsel", "运行 Linux，从 Flash 里的 uImage / rootfs 分析")),
    ("MT7628", _p("MT7628", "MediaTek", "MIPS 24KEc", "MIPS", "mipsl", "0x80000000", "UART / JTAG",
                  "mipsel", "运行 Linux，从 Flash 里的 uImage / rootfs 分析")),
    ("MT7688", _p("MT7688", "MediaTek", "MIPS 24KEc", "MIPS", "mipsl", "0x80000000", "UART / JTAG",
                  "mipsel", "运行 Linux，从 Flash 里的 uImage / rootfs 分析")),
    ("MT76", _p("MT76xx", "MediaTek", "MIPS / ARM", "MIPS", "mipsl", "0x80000000", "UART / JTAG", "mipsel")),
    ("MTK", _p("MTK", "MediaTek", "ARM / MIPS", "MIPS / ARM", "", "")),
    # ---- Realtek ----
    ("RTL838", _p("RTL838x", "Realtek", "MIPS 4KEc", "MIPS", "mipsl", "0x80000000", "UART / JTAG",
                  "mipsel", "运行 Linux，从 Flash 里的 uImage / rootfs 分析")),
    ("RTL839", _p("RTL839x", "Realtek", "MIPS 34Kc", "MIPS", "mipsl", "0x80000000", "UART / JTAG", "mipsel")),
    ("RTL8197", _p("RTL8197", "Realtek", "MIPS 24Kc", "MIPS", "mipsl", "0x80000000", "UART / JTAG", "mipsel")),
    ("RTL87", _p("RTL87xx", "Realtek", "ARM Cortex-M / MIPS", "ARM Cortex-M", "ARM:ARMv7-M", "", "UART / SWD")),
    ("RTL8", _p("RTL8xxx", "Realtek", "MIPS", "MIPS", "mipsl", "0x80000000", "UART / JTAG", "mipsel")),
    ("RTL9", _p("RTL9xxx", "Realtek", "MIPS / ARM", "MIPS / ARM", "mipsl", "", "UART / JTAG")),
    # ---- HiSilicon ----
    ("HI3516", _p("Hi3516", "HiSilicon", "ARM Cortex-A7", "ARM", "ARM:ARMv7", "", "UART / JTAG", "arm",
                  "运行 Linux，从 Flash 里的 uImage / rootfs 分析")),
    ("HI3518", _p("Hi3518", "HiSilicon", "ARM Cortex-A7", "ARM", "ARM:ARMv7", "", "UART / JTAG", "arm")),
    ("HI3519", _p("Hi3519", "HiSilicon", "ARM Cortex-A53/A7", "ARM", "ARM:ARMv7", "", "UART / JTAG", "arm")),
    ("HI3559", _p("Hi3559", "HiSilicon", "ARM Cortex-A73/A53", "ARM64", "ARM:ARMv8-A", "", "UART / JTAG", "aarch64")),
    ("HI35", _p("Hi35xx", "HiSilicon", "ARM Cortex-A", "ARM", "ARM:ARMv7", "", "UART / JTAG", "arm")),
    # ---- Rockchip / Allwinner / Ingenic ----
    ("RK3399", _p("RK3399", "Rockchip", "ARM Cortex-A72/A53", "ARM64", "ARM:ARMv8-A", "", "UART / MaskROM (USB)",
                  "aarch64", "运行 Linux，从启动镜像 / rootfs 分析")),
    ("RK3328", _p("RK3328", "Rockchip", "ARM Cortex-A53", "ARM64", "ARM:ARMv8-A", "", "UART / MaskROM (USB)",
                  "aarch64")),
    ("RK356", _p("RK356x", "Rockchip", "ARM Cortex-A55", "ARM64", "ARM:ARMv8-A", "", "UART / MaskROM (USB)",
                 "aarch64")),
    ("RK358", _p("RK3588", "Rockchip", "ARM Cortex-A76/A55", "ARM64", "ARM:ARMv8-A", "", "UART / MaskROM (USB)",
                 "aarch64")),
    ("RK33", _p("RK33xx", "Rockchip", "ARM Cortex-A", "ARM64", "ARM:ARMv8-A", "", "UART / MaskROM (USB)", "aarch64")),
    ("RK35", _p("RK35xx", "Rockchip", "ARM Cortex-A", "ARM64", "ARM:ARMv8-A", "", "UART / MaskROM (USB)", "aarch64")),
    ("RV1126", _p("RV1126", "Rockchip", "ARM Cortex-A7 + RISC-V", "ARM", "ARM:ARMv7", "", "UART / MaskROM (USB)", "arm")),
    ("T113", _p("T113", "Allwinner", "ARM Cortex-A7 / RISC-V", "ARM", "ARM:ARMv7", "", "FEL / UART", "arm")),
    ("V3S", _p("V3s", "Allwinner", "ARM Cortex-A7", "ARM", "ARM:ARMv7", "", "FEL / UART", "arm")),
    ("F1C100", _p("F1C100s", "Allwinner", "ARM926EJ-S (ARMv5)", "ARM", "ARM:ARMv7", "", "FEL / UART", "arm",
                  "ARM9（ARMv5），Ghidra 可改用 ARM:LE:32:v5t")),
    ("F1C200", _p("F1C200s", "Allwinner", "ARM926EJ-S (ARMv5)", "ARM", "ARM:ARMv7", "", "FEL / UART", "arm",
                  "ARM9（ARMv5），Ghidra 可改用 ARM:LE:32:v5t")),
    ("F1C", _p("F1C", "Allwinner", "ARM9 (ARMv5)", "ARM", "ARM:ARMv7", "", "FEL / UART", "arm")),
    ("X1000", _p("X1000", "Ingenic", "XBurst (MIPS32r2)", "MIPS", "mipsl", "", "USB Boot / UART", "mipsel")),
    ("X1500", _p("X1500", "Ingenic", "XBurst (MIPS32r2)", "MIPS", "mipsl", "", "USB Boot / UART", "mipsel")),
    ("X2000", _p("X2000", "Ingenic", "XBurst (MIPS32r2)", "MIPS", "mipsl", "", "USB Boot / UART", "mipsel")),
    ("JZ47", _p("JZ47xx", "Ingenic", "XBurst (MIPS32r2)", "MIPS", "mipsl", "", "USB Boot / UART", "mipsel")),
    ("INGENIC", _p("Ingenic", "Ingenic", "XBurst (MIPS32r2)", "MIPS", "mipsl", "", "USB Boot / UART", "mipsel")),
    # ---- Broadcom / ColdFire / TriCore / 通用 RISC-V ----
    ("BCM", _p("BCM", "Broadcom", "ARM / MIPS", "ARM / MIPS", "", "", "UART / JTAG")),
    ("MCF", _p("ColdFire", "NXP", "ColdFire (68k)", "ColdFire", "", "", "BDM / JTAG",
               "", "Ghidra 可尝试 ColdFire 语言")),
    ("COLDFIRE", _p("ColdFire", "NXP", "ColdFire (68k)", "ColdFire", "", "", "BDM / JTAG",
                    "", "Ghidra 可尝试 ColdFire 语言")),
    ("TRICORE", _p("TriCore", "Infineon", "TriCore (32 位)", "TriCore", "TRICORE", "", "DAP / JTAG")),
    ("RISCV", _p("RISC-V", "RISC-V", "RISC-V", "RISC-V", "riscv", "", "JTAG")),
)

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
    """按型号/注释字符串查 MCU 档案；未命中返回 None。"""
    key = _norm(text)
    if not key:
        return None
    for token, prof in _MCU_RULES:
        if token in key:
            out = dict(prof)
            out["matched_key"] = token
            return out
    return None


def mcu_profiles():
    """返回全部档案（调试/测试用）。"""
    return [dict(p) for _k, p in _MCU_RULES]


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
