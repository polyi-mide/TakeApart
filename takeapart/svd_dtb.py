"""设备树（.dtb / .dts / .dtsi / 固件内嵌 FDT）与 CMSIS-SVD（.svd）外设内存映射引擎。

纯标准库、只读、严格内存上限：
1. 解析二进制 FDT（.dtb，或 FIT .itb / Rockchip resource.img / boot.img 内嵌 FDT）：
   还原完整节点树、phandle 符号表、#address-cells / #size-cells 与 ranges 总线地址平移，
   严格区分 CPU 物理 MMIO 外设与 I2C / SPI / MDIO / MTD 分区等子总线从设备。
2. 解析源码设备树（.dts / .dtsi）：
   自动追踪本地 #include / /include/（防环、限深、限流），处理常见宏（RK_PA0..PD7、GPIO/IRQ 标志等），
   并按顺序合并 &label { ... } 覆盖块（精确还原 .dts 将 .dtsi 中 disabled 节点改为 okay 的最终状态）。
3. 解析 CMSIS-SVD（.svd）：
   防御 XXE 实体炸弹，支持 peripheral derivedFrom、cluster、dim 数组展开、寄存器位域（fields）与中断号。
4. 内置常见嵌入式 IP 核寄存器偏移模板（snps,dw-apb-uart / arm,pl011 / snps,dw-wdt / rockchip,gpio /
   rockchip,i2c / rockchip,spi / rockchip,sfc / stm32-usart / stm32-iwdg / stm32-gpio 等），
   让仅有基址与 compatible 的设备树也能直接向 Ghidra 反编译器注入寄存器级 volatile 符号与结构体。
5. 设备树 ↔ Altium 原理图/PCB 交叉核对：
   自动对齐 chosen.stdout-path 调试串口与物理排针/波特率、I2C/SPI 从设备与板上芯片位号、外设启停状态。
"""

from __future__ import annotations

import copy
import os
import re
import struct
import xml.etree.ElementTree as ET
from xml.parsers import expat
from pathlib import Path

from . import chip_kb

MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_FDT_SCAN_BYTES = 128 * 1024 * 1024
MAX_FDT_BLOB_BYTES = 8 * 1024 * 1024
MAX_DTS_INCLUDES = 48
MAX_DTS_TOTAL_CHARS = 16 * 1024 * 1024
MAX_PERIPHERALS = 400
MAX_REGS_PER_PERIPH = 256
MAX_TOTAL_REGS = 12000
MAX_SUBDEVICES = 300
MAX_FIELDS_PER_REG = 32
MAX_SVD_ELEMENTS = 500_000
MAX_SVD_DEPTH = 128
MAX_SVD_ATTRIBUTES = 2_000_000

HWMAP_EXTS = (".dtb", ".dts", ".dtsi", ".svd", ".itb")

# ---------------- 常见设备树宏内置值（无内核头文件时也能求值 GPIO/中断属性） ----------------
_BUILTIN_MACROS: dict[str, int] = {
    "GPIO_ACTIVE_HIGH": 0,
    "GPIO_ACTIVE_LOW": 1,
    "GPIO_PUSH_PULL": 0,
    "GPIO_OPEN_DRAIN": 2,
    "GIC_SPI": 0,
    "GIC_PPI": 1,
    "IRQ_TYPE_NONE": 0,
    "IRQ_TYPE_EDGE_RISING": 1,
    "IRQ_TYPE_EDGE_FALLING": 2,
    "IRQ_TYPE_EDGE_BOTH": 3,
    "IRQ_TYPE_LEVEL_HIGH": 4,
    "IRQ_TYPE_LEVEL_LOW": 8,
    "RK_FUNC_GPIO": 0,
}
for _fn_i in range(1, 16):
    _BUILTIN_MACROS[f"RK_FUNC_{_fn_i}"] = _fn_i
for _grp_i, _grp_c in enumerate("ABCD"):
    for _pin_i in range(8):
        _BUILTIN_MACROS[f"RK_P{_grp_c}{_pin_i}"] = _grp_i * 8 + _pin_i


# ---------------- 常见嵌入式 IP 核寄存器偏移模板 ----------------
# 每项: (offset, reg_suffix, size_bytes, desc)
_REG_TEMPLATES: dict[str, list[tuple[int, str, int, str]]] = {
    "dw_apb_uart": [
        (0x00, "RBR_THR_DLL", 4, "接收缓冲 / 发送保持 / 波特率分频低字节"),
        (0x04, "IER_DLH", 4, "中断使能 / 波特率分频高字节"),
        (0x08, "IIR_FCR", 4, "中断标识 / FIFO 控制"),
        (0x0C, "LCR", 4, "线路控制（DLAB / 数据位 / 校验）"),
        (0x10, "MCR", 4, "Modem 控制"),
        (0x14, "LSR", 4, "线路状态（bit0 DR 数据就绪, bit5 THRE 发送空）"),
        (0x18, "MSR", 4, "Modem 状态"),
        (0x1C, "SCR", 4, "暂存寄存器"),
        (0x70, "FAR", 4, "FIFO 访问"),
        (0x7C, "USR", 4, "UART 状态（bit1 TFNF, bit3 RFNE）"),
        (0x80, "TFL", 4, "发送 FIFO 水位"),
        (0x84, "RFL", 4, "接收 FIFO 水位"),
        (0x88, "SRR", 4, "软件复位"),
    ],
    "pl011_uart": [
        (0x00, "DR", 4, "数据寄存器"),
        (0x04, "RSR_ECR", 4, "接收状态 / 错误清除"),
        (0x18, "FR", 4, "标志寄存器（TXFF / RXFE / BUSY）"),
        (0x24, "IBRD", 4, "整数波特率分频"),
        (0x28, "FBRD", 4, "小数波特率分频"),
        (0x2C, "LCR_H", 4, "线路控制"),
        (0x30, "CR", 4, "控制寄存器"),
        (0x38, "IMSC", 4, "中断屏蔽"),
        (0x44, "ICR", 4, "中断清除"),
    ],
    "stm32_usart_v2": [
        (0x00, "CR1", 4, "控制寄存器 1"),
        (0x04, "CR2", 4, "控制寄存器 2"),
        (0x08, "CR3", 4, "控制寄存器 3"),
        (0x0C, "BRR", 4, "波特率寄存器"),
        (0x1C, "ISR", 4, "中断与状态"),
        (0x20, "ICR", 4, "中断标志清除"),
        (0x24, "RDR", 4, "接收数据"),
        (0x28, "TDR", 4, "发送数据"),
    ],
    "dw_wdt": [
        (0x00, "CR", 4, "看门狗控制（bit0 WDT_EN 使能）"),
        (0x04, "TORR", 4, "超时周期范围"),
        (0x08, "CCVR", 4, "当前计数值"),
        (0x0C, "CRR", 4, "计数器重启（写 0x76 喂狗）"),
        (0x10, "STAT", 4, "中断状态"),
        (0x14, "EOI", 4, "清除中断"),
    ],
    "stm32_iwdg": [
        (0x00, "KR", 4, "键寄存器（0xAAAA 喂狗 / 0xCCCC 启动 / 0x5555 解锁）"),
        (0x04, "PR", 4, "预分频寄存器"),
        (0x08, "RLR", 4, "重装载寄存器"),
        (0x0C, "SR", 4, "状态寄存器"),
        (0x10, "WINR", 4, "窗口寄存器"),
    ],
    "rk_gpio_v2": [
        (0x00, "SWPORT_DR_L", 4, "数据输出低 16 位（高 16 位为写掩码）"),
        (0x04, "SWPORT_DR_H", 4, "数据输出高 16 位（高 16 位为写掩码）"),
        (0x08, "SWPORT_DDR_L", 4, "方向控制低 16 位"),
        (0x0C, "SWPORT_DDR_H", 4, "方向控制高 16 位"),
        (0x10, "INT_EN_L", 4, "中断使能低 16 位"),
        (0x14, "INT_EN_H", 4, "中断使能高 16 位"),
        (0x18, "INT_MASK_L", 4, "中断屏蔽低 16 位"),
        (0x1C, "INT_MASK_H", 4, "中断屏蔽高 16 位"),
        (0x20, "INT_TYPE_L", 4, "中断触发类型低 16 位"),
        (0x24, "INT_TYPE_H", 4, "中断触发类型高 16 位"),
        (0x28, "INT_POLARITY_L", 4, "中断极性低 16 位"),
        (0x2C, "INT_POLARITY_H", 4, "中断极性高 16 位"),
        (0x30, "INT_BOTHEDGE_L", 4, "双边沿触发低 16 位"),
        (0x34, "INT_BOTHEDGE_H", 4, "双边沿触发高 16 位"),
        (0x38, "DEBOUNCE_L", 4, "消抖控制低 16 位"),
        (0x3C, "DEBOUNCE_H", 4, "消抖控制高 16 位"),
        (0x48, "INT_STATUS", 4, "中断状态"),
        (0x50, "INT_RAWSTATUS", 4, "原始中断状态"),
        (0x60, "PORT_EOI_L", 4, "清除中断低 16 位"),
        (0x64, "PORT_EOI_H", 4, "清除中断高 16 位"),
        (0x70, "EXT_PORT", 4, "外部引脚电平输入采样"),
        (0x78, "VER_ID", 4, "GPIO 控制器版本 ID"),
    ],
    "stm32_gpio": [
        (0x00, "MODER", 4, "引脚模式"),
        (0x04, "OTYPER", 4, "输出类型"),
        (0x08, "OSPEEDR", 4, "输出速度"),
        (0x0C, "PUPDR", 4, "上下拉配置"),
        (0x10, "IDR", 4, "输入数据"),
        (0x14, "ODR", 4, "输出数据"),
        (0x18, "BSRR", 4, "置位/复位"),
        (0x1C, "LCKR", 4, "配置锁定"),
        (0x20, "AFRL", 4, "复用功能低 8 脚"),
        (0x24, "AFRH", 4, "复用功能高 8 脚"),
    ],
    "rk_i2c": [
        (0x00, "CON", 4, "I2C 控制（模式 / 使能 / START / STOP / ACK）"),
        (0x04, "CLKDIV", 4, "SCL 时钟分频"),
        (0x08, "MRXADDR", 4, "主机访问从设备地址"),
        (0x0C, "MRXRADDR", 4, "从设备内部寄存器地址"),
        (0x10, "MTXCNT", 4, "主机发送字节数"),
        (0x14, "MRXCNT", 4, "主机接收字节数"),
        (0x18, "IEN", 4, "中断使能"),
        (0x1C, "IPD", 4, "中断挂起标志"),
        (0x20, "FCNT", 4, "已完成传输计数"),
        (0x100, "TXDATA0", 4, "发送数据缓冲 0"),
        (0x104, "TXDATA1", 4, "发送数据缓冲 1"),
        (0x200, "RXDATA0", 4, "接收数据缓冲 0"),
        (0x204, "RXDATA1", 4, "接收数据缓冲 1"),
    ],
    "dw_i2c": [
        (0x00, "IC_CON", 4, "I2C 控制"),
        (0x04, "IC_TAR", 4, "目标从机地址"),
        (0x10, "IC_DATA_CMD", 4, "数据与读写命令缓冲"),
        (0x2C, "IC_INTR_STAT", 4, "中断状态"),
        (0x30, "IC_INTR_MASK", 4, "中断屏蔽"),
        (0x6C, "IC_ENABLE", 4, "I2C 使能"),
        (0x70, "IC_STATUS", 4, "控制器状态"),
        (0x80, "IC_TX_ABRT_SOURCE", 4, "传输中止原因"),
    ],
    "rk_spi": [
        (0x00, "CTRLR0", 4, "SPI 控制 0（极性 / 相位 / 位宽 / 模式）"),
        (0x04, "CTRLR1", 4, "SPI 控制 1（接收帧数）"),
        (0x08, "ENR", 4, "SPI 使能"),
        (0x0C, "SER", 4, "从机片选使能"),
        (0x10, "BAUDR", 4, "波特率分频"),
        (0x14, "TXFTLR", 4, "发送 FIFO 阈值"),
        (0x18, "RXFTLR", 4, "接收 FIFO 阈值"),
        (0x1C, "TXFLR", 4, "发送 FIFO 计数"),
        (0x20, "RXFLR", 4, "接收 FIFO 计数"),
        (0x24, "SR", 4, "SPI 状态"),
        (0x2C, "IMR", 4, "中断屏蔽"),
        (0x30, "ISR", 4, "中断状态"),
        (0x38, "ICR", 4, "中断清除"),
        (0x3C, "DMACR", 4, "DMA 控制"),
        (0x400, "TXDR", 4, "发送数据端口"),
        (0x800, "RXDR", 4, "接收数据端口"),
    ],
    "rk_sfc": [
        (0x00, "CTRL", 4, "串行 Flash 控制器配置"),
        (0x04, "IMR", 4, "中断屏蔽"),
        (0x08, "ICLR", 4, "中断清除"),
        (0x0C, "FTLR", 4, "FIFO 阈值"),
        (0x10, "RCVR", 4, "软复位恢复"),
        (0x1C, "ISR", 4, "中断状态"),
        (0x20, "FSR", 4, "FIFO 状态"),
        (0x24, "SR", 4, "控制器忙碌状态"),
        (0x80, "DMA_TRIGGER", 4, "DMA 触发"),
        (0x84, "DMA_ADDR", 4, "DMA 内存物理地址"),
        (0x88, "LEN_CTRL", 4, "传输长度模式"),
        (0x8C, "LEN_EXT", 4, "扩展传输字节长度"),
        (0x100, "CMD", 4, "SPI NOR/NAND 命令字"),
        (0x104, "ADDR", 4, "Flash 访问地址"),
        (0x108, "DATA", 4, "FIFO 数据读写窗口"),
    ],
    "rk_saradc": [
        (0x00, "DATA", 4, "ADC 采样结果（常用于 HW_ID / RECOVERY 按键检测）"),
        (0x04, "STAS", 4, "ADC 转换状态"),
        (0x08, "CTRL", 4, "ADC 通道选择与启动控制"),
        (0x0C, "DLY_PU_SOC", 4, "上电到启动转换延时"),
    ],
    "rk_pwm": [
        (0x00, "CNT", 4, "PWM 当前计数值"),
        (0x04, "PERIOD_HPR", 4, "周期寄存器"),
        (0x08, "DUTY_LPR", 4, "占空比有效宽度"),
        (0x0C, "CTRL", 4, "PWM 使能与输出模式"),
    ],
    "dw_gmac": [
        (0x0000, "MAC_CONFIG", 4, "MAC 配置"),
        (0x0004, "MAC_EXT_CONFIG", 4, "MAC 扩展配置"),
        (0x0008, "MAC_PACKET_FILTER", 4, "帧过滤"),
        (0x0200, "MDIO_ADDRESS", 4, "MDIO PHY 寄存器寻址"),
        (0x0204, "MDIO_DATA", 4, "MDIO PHY 读写数据"),
        (0x0300, "MAC_ADDR0_HIGH", 4, "MAC 地址 0 高位"),
        (0x0304, "MAC_ADDR0_LOW", 4, "MAC 地址 0 低位"),
        (0x1000, "DMA_MODE", 4, "DMA 总线模式与软复位"),
    ],
    "dw_mmc": [
        (0x00, "CTRL", 4, "SD/MMC 控制器总控"),
        (0x04, "PWREN", 4, "电源使能"),
        (0x08, "CLKDIV", 4, "时钟分频"),
        (0x10, "CLKENA", 4, "时钟输出使能"),
        (0x14, "TMOUT", 4, "超时设置"),
        (0x18, "CTYPE", 4, "卡总线位宽"),
        (0x1C, "BLKSIZ", 4, "块大小"),
        (0x20, "BYTCNT", 4, "传输字节计数"),
        (0x24, "INTMASK", 4, "中断屏蔽"),
        (0x28, "CMDARG", 4, "命令参数"),
        (0x2C, "CMD", 4, "命令寄存器"),
        (0x30, "RESP0", 4, "响应 0"),
        (0x40, "MINTSTS", 4, "屏蔽后中断状态"),
        (0x44, "RINTSTS", 4, "原始中断状态"),
        (0x48, "STATUS", 4, "控制器与 FIFO 状态"),
        (0x200, "FIFO_BASE", 4, "数据 FIFO 起始窗口"),
    ],
    "rk_canfd": [
        (0x000, "MODE", 4, "CAN/CAN-FD 工作模式（复位 / 自测 / 监听 / FD 使能）"),
        (0x004, "CMD", 4, "发送请求命令"),
        (0x008, "STATE", 4, "总线与收发状态"),
        (0x00C, "INT", 4, "中断标志"),
        (0x010, "INT_MASK", 4, "中断屏蔽"),
        (0x100, "NBTP", 4, "仲裁段位定时分频"),
        (0x104, "DBTP", 4, "数据段（CAN-FD）位定时分频"),
        (0x200, "TXFC", 4, "发送帧格式与 DLC"),
        (0x204, "TXID", 4, "发送帧 ID"),
        (0x208, "TXDAT0", 4, "发送负载字 0"),
        (0x300, "RXFC", 4, "接收帧格式与 DLC"),
        (0x304, "RXID", 4, "接收帧 ID"),
        (0x308, "RXDAT0", 4, "接收负载字 0"),
    ],
    "rk_tsadc": [
        (0x00, "USER_CON", 4, "TSADC 手动模式控制"),
        (0x04, "AUTO_CON", 4, "温度自动轮询与过温关断使能"),
        (0x08, "INT_EN", 4, "高低温阈值中断使能"),
        (0x0C, "INT_PD", 4, "温度告警中断挂起标志"),
        (0x20, "DATA0", 4, "温度传感器通道 0 采样值"),
        (0x24, "DATA1", 4, "温度传感器通道 1 采样值"),
        (0x28, "DATA2", 4, "温度传感器通道 2 采样值"),
        (0x2C, "DATA3", 4, "温度传感器通道 3 采样值"),
        (0x30, "COMP0_INT", 4, "通道 0 高温告警阈值"),
        (0x40, "COMP0_SHUT", 4, "通道 0 硬件强制过温保护阈值"),
    ],
    "rk_otp": [
        (0x0000, "SBPI_CTRL", 4, "OTP SBPI 接口控制"),
        (0x0004, "USER_CTRL", 4, "OTP 用户读模式使能"),
        (0x0008, "USER_ADDR", 4, "OTP 字偏移地址（ChipID / 安全启动公钥哈希 / MAC）"),
        (0x000C, "USER_ENABLE", 4, "触发单次 OTP 读取"),
        (0x0010, "USER_Q", 4, "OTP 读出数据字"),
        (0x0304, "INT_STATUS", 4, "OTP 操作完成中断状态"),
    ],
    "arm_gicv3": [
        (0x0000, "GICD_CTLR", 4, "GIC 分发器总控（Group0 / Group1NS / ARE 使能）"),
        (0x0004, "GICD_TYPER", 4, "支持的中断线数量与安全扩展能力"),
        (0x0008, "GICD_IIDR", 4, "GIC 实现者版本标识"),
        (0x0080, "GICD_IGROUPR0", 4, "中断安全分组 0"),
        (0x0100, "GICD_ISENABLER0", 4, "中断置位使能 0"),
        (0x0180, "GICD_ICENABLER0", 4, "中断清除使能 0"),
        (0x0200, "GICD_ISPENDR0", 4, "中断挂起置位 0"),
        (0x0280, "GICD_ICPENDR0", 4, "中断挂起清除 0"),
        (0x0400, "GICD_IPRIORITYR0", 4, "中断优先级 0"),
    ],
}


def _pick_reg_template(compat_list: list[str], node_name: str, periph_size: int):
    cblob = " ".join(compat_list).lower()
    nm = (node_name or "").lower()
    key = ""
    if any(k in cblob for k in ("dw-apb-uart", "ns16550", "rockchip,rk")) and (
            "uart" in cblob or nm.startswith(("serial@", "uart@"))):
        key = "dw_apb_uart"
    elif "pl011" in cblob or "sbsa-uart" in cblob:
        key = "pl011_uart"
    elif "stm32" in cblob and ("usart" in cblob or "uart" in cblob):
        key = "stm32_usart_v2"
    elif "dw-wdt" in cblob or ("rockchip" in cblob and "wdt" in cblob):
        key = "dw_wdt"
    elif "stm32-iwdg" in cblob:
        key = "stm32_iwdg"
    elif ("rockchip" in cblob and "gpio" in cblob) or ("gpio-bank" in cblob):
        key = "rk_gpio_v2"
    elif "stm32" in cblob and ("gpio" in cblob or (nm.startswith("gpio@") and "pinctrl" not in nm)):
        key = "stm32_gpio"
    elif "rockchip" in cblob and "i2c" in cblob:
        key = "rk_i2c"
    elif "designware-i2c" in cblob or "dw-i2c" in cblob:
        key = "dw_i2c"
    elif "rockchip" in cblob and "sfc" in cblob:
        key = "rk_sfc"
    elif "rockchip" in cblob and "spi" in cblob:
        key = "rk_spi"
    elif "tsadc" in cblob:
        key = "rk_tsadc"
    elif "saradc" in cblob:
        key = "rk_saradc"
    elif "rockchip" in cblob and "pwm" in cblob:
        key = "rk_pwm"
    elif "rockchip" in cblob and "can" in cblob:
        key = "rk_canfd"
    elif "rockchip" in cblob and "otp" in cblob:
        key = "rk_otp"
    elif "gic-v3" in cblob or "cortex-a15-gic" in cblob or "gic-400" in cblob:
        key = "arm_gicv3"
    elif any(k in cblob for k in ("dwmac", "qos-eth", "gmac", "stmmac")):
        key = "dw_gmac"
    elif any(k in cblob for k in ("dw-mshc", "rockchip,rk3288-dw-mshc", "rockchip,dw-mshc")):
        key = "dw_mmc"
    if not key:
        return []
    kb_rows = chip_kb.ip_template_registers(key)
    limit = periph_size if periph_size > 0 else 0x10000
    if kb_rows:
        return [
            (r["offset"], r["name"], r["size"], r["desc"])
            for r in kb_rows if r["offset"] + r["size"] <= limit
        ]
    rows = _REG_TEMPLATES.get(key) or []
    return [(off, rname, rsz, desc) for (off, rname, rsz, desc) in rows if off + rsz <= limit]


def _reg_side_effect_meta(reg_name: str, category: str, *, svd_read_action: str = "",
                          svd_modified_write: str = "", desc: str = "") -> dict:
    return chip_kb.classify_read_sensitive(
        reg_name,
        category=category,
        svd_read_action=svd_read_action,
        svd_modified_write=svd_modified_write,
        desc=desc,
    )


def _classify_node(node_name: str, compat_list: list[str]) -> str:
    nm = (node_name or "").lower().split("@", 1)[0]
    cblob = " ".join(compat_list).lower()
    blob = nm + " " + cblob
    if any(k in blob for k in ("watchdog", "wdt", "iwdg", "wwdg")):
        return "watchdog"
    if any(k in blob for k in ("uart", "serial", "usart", "pl011")):
        return "uart"
    if "i2c" in blob:
        return "i2c"
    if any(k in blob for k in ("sfc", "qspi", "fspi", "ospi")):
        return "flash_ctrl"
    if "spi" in blob:
        return "spi"
    if any(k in blob for k in ("gpio", "pinctrl")):
        return "gpio"
    if any(k in blob for k in ("ethernet", "gmac", "dwmac", "eth", "mdio")):
        return "ethernet"
    if any(k in blob for k in ("usb", "dwc3", "dwc2", "ehci", "ohci", "xhci", "usbdp", "combphy")):
        return "usb"
    if "pcie" in blob:
        return "pcie"
    if any(k in blob for k in ("mmc", "sdhci", "dw-mshc", "sdio", "emmc")):
        return "storage"
    if "can" in nm.split("-") or "can@" in (node_name or "").lower() or "rockchip,can" in cblob or "bosch,m_can" in cblob:
        return "can"
    if any(k in blob for k in ("saradc", "tsadc", "adc")):
        return "adc"
    if "pwm" in blob:
        return "pwm"
    if any(k in blob for k in ("cru", "clock-controller", "rcc", "pmucru")):
        return "clock"
    if any(k in blob for k in ("grf", "syscon", "ioc", "pmu")):
        return "syscon"
    if any(k in blob for k in ("rknn", "npu", "rkvdec", "rkvenc", "vepu", "vdpu", "rga", "vop", "gpu", "mali")):
        return "accel_media"
    if any(k in blob for k in ("otp", "efuse", "crypto", "rng", "trng")):
        return "security"
    if any(k in blob for k in ("interrupt-controller", "gic", "plic", "clint", "nvic")):
        return "irq"
    if any(k in blob for k in ("timer", "systick", "rtc")):
        return "timer"
    if any(k in blob for k in ("dma", "dmac")):
        return "dma"
    if any(k in blob for k in ("sram", "mmio-sram")):
        return "sram"
    return "periph"


def _clean_ident(raw: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", str(raw or "").strip())
    s = re.sub(r"_+", "_", s).strip("_")
    if not s:
        return "PERIPH"
    if s[0].isdigit():
        s = "P_" + s
    return s.upper()


def is_hwmap_file(path: str) -> bool:
    p = str(path or "").strip().lower()
    return p.endswith(HWMAP_EXTS)


# ====================================================================
# 1. 统一节点树数据结构（供二进制 .dtb 与源码 .dts 共用）
# ====================================================================

def _destroy_dt_tree(root: "_DTNode | None", phandle_map: dict | None = None):
    """显式拆解 _DTNode 父子双向引用环，让数万个临时节点与属性字节块在解析返回瞬间即被引用计数回收。"""
    if phandle_map is not None:
        phandle_map.clear()
    if root is None:
        return
    stack = [root]
    while stack:
        nd = stack.pop()
        if nd.children:
            stack.extend(nd.children.values())
            nd.children.clear()
        nd.props.clear()
        nd.parent = None


class _DTNode:
    __slots__ = ("name", "path", "label", "props", "children", "parent", "phandle")

    def __init__(self, name: str, path: str, parent: "_DTNode | None" = None, label: str = ""):
        self.name = name
        self.path = path
        self.label = label
        self.props: dict[str, object] = {}  # bytes (from FDT) or typed list (from DTS)
        self.children: dict[str, _DTNode] = {}
        self.parent = parent
        self.phandle = 0


def _prop_strings(val) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        out = []
        for item in val:
            if isinstance(item, str):
                out.append(item)
        return out
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val)
        if not raw:
            return []
        parts = [p.decode("utf-8", "ignore").strip() for p in raw.rstrip(b"\x00").split(b"\x00")]
        return [p for p in parts if p and all(32 <= ord(c) < 127 or c in "\t" for c in p)]
    if isinstance(val, str):
        return [val]
    return []


def _prop_cells(val) -> list[int]:
    if val is None:
        return []
    if isinstance(val, list):
        out = []
        for item in val:
            if isinstance(item, int):
                out.append(item & 0xFFFFFFFF)
        return out
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val)
        if len(raw) < 4 or (len(raw) % 4) != 0:
            return []
        return [struct.unpack_from(">I", raw, i)[0] for i in range(0, len(raw), 4)]
    if isinstance(val, int):
        return [val & 0xFFFFFFFF]
    return []


def _prop_u32(node: _DTNode, key: str, default: int | None = None) -> int | None:
    cells = _prop_cells(node.props.get(key))
    return cells[0] if cells else default


def _cells_to_int(cells: list[int], pos: int, count: int) -> int:
    v = 0
    for i in range(count):
        v = (v << 32) | (cells[pos + i] & 0xFFFFFFFF)
    return v


# ====================================================================
# 2. 二进制 FDT（.dtb / 内嵌 FDT）解析器
# ====================================================================

def _score_fdt_blob(blob: bytes) -> int:
    """给候选 FDT 打分：区分外层 U-Boot FIT (.itb) 包装器与真正的硬件设备树。"""
    if len(blob) < 48 or blob[:4] != b"\xd0\x0d\xfe\xed":
        return -1
    totalsize, off_struct, off_strings = struct.unpack_from(">III", blob, 4)
    if totalsize < 48 or totalsize > len(blob) or off_struct >= totalsize or off_strings >= totalsize:
        return -1
    sample = blob[:min(totalsize, 262144)]
    score = 1
    for kw, pts in ((b"compatible\x00", 10), (b"cpus\x00", 15), (b"aliases\x00", 10),
                    (b"chosen\x00", 8), (b"interrupt-controller\x00", 12),
                    (b"#address-cells\x00", 8), (b"status\x00", 6), (b"pinctrl", 6)):
        if kw in sample:
            score += pts
    if b"images\x00" in sample and b"configurations\x00" in sample and b"cpus\x00" not in sample:
        score -= 20  # 外层 FIT 容器，继续往内层找真实 fdt
    return score


def _extract_best_fdt(path: Path) -> tuple[bytes, int]:
    """从 .dtb 或固件/resource.img/FIT .itb 中定位得分最高的真实硬件 FDT。"""
    st = path.stat()
    if st.st_size < 48:
        raise ValueError("文件过小，不是有效的设备树 (.dtb)")
    best_blob = b""
    best_off = 0
    best_score = -1
    max_scan = min(st.st_size, MAX_FDT_SCAN_BYTES)
    chunk_sz = 4 * 1024 * 1024
    candidates = 0
    with path.open("rb") as f:
        pos = 0
        while pos < max_scan and candidates < 16:
            f.seek(pos)
            buf = f.read(min(chunk_sz + 64, max_scan - pos))
            if len(buf) < 48:
                break
            idx = 0
            while candidates < 16:
                hit = buf.find(b"\xd0\x0d\xfe\xed", idx)
                if hit < 0 or hit >= chunk_sz:
                    break
                abs_off = pos + hit
                idx = hit + 4
                f.seek(abs_off)
                hdr = f.read(40)
                if len(hdr) < 40:
                    continue
                tsize, off_st, off_str = struct.unpack_from(">III", hdr, 4)
                ver = struct.unpack_from(">I", hdr, 20)[0]
                if not (48 <= tsize <= min(MAX_FDT_BLOB_BYTES, st.st_size - abs_off)):
                    continue
                if ver < 2 or ver > 32 or off_st >= tsize or off_str >= tsize:
                    continue
                candidates += 1
                f.seek(abs_off)
                blob = f.read(tsize)
                sc = _score_fdt_blob(blob)
                if sc > best_score:
                    best_score = sc
                    best_blob = blob
                    best_off = abs_off
            pos += chunk_sz
    if not best_blob:
        raise ValueError("未在文件中找到合法的二进制设备树（FDT magic 0xd00dfeed）")
    return best_blob, best_off


def _parse_fdt_tree(blob: bytes) -> tuple[_DTNode, dict[str, str], dict[int, _DTNode]]:
    totalsize, off_struct, off_strings = struct.unpack_from(">III", blob, 4)
    blob = blob[:totalsize]
    str_block = blob[off_strings:]

    def cstr(buf: bytes, start: int) -> str:
        end = buf.find(b"\x00", start)
        if end < 0:
            end = len(buf)
        return buf[start:end].decode("utf-8", errors="replace")

    root = _DTNode("/", "/", None)
    stack: list[_DTNode] = []
    phandle_map: dict[int, _DTNode] = {}
    pos = off_struct
    n = len(blob)
    node_count = 0

    while pos + 4 <= n and node_count < 25000:
        tok = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        if tok == 1:  # FDT_BEGIN_NODE
            raw_end = blob.find(b"\x00", pos)
            if raw_end < 0:
                break
            name = blob[pos:raw_end].decode("utf-8", errors="replace")
            pos = (raw_end + 1 + 3) & ~3
            node_count += 1
            if not stack:
                stack.append(root)
            else:
                parent = stack[-1]
                cpath = ("/" + name) if parent.path == "/" else (parent.path + "/" + name)
                child = parent.children.get(name)
                if child is None:
                    child = _DTNode(name, cpath, parent)
                    parent.children[name] = child
                stack.append(child)
        elif tok == 2:  # FDT_END_NODE
            if stack:
                stack.pop()
        elif tok == 3:  # FDT_PROP
            if pos + 8 > n:
                break
            plen, nameoff = struct.unpack_from(">II", blob, pos)
            pos += 8
            if plen > n - pos:
                break
            raw = blob[pos:pos + plen]
            pos = (pos + plen + 3) & ~3
            if stack and plen <= 65536:
                cur = stack[-1]
                pname = cstr(str_block, nameoff)
                cur.props[pname] = raw
                if pname in ("phandle", "linux,phandle") and plen == 4:
                    ph = struct.unpack_from(">I", raw, 0)[0]
                    if ph:
                        cur.phandle = ph
                        phandle_map[ph] = cur
        elif tok == 4:  # FDT_NOP
            continue
        elif tok == 9:  # FDT_END
            break
        else:
            break

    # 利用 /__symbols__ 和 /aliases 为节点补齐可读标签（如 uart2, i2c3, sfc）
    path_to_node: dict[str, _DTNode] = {}
    idx_stack = [root]
    while idx_stack:
        cur_nd = idx_stack.pop()
        path_to_node[cur_nd.path] = cur_nd
        if cur_nd.children:
            idx_stack.extend(cur_nd.children.values())
    aliases: dict[str, str] = {}
    for meta_node_name, target_dict in (("__symbols__", None), ("aliases", aliases)):
        mnode = root.children.get(meta_node_name)
        if mnode is None:
            continue
        for k, raw in mnode.props.items():
            if k in ("phandle", "linux,phandle"):
                continue
            sl = _prop_strings(raw)
            if sl and sl[0].startswith("/"):
                if target_dict is not None:
                    target_dict[k] = sl[0]
                tnd = path_to_node.get(sl[0])
                if tnd is not None and not tnd.label:
                    tnd.label = k
    return root, aliases, phandle_map


# ====================================================================
# 3. 源码设备树（.dts / .dtsi）解析器（支持 #include + 宏替换 + &label 合并）
# ====================================================================

_RE_COMMENT = re.compile(r"/\*[\s\S]*?\*/|//[^\n]*")
_RE_INCLUDE = re.compile(r'^\s*(?:#\s*include|/include/)\s*[<"]([^>"]+)[>"]', re.M)
_RE_DEFINE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+([^\n]+)$", re.M)
_RE_CPP_DIRECTIVE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif|define|undef|pragma|error|warning|line)\b")


def _include_candidates(cur_file: Path, rel: str, root_dirs: list[Path]) -> list[Path]:
    """Return bounded, deterministic include candidates.

    Zephyr SDK bundles are often flattened for sharing a small DTS fixture.  In
    that layout ``#include <vendor/family/chip.dtsi>`` still refers to the
    sibling ``chip.dtsi``.  Keep the exact include paths first, then try the
    basename only in the including file's directory and the entry bundle
    directory (never climbing ancestor directories like ``%TEMP%`` or ``$HOME``).
    The helper is shared by the resolver and diagnostics so a missing include
    reports the paths that were actually considered.
    """
    rel_clean = rel.replace("\\", "/")
    if not rel_clean or rel_clean.startswith("/") or ":" in rel_clean:
        return []
    cands: list[Path] = [cur_file.parent / rel_clean]
    for rd in root_dirs:
        cands.append(rd / rel_clean)
        cands.append(rd / "include" / rel_clean)
    # Flattened bundles may omit one or more vendor include directories.  The
    # basename fallback is deliberately after exact paths, so a real SDK file
    # always wins over a same-name fixture copy, and stays strictly within the
    # including/entry directory instead of climbing ancestor directories.
    basename = Path(rel_clean).name
    if basename and basename not in (".", "..") and basename != rel_clean:
        cands.append(cur_file.parent / basename)
        if root_dirs:
            cands.append(root_dirs[0] / basename)
    unique: list[Path] = []
    seen: set[str] = set()
    for c in cands:
        key = str(c).lower()
        if key not in seen:
            seen.add(key)
            unique.append(c)
    return unique


def _find_include(cur_file: Path, rel: str, root_dirs: list[Path]) -> Path | None:
    for c in _include_candidates(cur_file, rel, root_dirs):
        try:
            if c.is_file():
                return c.resolve()
        except (OSError, RuntimeError):
            continue
    return None


def _load_dts_bundle(entry_path: Path) -> tuple[str, dict[str, int], list[str], list[str]]:
    """递归展开 .dts/.dtsi 的本地 #include，收集简单常量 #define，返回合并后的无注释源码。"""
    entry_path = entry_path.resolve()
    # Includes are resolved inside the selected source bundle by default.
    # Walking arbitrary ancestors can silently import a same-named SDK file
    # from a parent workspace and contaminate the MMIO map.  Callers that use a
    # deliberately shared SDK may opt in with absolute directories through the
    # environment, keeping the trust boundary explicit.
    root_dirs = [entry_path.parent]
    configured_roots = os.environ.get("TAKEAPART_DTS_INCLUDE_DIRS", "")
    for raw_root in configured_roots.split(os.pathsep):
        text = raw_root.strip().strip('"')
        if not text:
            continue
        try:
            candidate = Path(text).expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if candidate.is_dir() and candidate not in root_dirs:
            root_dirs.append(candidate)
    visited: set[Path] = set()
    macros = dict(_BUILTIN_MACROS)
    included_names: list[str] = []
    missing_includes: list[str] = []
    total_chars = [0]

    def _read_one(fpath: Path, depth: int) -> str:
        if depth > 12 or len(visited) >= MAX_DTS_INCLUDES or fpath in visited:
            return ""
        try:
            st = fpath.stat()
        except OSError:
            return ""
        if st.st_size > MAX_FILE_BYTES or total_chars[0] + st.st_size > MAX_DTS_TOTAL_CHARS:
            return ""
        visited.add(fpath)
        if fpath != entry_path:
            included_names.append(fpath.name)
        raw = fpath.read_text(encoding="utf-8", errors="replace")
        total_chars[0] += len(raw)
        # 折叠反斜杠续行并剥离注释
        no_cmt = _RE_COMMENT.sub(" ", raw).replace("\\\r\n", " ").replace("\\\n", " ")
        # 提取常量宏定义（忽略带参函数宏）
        for m in _RE_DEFINE.finditer(no_cmt):
            mname, mval = m.group(1), m.group(2).strip()
            v = _eval_int_expr(mval, macros)
            if v is not None:
                macros[mname] = v
        out_lines = []
        for line in no_cmt.splitlines():
            im = _RE_INCLUDE.match(line)
            if im:
                inc_rel = im.group(1).strip()
                inc_file = _find_include(fpath, inc_rel, root_dirs)
                if inc_file is not None:
                    sub = _read_one(inc_file, depth + 1)
                    if not inc_file.name.lower().endswith(".h"):
                        out_lines.append(sub)
                elif not any(m == inc_rel or m.startswith(inc_rel + " [") for m in missing_includes):
                    candidates = _include_candidates(fpath, inc_rel, root_dirs)
                    tried = "; ".join(str(c) for c in candidates[:8])
                    missing_includes.append(
                        f"{inc_rel} [尝试路径：{tried}]" if tried else inc_rel)
                continue
            if _RE_CPP_DIRECTIVE.match(line):
                continue  # 跳过 #ifdef / #endif / #define 等预处理指令（保留 #address-cells / #size-cells 等设备树属性！）
            out_lines.append(line)
        return "\n".join(out_lines)

    merged = _read_one(entry_path, 0)
    _read_one = None  # 解除递归闭包 cell 自引用环，立即释放文件缓冲
    return merged, macros, included_names, missing_includes


_SAFE_EXPR_TOK = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")


def _eval_int_expr(expr: str, macros: dict[str, int], bits64: bool = False) -> int | None:
    s = expr.strip()
    if not s:
        return None
    # 去掉 C 整数后缀 UL / ULL / L / U
    s = re.sub(r"\b(0x[0-9a-fA-F]+|\d+)[uUlL]+\b", r"\1", s)

    def _repl(m):
        ident = m.group(1)
        if ident in macros:
            return str(macros[ident])
        raise ValueError(ident)

    try:
        s = _SAFE_EXPR_TOK.sub(_repl, s)
    except ValueError:
        return None
    if not re.fullmatch(r"[0-9a-fA-FxX\s()+\-*/%|&~<>]+", s):
        return None
    try:
        val = eval(s, {"__builtins__": None}, {})  # noqa: S307 - 仅含数字与位运算符
        mask = 0xFFFFFFFFFFFFFFFF if bits64 else 0xFFFFFFFF
        return (int(val) & mask) if isinstance(val, int) else None
    except Exception:
        return None


def _parse_dts_cells(inner: str, macros: dict[str, int], ref_to_phandle: dict[str, int],
                     bits64: bool = False) -> list[int]:
    """解析 < ... > 单元数组，支持 0x...、十进制、(&label) 引用、(1 << 3) 括号算术、/bits/ 64 与宏名。"""
    # Each Zephyr size/frequency/bit macro expression occupies a single value.
    def expand_size(match):
        value = _eval_int_expr(match[2], macros, bits64=bits64)
        scale = {"K": 1024, "M": 1024**2, "G": 1024**3}[match[1]]
        return str(value * scale if value is not None else 0)

    def expand_freq(match):
        value = _eval_int_expr(match[2], macros, bits64=bits64)
        scale = {"K": 1000, "M": 1000**2, "G": 1000**3}[match[1]]
        return str(value * scale if value is not None else 0)

    def expand_bit(match):
        value = _eval_int_expr(match[1], macros, bits64=bits64)
        return str((1 << value) if (value is not None and 0 <= value < (64 if bits64 else 32)) else 0)

    inner = re.sub(r"\bDT_SIZE_([KMG])\s*\(([^()]{1,96})\)", expand_size, inner)
    inner = re.sub(r"\bDT_FREQ_([KMG])\s*\(([^()]{1,96})\)", expand_freq, inner)
    inner = re.sub(r"\bBIT\s*\(([^()]{1,96})\)", expand_bit, inner)
    cells: list[int] = []
    i = 0
    n = len(inner)

    def _emit_num(v: int | None):
        val = v if v is not None else 0
        if bits64:
            cells.append((val >> 32) & 0xFFFFFFFF)
            cells.append(val & 0xFFFFFFFF)
        else:
            cells.append(val & 0xFFFFFFFF)

    while i < n:
        while i < n and inner[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        if inner[i] == "&":
            j = i + 1
            if j < n and inner[j] == "{":
                k = inner.find("}", j)
                ref = inner[j + 1:k].strip() if k > j else ""
                i = (k + 1) if k > j else n
            else:
                while j < n and (inner[j].isalnum() or inner[j] in "_-"):
                    j += 1
                ref = inner[i + 1:j]
                i = j
            ph = ref_to_phandle.setdefault(ref, len(ref_to_phandle) + 0x1000)
            cells.append(ph)
        elif inner[i] == "(":
            depth = 0
            j = i
            while j < n:
                if inner[j] == "(":
                    depth += 1
                elif inner[j] == ")":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
                j += 1
            _emit_num(_eval_int_expr(inner[i:j], macros, bits64=bits64))
            i = j
        else:
            j = i
            while j < n and inner[j] not in " \t\r\n,()":
                j += 1
            if j == i:
                raise ValueError("设备树单元含未配对的右括号")
            tok = inner[i:j]
            _emit_num(_eval_int_expr(tok, macros, bits64=bits64))
            i = j
    return cells


def _extract_angle_groups(s: str) -> list[str]:
    """提取属性中的 < ... > 单元组，正确跳过括号内的位移运算符 << / >>。"""
    groups: list[str] = []
    in_angle = False
    paren = 0
    in_str = False
    start = 0
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == '"' and (i == 0 or s[i - 1] != "\\"):
            in_str = not in_str
        elif not in_str:
            if not in_angle:
                if ch == "<":
                    in_angle = True
                    paren = 0
                    start = i + 1
            else:
                if ch == "(":
                    paren += 1
                elif ch == ")" and paren > 0:
                    paren -= 1
                elif ch in "<>" and i + 1 < n and s[i + 1] == ch:
                    i += 2  # 跳过 << 或 >>
                    continue
                elif ch == ">" and paren == 0:
                    groups.append(s[start:i])
                    in_angle = False
        i += 1
    return groups


def _parse_dts_prop_val(raw_val: str, macros: dict[str, int], ref_to_phandle: dict[str, int]):
    s = raw_val.strip()
    if not s:
        return b""
    # 混合或单类属性：字符串 / <cells> / [bytes] / &ref
    if s.startswith('"') and "<" not in s and "[" not in s:
        return re.findall(r'"((?:[^"\\]|\\.)*)"', s)
    if "<" in s and not s.startswith('"'):
        bits64 = bool(re.match(r"^/bits/\s+64\b", s))
        all_cells: list[int] = []
        for grp in _extract_angle_groups(s):
            all_cells.extend(_parse_dts_cells(grp, macros, ref_to_phandle, bits64=bits64))
        return all_cells
    if s.startswith("[") and s.endswith("]"):
        hexs = re.sub(r"[^0-9a-fA-F]", "", s[1:-1])
        if len(hexs) % 2 == 0:
            return bytes.fromhex(hexs)
    if s.startswith("&"):
        ref = s[1:].strip().strip("{}")
        return ["&" + ref]
    strs = re.findall(r'"((?:[^"\\]|\\.)*)"', s)
    if strs:
        return strs
    v = _eval_int_expr(s, macros)
    if v is not None:
        return [v]
    return [s]


def _parse_dts_tree(text: str, macros: dict[str, int]) -> tuple[_DTNode, dict[str, str], dict[int, _DTNode]]:
    root = _DTNode("/", "/", None)
    label_map: dict[str, _DTNode] = {}
    ref_to_phandle: dict[str, int] = {}

    # 顶层去掉 /dts-v1/; 和 /memreserve/ ...;
    text = re.sub(r"/dts-v1/\s*;", " ", text)
    text = re.sub(r"/memreserve/\s+[^;]+;", " ", text)
    text = re.sub(r"/plugin/\s*;", " ", text)

    def _find_matching_brace(buf: str, open_idx: int) -> int:
        depth = 0
        in_str = False
        i = open_idx
        n = len(buf)
        while i < n:
            ch = buf[i]
            if ch == '"' and (i == 0 or buf[i - 1] != "\\"):
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        return i
            i += 1
        return n - 1

    def _parse_body(parent: _DTNode, body: str, depth: int):
        if depth > 24:
            return
        i = 0
        n = len(body)
        while i < n:
            while i < n and body[i] in " \t\r\n;":
                i += 1
            if i >= n:
                break
            # 找下一个 '{' 或 ';'（跳过引号内部）
            j = i
            in_str = False
            sep = ""
            while j < n:
                ch = body[j]
                if ch == '"' and (j == 0 or body[j - 1] != "\\"):
                    in_str = not in_str
                elif not in_str and ch in "{;":
                    sep = ch
                    break
                j += 1
            if not sep:
                break
            head = body[i:j].strip()
            if sep == ";":
                i = j + 1
                if not head:
                    continue
                if head.startswith("/delete-node/"):
                    dname = head[len("/delete-node/"):].strip().lstrip("&")
                    parent.children.pop(dname, None)
                    continue
                if head.startswith("/delete-property/"):
                    pname = head[len("/delete-property/"):].strip()
                    parent.props.pop(pname, None)
                    continue
                if "=" in head:
                    pk, pv = head.split("=", 1)
                    pk = pk.strip()
                    # 去掉属性名前可能携带的标签（罕见写法 label: prop = ...）
                    if ":" in pk and not pk.startswith(("linux,", "rockchip,")):
                        parts_k = pk.rsplit(":", 1)
                        if " " not in parts_k[0].strip():
                            pk = parts_k[1].strip()
                    parent.props[pk] = _parse_dts_prop_val(pv, macros, ref_to_phandle)
                else:
                    parent.props[head] = True
            else:
                close_idx = _find_matching_brace(body, j)
                sub_body = body[j + 1:close_idx]
                i = close_idx + 1
                while i < n and body[i] in " \t\r\n":
                    i += 1
                if i < n and body[i] == ";":
                    i += 1
                if not head:
                    continue
                # 解析节点头: [ /omit-if-no-ref/ ] [ label: ... ] ( / | &ref | name[@unit] )
                head = re.sub(r"/omit-if-no-ref/\s*", "", head).strip()
                lbls: list[str] = []
                while ":" in head:
                    lpart, rpart = head.split(":", 1)
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lpart.strip()):
                        lbls.append(lpart.strip())
                        head = rpart.strip()
                    else:
                        break
                lbl = lbls[0] if lbls else ""
                if head == "/":
                    target = root
                elif head.startswith("&"):
                    ref = head[1:].strip().strip("{}")
                    if ref.startswith("/"):
                        # 路径引用 &{/soc/serial@feb50000}
                        cur_n = root
                        for seg in [x for x in ref.split("/") if x]:
                            if seg not in cur_n.children:
                                cpath = ("/" + seg) if cur_n.path == "/" else (cur_n.path + "/" + seg)
                                cur_n.children[seg] = _DTNode(seg, cpath, cur_n)
                            cur_n = cur_n.children[seg]
                        target = cur_n
                    else:
                        target = label_map.get(ref)
                        if target is None:
                            # 某些单文件 overlay 直接写 &uart2 而未包含底层 .dtsi：挂在根节点下保留语义
                            cpath = "/" + ref
                            target = root.children.get(ref)
                            if target is None:
                                target = _DTNode(ref, cpath, root, label=ref)
                                root.children[ref] = target
                            label_map[ref] = target
                else:
                    cpath = ("/" + head) if parent.path == "/" else (parent.path + "/" + head)
                    target = parent.children.get(head)
                    if target is None:
                        target = _DTNode(head, cpath, parent, label=lbl)
                        parent.children[head] = target
                    elif lbl and not target.label:
                        target.label = lbl
                if lbls:
                    if not target.label:
                        target.label = lbls[0]
                    for one_l in lbls:
                        label_map[one_l] = target
                _parse_body(target, sub_body, depth + 1)

    _parse_body(root, text, 0)
    _parse_body = None  # 解除递归闭包 cell 自引用环，立即释放源码大字符串
    phandle_map: dict[int, _DTNode] = {}
    for lbl, ph in ref_to_phandle.items():
        nd = label_map.get(lbl)
        if nd is not None:
            nd.phandle = ph
            phandle_map[ph] = nd

    aliases: dict[str, str] = {}
    anode = root.children.get("aliases")
    if anode is not None:
        for k, v in anode.props.items():
            sl = _prop_strings(v)
            if sl:
                ref_s = sl[0]
                if ref_s.startswith("&") and ref_s[1:] in label_map:
                    aliases[k] = label_map[ref_s[1:]].path
                else:
                    aliases[k] = ref_s
                for nd in label_map.values():
                    if nd.path == aliases[k] and not nd.label:
                        nd.label = k
    return root, aliases, phandle_map


# ====================================================================
# 4. 从统一设备树节点树提取 MMIO 外设、内存段与子总线拓扑
# ====================================================================

_NON_MMIO_ROOTS = frozenset({
    "aliases", "__symbols__", "chosen", "cpus", "thermal-zones",
    "opp-table", "psci", "firmware", "clocks",
})


def _translate_bus_addr(addr: int, ranges_prop, child_ac: int, parent_ac: int, child_sc: int) -> int | None:
    if ranges_prop is None:
        return None
    if ranges_prop is True or ranges_prop == b"" or ranges_prop == []:
        return addr  # 空 ranges; 代表 1:1 恒等映射
    cells = _prop_cells(ranges_prop)
    stride = child_ac + parent_ac + child_sc
    if stride <= 0 or len(cells) < stride:
        return addr
    for pos in range(0, len(cells) - stride + 1, stride):
        c_base = _cells_to_int(cells, pos, child_ac)
        p_base = _cells_to_int(cells, pos + child_ac, parent_ac)
        r_len = _cells_to_int(cells, pos + child_ac + parent_ac, child_sc)
        if r_len > 0 and c_base <= addr < c_base + r_len:
            return p_base + (addr - c_base)
    return None


def _extract_dt_hwmap(root: _DTNode, aliases: dict[str, str], phandle_map: dict[int, _DTNode],
                      kind: str, source_path: str, extra_notes: list[str] | None = None) -> dict:
    model = (_prop_strings(root.props.get("model")) or [""])[0]
    compat = _prop_strings(root.props.get("compatible"))[:8]
    chosen_nd = root.children.get("chosen")
    bootargs = ""
    stdout_path = ""
    if chosen_nd is not None:
        bootargs = (_prop_strings(chosen_nd.props.get("bootargs")) or [""])[0]
        stdout_path = (_prop_strings(chosen_nd.props.get("stdout-path")
                                     or chosen_nd.props.get("linux,stdout-path")) or [""])[0]
    stdout_target_path = ""
    stdout_baud = ""
    if stdout_path:
        parts = stdout_path.split(":", 1)
        akey = parts[0].strip().lstrip("&")
        if len(parts) > 1:
            stdout_baud = parts[1].strip()
        stdout_target_path = aliases.get(akey, akey)

    memory_regions: list[dict] = []
    peripherals: list[dict] = []
    subdevices: list[dict] = []
    partitions: list[dict] = []
    total_regs = [0]
    disabled_count = [0]
    stdout_resolved_info: dict = {}

    def _node_status(nd: _DTNode) -> str:
        st = (_prop_strings(nd.props.get("status")) or ["okay"])[0].strip().lower()
        return "disabled" if st in ("disabled", "fail") else "okay"

    def _extract_gpio_desc(nd: _DTNode) -> list[str]:
        out = []
        for pk, pv in nd.props.items():
            pk_low = pk.lower()
            is_gpio_key = (
                pk_low == "gpios"
                or pk_low.endswith(("-gpios", "-gpio", "_gpios", "_gpio", "_irq"))
            )
            if not is_gpio_key:
                continue
            cells = _prop_cells(pv)
            if len(cells) >= 2:
                ctrl = phandle_map.get(cells[0])
                # 对 *_irq 属性，仅在 phandle 确实指向 gpio 控制器时才当作 GPIO 引脚解析
                if pk_low.endswith("_irq") and (ctrl is None or "gpio" not in (ctrl.label or ctrl.name).lower()):
                    continue
                cname = (ctrl.label or ctrl.name) if ctrl is not None else f"phandle#{cells[0]}"
                pin_num = cells[1]
                # Rockchip 常见 0..31 编号换算为 PA0..PD7
                rk_pin = f"P{'ABCD'[(pin_num >> 3) & 3]}{pin_num & 7}" if 0 <= pin_num < 32 else str(pin_num)
                out.append(f"{pk}: {cname}.{rk_pin}")
        # gpio-leds / gpio-keys 常把具体引脚写在子节点上
        if not out and nd.children:
            for sub_ch in list(nd.children.values())[:8]:
                for pk, pv in sub_ch.props.items():
                    if pk == "gpios" or pk.endswith(("-gpios", "-gpio")):
                        cells = _prop_cells(pv)
                        if len(cells) >= 2:
                            ctrl = phandle_map.get(cells[0])
                            cname = (ctrl.label or ctrl.name) if ctrl is not None else f"phandle#{cells[0]}"
                            pin_num = cells[1]
                            rk_pin = f"P{'ABCD'[(pin_num >> 3) & 3]}{pin_num & 7}" if 0 <= pin_num < 32 else str(pin_num)
                            lbl_s = (_prop_strings(sub_ch.props.get("label")) or [sub_ch.name])[0]
                            out.append(f"{lbl_s}: {cname}.{rk_pin}")
        return out[:8]

    def _extract_subbus_children(bus_nd: _DTNode, bus_kind: str, bus_label: str):
        ac = _prop_u32(bus_nd, "#address-cells", 1) or 1
        sc = _prop_u32(bus_nd, "#size-cells", 0) or 0
        for ch in bus_nd.children.values():
            if len(subdevices) >= MAX_SUBDEVICES:
                return
            if ch.name in ("partitions", "mdio") or ch.name.startswith("mdio"):
                sub_k = "partitions" if ch.name == "partitions" else "mdio"
                _extract_subbus_children(ch, sub_k, bus_label)
                continue
            st = _node_status(ch)
            c_compat = _prop_strings(ch.props.get("compatible"))
            rcells = _prop_cells(ch.props.get("reg"))
            addr_str = ""
            size_val = 0
            if rcells and len(rcells) >= ac:
                aval = _cells_to_int(rcells, 0, ac)
                addr_str = f"0x{aval:x}"
                if sc > 0 and len(rcells) >= ac + sc:
                    size_val = _cells_to_int(rcells, ac, sc)
            elif "@" in ch.name:
                addr_str = "0x" + ch.name.split("@", 1)[1]
            if bus_kind == "partitions":
                lbl = (_prop_strings(ch.props.get("label")) or [ch.name.split("@", 1)[0]])[0]
                partitions.append({
                    "bus": bus_label,
                    "label": lbl,
                    "offset": addr_str or "0x0",
                    "size": f"0x{size_val:x}" if size_val else "",
                    "read_only": "read-only" in ch.props,
                })
                continue
            if not c_compat and not addr_str:
                continue
            subdevices.append({
                "bus_kind": bus_kind,
                "bus": bus_label,
                "name": ch.label or ch.name,
                "node": ch.name,
                "path": ch.path,
                "addr": addr_str,
                "compatible": c_compat[0] if c_compat else "",
                "status": st,
                "gpios": _extract_gpio_desc(ch),
            })
            # SPI Flash 节点下可能嵌套 partitions
            if "partitions" in ch.children:
                _extract_subbus_children(ch.children["partitions"], "partitions", ch.label or ch.name)

    def _extract_pinctrl_info(nd: _DTNode) -> tuple[list[str], list[str]]:
        pinctrl_names = _prop_strings(nd.props.get("pinctrl-names"))
        pinctrl_refs: list[str] = []
        decoded_pins: list[str] = []
        for pk in ("pinctrl-0", "pinctrl-1", "pinctrl-2"):
            for ph in _prop_cells(nd.props.get(pk)):
                pnd = phandle_map.get(ph)
                if pnd is None:
                    continue
                ref_nm = pnd.label or pnd.name
                if ref_nm and ref_nm not in pinctrl_refs:
                    pinctrl_refs.append(ref_nm)
                # Rockchip: rockchip,pins = <bank pin mux &pcfg>
                rk_cells = _prop_cells(pnd.props.get("rockchip,pins"))
                if len(rk_cells) >= 4 and (len(rk_cells) % 4) == 0:
                    for idx in range(0, min(len(rk_cells), 64), 4):
                        bank, pin_num, mux = rk_cells[idx], rk_cells[idx + 1], rk_cells[idx + 2]
                        if 0 <= bank <= 8 and 0 <= pin_num < 32:
                            ptag = f"GPIO{bank}_{'ABCD'[(pin_num >> 3) & 3]}{pin_num & 7}"
                            full_p = f"{ptag}(func{mux})" if mux else f"{ptag}(GPIO)"
                            if full_p not in decoded_pins and len(decoded_pins) < 16:
                                decoded_pins.append(full_p)
                # i.MX / Allwinner / STM32 / ESP / MediaTek 等字符串型 pins
                for ps in _prop_strings(pnd.props.get("pins") or pnd.props.get("pinmux"))[:12]:
                    if ps not in decoded_pins and len(decoded_pins) < 16:
                        decoded_pins.append(ps)
        return (pinctrl_refs[:4] or pinctrl_names[:2]), decoded_pins

    # 识别 Rockchip fiq-debugger（Linux 下常把 uart2 设为 disabled 并交由 fiq-debugger 接管 ttyFIQ0 调试串口）
    fiq_info: dict = {}
    for top_ch in root.children.values():
        tc_compat = " ".join(_prop_strings(top_ch.props.get("compatible"))).lower()
        if "rockchip,fiq-debugger" in tc_compat and _node_status(top_ch) == "okay":
            sid = _prop_u32(top_ch, "rockchip,serial-id", None)
            baud = _prop_u32(top_ch, "rockchip,baudrate", None)
            p_refs, d_pins = _extract_pinctrl_info(top_ch)
            fiq_info = {
                "serial_id": sid,
                "baud": f"{baud} (ttyFIQ0)" if baud else "ttyFIQ0",
                "pinctrl": p_refs,
                "pins": d_pins,
            }
            break

    # 同时从 chosen.bootargs 提取 earlycon=...,mmio32,0xfeb50000 或 console=ttyS2,1500000
    earlycon_base: int | None = None
    bootargs_tty = ""
    bootargs_baud = ""
    if bootargs:
        m_ec = re.search(r"earlycon=[^,\s]+,mmio(?:32)?,(0x[0-9a-fA-F]+)", bootargs)
        if m_ec:
            try:
                earlycon_base = int(m_ec.group(1), 16)
            except ValueError:
                earlycon_base = None
        m_con = re.search(r"console=(tty[A-Za-z]+\d+)(?:,(\d+[0-9a-zA-Z]*))?", bootargs)
        if m_con:
            bootargs_tty = m_con.group(1)
            bootargs_baud = m_con.group(2) or ""

    _ORPHAN_PERIPH_PREFIXES = (
        "uart", "serial", "usart", "i2c", "spi", "sfc", "fspi", "qspi",
        "pwm", "can", "gmac", "eth", "sdmmc", "sdhci", "sdio", "mmc",
        "pcie", "usb", "wdt", "watchdog", "saradc", "tsadc", "adc", "gpio",
    )

    notes = list(extra_notes or [])
    skipped_reg_nodes: list[str] = []

    def _walk_mmio(nd: _DTNode, mmio_valid: bool, addr_mapper):
        # IEEE 1275 / Devicetree 规范：当前节点 nd 的 #address-cells / #size-cells 定义其直接子节点 ch 的 reg 格式
        my_ac = _prop_u32(nd, "#address-cells", 2)
        my_sc = _prop_u32(nd, "#size-cells", 1)
        if my_ac is None:
            my_ac = 2
        if my_sc is None:
            my_sc = 1
        # Infer a 32-bit source fragment when the parent omits cells.  Linux
        # DTBs normally provide these properties, while standalone Zephyr
        # ``.dtsi`` files commonly rely on the implicit 1-cell convention.
        # Use a majority of valid unit-address/reg pairs instead of rejecting
        # the whole parent because one overlay child has an unusual reg form.
        if kind == "dts" and "#address-cells" not in nd.props and my_sc == 1:
            considered = 0
            good = 0
            for child in nd.children.values():
                if "reg" not in child.props:
                    continue
                pair = _prop_cells(child.props["reg"])
                unit = child.name.partition("@")[2]
                if not pair:
                    continue
                considered += 1
                unit_ok = bool(re.fullmatch(r"[0-9a-fA-F]{1,8}", unit))
                pair_ok = (len(pair) >= 2 and len(pair) % 2 == 0
                           and all(pair[k] > 0 for k in range(1, len(pair), 2)))
                if unit_ok and pair_ok and int(unit, 16) == pair[0]:
                    good += 1
                elif len(pair) == 2 and pair[0] <= 0xFFFFFFFF and pair[1] > 0:
                    # A nameless/overlay node may not carry a unit address, but
                    # a two-cell <address size> record is still unambiguously
                    # 32-bit for this source-fragment fallback.
                    good += 1
            if considered and good * 2 >= considered:
                my_ac = 1
                if len(notes) < 32:
                    notes.append(f"{nd.path or '/'} 缺少 #address-cells，按 {good}/{considered} 个 reg 记录推断为 1-cell")

        for ch in nd.children.values():
            base_nm = ch.name.split("@", 1)[0].lower()
            if nd.parent is None and base_nm in _NON_MMIO_ROOTS:
                continue
            c_compat = _prop_strings(ch.props.get("compatible"))
            cblob = " ".join(c_compat).lower()
            st = _node_status(ch)

            # 物理内存节点 memory@...
            dev_type = (_prop_strings(ch.props.get("device_type")) or [""])[0].lower()
            rcells = _prop_cells(ch.props.get("reg"))
            if (base_nm == "memory" or dev_type == "memory") and rcells and my_ac > 0 and my_sc > 0:
                stride = my_ac + my_sc
                for pos in range(0, len(rcells) - stride + 1, stride):
                    mbase = _cells_to_int(rcells, pos, my_ac)
                    msize = _cells_to_int(rcells, pos + my_ac, my_sc)
                    if msize > 0 and len(memory_regions) < 16:
                        memory_regions.append({
                            "name": ch.label or ch.name,
                            "kind": "SRAM" if ch.label.lower().startswith("sram") else "DRAM",
                            "base": mbase,
                            "base_hex": f"0x{mbase:x}",
                            "size": msize,
                            "size_hex": f"0x{msize:x}",
                        })
                continue

            # /reserved-memory 下的子节点属于 DRAM 预留内存区（如 ramoops / drm_logo / cma），绝非硬件 MMIO 寄存器外设
            if base_nm == "reserved-memory":
                rm_ac = _prop_u32(ch, "#address-cells", my_ac) or my_ac
                rm_sc = _prop_u32(ch, "#size-cells", my_sc) or my_sc
                stride_rm = rm_ac + rm_sc
                for rm_ch in ch.children.values():
                    if _node_status(rm_ch) != "okay" or len(memory_regions) >= 16:
                        continue
                    rm_cells = _prop_cells(rm_ch.props.get("reg"))
                    if stride_rm > 0 and len(rm_cells) >= stride_rm:
                        rbase = _cells_to_int(rm_cells, 0, rm_ac)
                        rsize = _cells_to_int(rm_cells, rm_ac, rm_sc)
                        if rbase > 0 and rsize > 0:
                            memory_regions.append({
                                "name": rm_ch.label or rm_ch.name,
                                "kind": "RESERVED_RAM",
                                "base": rbase,
                                "base_hex": f"0x{rbase:x}",
                                "size": rsize,
                                "size_hex": f"0x{rsize:x}",
                            })
                continue

            # 无 reg 的板级功能节点（gpio-keys / adc-keys / gpio-leds / regulator-fixed / wireless-* / sound）
            if not rcells and any(k in cblob for k in (
                    "gpio-keys", "adc-keys", "gpio-leds", "regulator-fixed", "regulator-gpio",
                    "wlan-platdata", "bluetooth-platdata", "simple-audio-card", "multicodecs-card")):
                if len(subdevices) < MAX_SUBDEVICES:
                    chip_hint = (
                        (_prop_strings(ch.props.get("wifi_chip_type")) or [""])[0]
                        or (_prop_strings(ch.props.get("rockchip,card-name")) or [""])[0]
                    )
                    subdevices.append({
                        "bus_kind": "board",
                        "bus": "GPIO/Board",
                        "name": ch.label or ch.name,
                        "node": ch.name,
                        "path": ch.path,
                        "addr": "",
                        "compatible": c_compat[0] if c_compat else "",
                        "chip_hint": chip_hint,
                        "status": st,
                        "gpios": _extract_gpio_desc(ch),
                    })
                continue

            # 判断当前子节点 ch 自身是否有 CPU 物理 MMIO reg
            phys_base = None
            reg_size = 0
            is_orphan_overlay = False
            if mmio_valid and rcells and my_ac > 0 and len(rcells) >= my_ac + my_sc:
                raw_addr = _cells_to_int(rcells, 0, my_ac)
                raw_size = _cells_to_int(rcells, my_ac, my_sc) if my_sc > 0 else 0
                mapped = addr_mapper(raw_addr)
                if mapped is not None and (raw_size > 0 or "@" in ch.name):
                    phys_base = mapped
                    reg_size = raw_size or 0x1000
            elif (not rcells and ch.parent is root and ch.label
                  and not c_compat and "ranges" not in ch.props
                  and base_nm.startswith(_ORPHAN_PERIPH_PREFIXES)):
                # 单文件 .dts 覆盖片段里的 &uart2 / &i2c3 等节点（底层 .dtsi 未同目录提供）：保留启停、引脚与从设备信息
                is_orphan_overlay = True

            if mmio_valid and rcells and "@" in ch.name and phys_base is None:
                if len(skipped_reg_nodes) < 8:
                    skipped_reg_nodes.append(ch.path or ch.name)

            if (phys_base is not None or is_orphan_overlay) and len(peripherals) < MAX_PERIPHERALS:
                cat = _classify_node(ch.name, c_compat)
                if st == "disabled":
                    disabled_count[0] += 1
                pname = _clean_ident(ch.label or ch.name.replace("@", "_"))
                # 无 /__symbols__ 的剥离版 .dtb 通过 /aliases 命名成 SERIAL2 / ETHERNET0：统一归一为与原理图一致的 UART2 / GMAC0
                m_ser = re.fullmatch(r"SERIAL_?(\d+)", pname)
                if m_ser and cat == "uart":
                    pname = f"UART{m_ser.group(1)}"
                m_eth = re.fullmatch(r"ETHERNET_?(\d+)", pname)
                if m_eth and cat == "ethernet" and any(k in cblob for k in ("dwmac", "gmac")):
                    pname = f"GMAC{m_eth.group(1)}"
                reg_names = _prop_strings(ch.props.get("reg-names"))
                if reg_names and len(pname) <= 3:
                    pname = _clean_ident(f"{pname}_{reg_names[0]}")
                pinctrl_list, decoded_pins = _extract_pinctrl_info(ch)
                irqs = _prop_cells(ch.props.get("interrupts"))
                irq_desc = ""
                if len(irqs) >= 3 and irqs[0] in (0, 1):
                    irq_desc = f"{'SPI' if irqs[0] == 0 else 'PPI'} #{irqs[1]}"
                elif irqs:
                    irq_desc = f"IRQ #{irqs[0]}"

                regs_out = []
                if phys_base is not None and st == "okay" and total_regs[0] < MAX_TOTAL_REGS:
                    tmpl = _pick_reg_template(c_compat, ch.name, reg_size)
                    for roff, rname, rsz, rdesc in tmpl[:MAX_REGS_PER_PERIPH]:
                        if total_regs[0] >= MAX_TOTAL_REGS:
                            break
                        total_regs[0] += 1
                        se = _reg_side_effect_meta(rname, cat, desc=rdesc)
                        regs_out.append({
                            "offset": roff,
                            "addr": phys_base + roff,
                            "addr_hex": f"0x{phys_base + roff:08x}",
                            "name": f"{pname}_{rname}",
                            "field_name": rname,
                            "size": rsz,
                            "access": "RW",
                            "desc": rdesc,
                            "read_sensitive": se["read_sensitive"],
                            "read_action": se["read_action"],
                            "read_side_effect": se["read_side_effect"],
                            "side_effect_source": se["side_effect_source"],
                            "fields": [],
                        })

                is_console = bool(stdout_target_path and (
                    ch.path == stdout_target_path
                    or (ch.label and ch.label == stdout_target_path.strip("/"))
                ))
                item = {
                    "name": pname,
                    "label": ch.label or "",
                    "node": ch.name,
                    "path": ch.path,
                    "category": cat,
                    "compatible": c_compat[:4],
                    "base": phys_base,
                    "base_hex": f"0x{phys_base:08x}" if phys_base is not None else "",
                    "size": reg_size,
                    "size_hex": f"0x{reg_size:x}" if reg_size else "",
                    "status": st,
                    "irq": irq_desc,
                    "pinctrl": pinctrl_list,
                    "pins": decoded_pins,
                    "gpios": _extract_gpio_desc(ch),
                    "is_console": is_console,
                    "regs": regs_out,
                }
                if is_console:
                    stdout_resolved_info.update({
                        "periph": pname,
                        "path": ch.path,
                        "base_hex": item["base_hex"],
                        "baud": stdout_baud,
                    })
                if phys_base is not None and cat == "sram" and st == "okay" and len(memory_regions) < 16:
                    memory_regions.append({
                        "name": pname,
                        "kind": "SRAM",
                        "base": phys_base,
                        "base_hex": f"0x{phys_base:x}",
                        "size": reg_size,
                        "size_hex": f"0x{reg_size:x}",
                    })
                peripherals.append(item)

                # 多段命名 MMIO 寄存器窗口（仅在显式提供 reg-names 时展开，如 PCIe apb+dbi、GIC gicd+gicr；跳过无名 CoreSight 孔径与 >16MB 窗口）
                stride_reg = my_ac + my_sc
                if (phys_base is not None and st == "okay" and stride_reg > 0
                        and len(rcells) >= stride_reg * 2 and len(reg_names) >= 2):
                    max_extra = min(4, len(rcells) // stride_reg, len(reg_names))
                    for r_idx in range(1, max_extra):
                        if len(peripherals) >= MAX_PERIPHERALS:
                            break
                        rtag = (reg_names[r_idx] or "").strip()
                        if not rtag:
                            continue
                        sub_raw = _cells_to_int(rcells, r_idx * stride_reg, my_ac)
                        sub_sz = _cells_to_int(rcells, r_idx * stride_reg + my_ac, my_sc) if my_sc > 0 else 0
                        if sub_sz <= 0 or sub_sz > 16 * 1024 * 1024:
                            continue
                        sub_phys = addr_mapper(sub_raw)
                        if sub_phys is None:
                            continue
                        sub_pname = _clean_ident(f"{pname}_{rtag}")
                        peripherals.append({
                            "name": sub_pname,
                            "label": f"{ch.label or ch.name}:{rtag}",
                            "node": ch.name,
                            "path": ch.path,
                            "category": cat,
                            "compatible": c_compat[:4],
                            "base": sub_phys,
                            "base_hex": f"0x{sub_phys:08x}",
                            "size": sub_sz,
                            "size_hex": f"0x{sub_sz:x}",
                            "status": st,
                            "irq": "",
                            "pinctrl": [],
                            "pins": [],
                            "gpios": [],
                            "is_console": False,
                            "regs": [],
                        })

                # 若该控制器自身是 I2C / SPI / SFC / Ethernet MDIO 主控制器，其子节点为从设备而非 CPU MMIO
                if cat in ("i2c", "spi", "flash_ctrl", "ethernet") and ch.children:
                    sub_bus_kind = "i2c" if cat == "i2c" else ("mdio" if cat == "ethernet" else "spi")
                    _extract_subbus_children(ch, sub_bus_kind, ch.label or ch.name)
                    continue
                if is_orphan_overlay:
                    continue

            # 递归总线容器（如 /soc, /bus, /pinctrl, simple-bus, reserved-memory）
            if ch.children:
                if "ranges" in ch.props:
                    rprop = ch.props.get("ranges")
                    ch_ac = _prop_u32(ch, "#address-cells", 2) or 2
                    ch_sc = _prop_u32(ch, "#size-cells", 1) or 1
                    p_ac = my_ac

                    def _child_mapper(caddr: int, _rp=rprop, _cac=ch_ac, _pac=p_ac, _csc=ch_sc, _pm=addr_mapper):
                        mid = _translate_bus_addr(caddr, _rp, _cac, _pac, _csc)
                        return _pm(mid) if mid is not None else None

                    _walk_mmio(ch, mmio_valid, _child_mapper)
                elif base_nm in ("soc", "bus", "amba", "ahb", "apb") or "simple-bus" in cblob:
                    _walk_mmio(ch, mmio_valid, addr_mapper)
                elif (base_nm.startswith(("i2c", "spi", "sfc", "gmac", "ethernet"))
                      and "pinctrl" not in ch.path.lower()):
                    bkind = "i2c" if base_nm.startswith("i2c") else (
                        "mdio" if base_nm.startswith(("gmac", "ethernet")) else "spi"
                    )
                    _extract_subbus_children(ch, bkind, ch.label or ch.name)

    _walk_mmio(root, True, lambda a: a)
    _walk_mmio = None
    _extract_subbus_children = None
    if skipped_reg_nodes and len(notes) < 32:
        suffix = "、".join(skipped_reg_nodes)
        extra = "" if len(skipped_reg_nodes) < 8 else " …"
        notes.append(f"{len(skipped_reg_nodes)} 个含 reg 的节点未能按当前 cell/ranges 解析：{suffix}{extra}；请补充父节点 #address-cells/#size-cells 或完整 include")

    # 若 chosen.stdout-path 未显式指定，自动结合 Rockchip fiq-debugger 或 bootargs earlycon/console 关联并激活真实调试串口
    if not stdout_resolved_info:
        want_uart_name = f"UART{fiq_info['serial_id']}" if fiq_info.get("serial_id") is not None else ""
        if not want_uart_name and bootargs_tty.startswith("ttyS") and bootargs_tty[4:].isdigit():
            want_uart_name = f"UART{bootargs_tty[4:]}"
        for p in peripherals:
            if p.get("category") != "uart":
                continue
            hit_fiq = bool(want_uart_name and p["name"] == want_uart_name)
            hit_ec = bool(earlycon_base is not None and p.get("base") == earlycon_base)
            if not (hit_fiq or hit_ec):
                continue
            p["is_console"] = True
            if fiq_info:
                if fiq_info.get("pinctrl") and not p.get("pinctrl"):
                    p["pinctrl"] = fiq_info["pinctrl"]
                if fiq_info.get("pins") and not p.get("pins"):
                    p["pins"] = fiq_info["pins"]
            # fiq-debugger 接管时，Linux 会把原 serial@feb50000 标为 disabled 防驱动抢占，但硬件与 U-Boot/ATF/FIQ 均实际启用！
            if p["status"] == "disabled" and (fiq_info or hit_ec):
                p["status"] = "okay"
                disabled_count[0] = max(0, disabled_count[0] - 1)
                if p.get("base") is not None and not p.get("regs") and total_regs[0] < MAX_TOTAL_REGS:
                    tmpl = _pick_reg_template(p.get("compatible") or [], p.get("node") or "", p.get("size") or 0x100)
                    for roff, rname, rsz, rdesc in tmpl[:MAX_REGS_PER_PERIPH]:
                        if total_regs[0] >= MAX_TOTAL_REGS:
                            break
                        total_regs[0] += 1
                        se = _reg_side_effect_meta(rname, p.get("category") or "", desc=rdesc)
                        p["regs"].append({
                            "offset": roff,
                            "addr": p["base"] + roff,
                            "addr_hex": f"0x{p['base'] + roff:08x}",
                            "name": f"{p['name']}_{rname}",
                            "field_name": rname,
                            "size": rsz,
                            "access": "RW",
                            "desc": rdesc,
                            "read_sensitive": se["read_sensitive"],
                            "read_action": se["read_action"],
                            "read_side_effect": se["read_side_effect"],
                            "side_effect_source": se["side_effect_source"],
                            "fields": [],
                        })
            resolved_baud = fiq_info.get("baud") or bootargs_baud or stdout_baud
            if resolved_baud and not stdout_baud:
                stdout_baud = resolved_baud
            stdout_resolved_info.update({
                "periph": p["name"],
                "path": p["path"],
                "base_hex": p["base_hex"],
                "baud": resolved_baud,
            })
            break

    # 排序：先按已启用优先、有物理基址优先、控制台优先，再按物理基址升序
    peripherals.sort(key=lambda p: (0 if p["status"] == "okay" else 1,
                                    0 if p["base"] is not None else 1,
                                    0 if p.get("is_console") else 1,
                                    p["base"] if p["base"] is not None else 0))
    enabled_periphs = [p for p in peripherals if p["status"] == "okay"]
    return {
        "kind": kind,
        "path": source_path,
        "name": os.path.basename(source_path),
        "title": model or (compat[0] if compat else os.path.basename(source_path)),
        "model": model,
        "compatible": compat,
        "cpu": {},
        "chosen": {
            "bootargs": bootargs,
            "stdout_path": stdout_path,
            "stdout_baud": stdout_baud,
            "console": stdout_resolved_info,
        },
        "memory": memory_regions,
        "peripherals": peripherals,
        "subdevices": subdevices,
        "partitions": partitions[:32],
        "stats": {
            "peripherals_total": len(peripherals),
            "peripherals_enabled": len(enabled_periphs),
            "peripherals_disabled": disabled_count[0],
            "registers": total_regs[0],
            "subdevices": len(subdevices),
            "partitions": len(partitions),
            "memory_regions": len(memory_regions),
        },
        "notes": notes,
    }


# ====================================================================
# 5. CMSIS-SVD（.svd）解析器（防 XXE、支持 derivedFrom / dim / cluster / fields）
# ====================================================================

def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _svd_int(text: str | None, default: int = 0) -> int:
    s = str(text or "").strip()
    if not s:
        return default
    if s.lower().startswith("#"):
        try:
            return int(s[1:], 2)
        except ValueError:
            return default
    try:
        return int(s, 0)
    except ValueError:
        return default


def _svd_child_text(elem: ET.Element, name: str, default: str = "") -> str:
    for ch in elem:
        if _strip_ns(ch.tag) == name and ch.text:
            return ch.text.strip()
    return default


def _expand_svd_dim(elem: ET.Element, base_name: str, base_off: int) -> list[tuple[str, int]]:
    dim_s = _svd_child_text(elem, "dim")
    if not dim_s or "%s" not in base_name:
        return [(base_name.replace("[%s]", "").replace("%s", ""), base_off)]
    dim = max(1, min(_svd_int(dim_s, 1), 64))
    inc = _svd_int(_svd_child_text(elem, "dimIncrement"), 4)
    idx_raw = _svd_child_text(elem, "dimIndex")
    indices: list[str] = []
    if idx_raw:
        if "-" in idx_raw and "," not in idx_raw:
            a, b = idx_raw.split("-", 1)
            if a.strip().isdigit() and b.strip().isdigit():
                indices = [str(x) for x in range(int(a), int(b) + 1)]
        if not indices:
            indices = [x.strip() for x in idx_raw.split(",") if x.strip()]
    if len(indices) < dim:
        indices = [str(i) for i in range(dim)]
    return [(base_name.replace("%s", indices[i]), base_off + i * inc) for i in range(dim)]


def _preflight_svd_xml(raw_bytes: bytes) -> None:
    """Count XML structure with a non-building parser before ElementTree allocates it."""
    parser = expat.ParserCreate()
    depth = 0
    elements = 0
    attrs = 0

    def start(_name, values):
        nonlocal depth, elements, attrs
        elements += 1
        depth += 1
        attrs += len(values or {})
        if elements > MAX_SVD_ELEMENTS:
            raise ValueError(f"SVD 元素数量超过 {MAX_SVD_ELEMENTS} 上限")
        if depth > MAX_SVD_DEPTH:
            raise ValueError(f"SVD XML 嵌套深度超过 {MAX_SVD_DEPTH} 上限")
        if attrs > MAX_SVD_ATTRIBUTES:
            raise ValueError(f"SVD XML 属性数量超过 {MAX_SVD_ATTRIBUTES} 上限")

    def end(_name):
        nonlocal depth
        depth = max(0, depth - 1)

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.ExternalEntityRefHandler = lambda *_args: 0
    try:
        parser.Parse(raw_bytes, True)
    except ValueError:
        raise
    except expat.ExpatError as exc:
        if exc.code in (expat.errors.codes[expat.errors.XML_ERROR_UNCLOSED_TOKEN],
                        expat.errors.codes[expat.errors.XML_ERROR_NO_ELEMENTS]):
            raise ValueError(f"SVD XML 格式异常：{exc}。文件可能被截断，请提供完整 SVD，未注入寄存器") from exc
        raise ValueError(f"SVD XML 格式异常：{exc}") from exc


def _parse_svd(path: Path) -> dict:
    st = path.stat()
    if st.st_size > MAX_FILE_BYTES:
        raise ValueError(f"SVD 文件超过 {MAX_FILE_BYTES // (1024 * 1024)} MB 上限")
    raw_bytes = path.read_bytes()
    # 安全防护：扫描完整原文，不能只看前 64 KiB，否则攻击者可用填充
    # 把 DTD/ENTITY 推到前缀之外，绕过 XXE / Billion Laughs 拦截。
    raw_upper = raw_bytes.upper()
    if b"<!DOCTYPE" in raw_upper or b"<!ENTITY" in raw_upper:
        raise ValueError("安全拦截：拒绝包含 DTD/ENTITY 声明（<!ENTITY/<!DOCTYPE）的 XML 文件")
    _preflight_svd_xml(raw_bytes)
    root = ET.fromstring(raw_bytes.decode("utf-8", errors="replace"))
    dev_name = _svd_child_text(root, "name") or path.stem
    dev_desc = re.sub(r"\s+", " ", _svd_child_text(root, "description")).strip()
    cpu_info = {}
    for ch in root:
        if _strip_ns(ch.tag) == "cpu":
            cpu_info = {
                "name": _svd_child_text(ch, "name"),
                "revision": _svd_child_text(ch, "revision"),
                "endian": _svd_child_text(ch, "endian"),
                "nvic_prio_bits": _svd_int(_svd_child_text(ch, "nvicPrioBits"), 0),
            }

    raw_periphs: list[ET.Element] = []
    by_name: dict[str, ET.Element] = {}
    for ch in root:
        if _strip_ns(ch.tag) == "peripherals":
            for pe in ch:
                if _strip_ns(pe.tag) == "peripheral":
                    raw_periphs.append(pe)
                    pnm = _svd_child_text(pe, "name")
                    if pnm:
                        by_name[pnm] = pe

    def _parse_fields(reg_el: ET.Element) -> list[dict]:
        fields = []
        for ch in reg_el:
            if _strip_ns(ch.tag) != "fields":
                continue
            for fe in ch:
                if _strip_ns(fe.tag) != "field" or len(fields) >= MAX_FIELDS_PER_REG:
                    continue
                fnm = _svd_child_text(fe, "name")
                fdesc = re.sub(r"\s+", " ", _svd_child_text(fe, "description")).strip()[:100]
                bit_range = _svd_child_text(fe, "bitRange")
                if bit_range.startswith("[") and ":" in bit_range:
                    msb_s, lsb_s = bit_range.strip("[]").split(":", 1)
                    msb, lsb = _svd_int(msb_s), _svd_int(lsb_s)
                elif _svd_child_text(fe, "msb") != "":
                    msb = _svd_int(_svd_child_text(fe, "msb"))
                    lsb = _svd_int(_svd_child_text(fe, "lsb"))
                else:
                    boff = _svd_int(_svd_child_text(fe, "bitOffset"))
                    bwid = max(1, _svd_int(_svd_child_text(fe, "bitWidth"), 1))
                    lsb, msb = boff, boff + bwid - 1
                fields.append({
                    "name": fnm, "lsb": lsb, "msb": msb, "desc": fdesc,
                    "read_action": _svd_child_text(fe, "readAction"),
                    "modified_write": _svd_child_text(fe, "modifiedWriteValues"),
                })
        fields.sort(key=lambda x: x["lsb"])
        return fields

    def _collect_regs(container: ET.Element, prefix: str, base_off: int, default_bits: int, out: list[dict]):
        for ch in container:
            tag = _strip_ns(ch.tag)
            if tag == "registers":
                _collect_regs(ch, prefix, base_off, default_bits, out)
            elif tag == "cluster":
                cname = _svd_child_text(ch, "name")
                coff = _svd_int(_svd_child_text(ch, "addressOffset"))
                for exp_c, exp_off in _expand_svd_dim(ch, cname, base_off + coff):
                    cpfx = f"{prefix}{exp_c}_" if exp_c else prefix
                    _collect_regs(ch, cpfx, exp_off, default_bits, out)
            elif tag == "register":
                if len(out) >= MAX_REGS_PER_PERIPH:
                    return
                rname = _svd_child_text(ch, "name")
                roff = _svd_int(_svd_child_text(ch, "addressOffset"))
                rbits = _svd_int(_svd_child_text(ch, "size"), default_bits) or 32
                rsize = max(1, min(8, rbits // 8))
                racc = _svd_child_text(ch, "access")
                acc_short = {"read-only": "RO", "write-only": "WO", "read-write": "RW"}.get(racc, "RW")
                rdesc = re.sub(r"\s+", " ", _svd_child_text(ch, "description")).strip()[:160]
                fields = _parse_fields(ch)
                r_read_action = _svd_child_text(ch, "readAction")
                if not r_read_action:
                    r_read_action = next((f["read_action"] for f in fields if f.get("read_action")), "")
                r_mod_write = _svd_child_text(ch, "modifiedWriteValues")
                if not r_mod_write:
                    r_mod_write = next((f["modified_write"] for f in fields if f.get("modified_write")), "")
                for exp_r, exp_off in _expand_svd_dim(ch, rname, base_off + roff):
                    if len(out) >= MAX_REGS_PER_PERIPH:
                        break
                    out.append({
                        "offset": exp_off,
                        "field_name": f"{prefix}{exp_r}",
                        "size": rsize,
                        "access": acc_short,
                        "desc": rdesc,
                        "svd_read_action": r_read_action,
                        "modified_write": r_mod_write,
                        "fields": fields,
                    })

    peripherals = []
    total_regs = 0
    read_sensitive_count = 0
    def_dev_bits = _svd_int(_svd_child_text(root, "size"), 32) or 32

    for pe in raw_periphs[:MAX_PERIPHERALS]:
        raw_name = _svd_child_text(pe, "name")
        if not raw_name:
            continue
        base_addr = _svd_int(_svd_child_text(pe, "baseAddress"))
        derived = pe.attrib.get("derivedFrom", "").strip()
        src_pe = by_name.get(derived, pe) if derived else pe
        pdesc = re.sub(r"\s+", " ", (_svd_child_text(pe, "description")
                                     or _svd_child_text(src_pe, "description"))).strip()[:160]
        grp = _svd_child_text(pe, "groupName") or _svd_child_text(src_pe, "groupName")
        pbits = _svd_int(_svd_child_text(src_pe, "size"), def_dev_bits) or 32

        block_size = 0
        for ch in src_pe:
            if _strip_ns(ch.tag) == "addressBlock":
                bo = _svd_int(_svd_child_text(ch, "offset"))
                bs = _svd_int(_svd_child_text(ch, "size"))
                block_size = max(block_size, bo + bs)

        reg_templates: list[dict] = []
        if total_regs < MAX_TOTAL_REGS:
            _collect_regs(src_pe, "", 0, pbits, reg_templates)
        reg_templates.sort(key=lambda r: r["offset"])
        if not block_size and reg_templates:
            last_r = reg_templates[-1]
            block_size = max(0x100, ((last_r["offset"] + last_r["size"] + 0xFF) & ~0xFF))
        block_size = block_size or 0x400

        irqs = []
        for ch in pe:
            if _strip_ns(ch.tag) == "interrupt":
                inm = _svd_child_text(ch, "name")
                ival = _svd_child_text(ch, "value")
                if inm or ival:
                    irqs.append(f"{inm}#{ival}" if inm and ival else (inm or ival))

        for exp_p, exp_pbase in _expand_svd_dim(pe, raw_name, base_addr):
            if len(peripherals) >= MAX_PERIPHERALS:
                break
            pident = _clean_ident(exp_p)
            cat = _classify_node(pident, [grp, pdesc])
            regs_inst = []
            for rt in reg_templates:
                if total_regs >= MAX_TOTAL_REGS:
                    break
                total_regs += 1
                raddr = exp_pbase + rt["offset"]
                se = _reg_side_effect_meta(
                    rt["field_name"],
                    cat,
                    svd_read_action=rt.get("svd_read_action") or "",
                    svd_modified_write=rt.get("modified_write") or "",
                    desc=rt["desc"],
                )
                if se["read_sensitive"]:
                    read_sensitive_count += 1
                regs_inst.append({
                    "offset": rt["offset"],
                    "addr": raddr,
                    "addr_hex": f"0x{raddr:08x}",
                    "name": f"{pident}_{_clean_ident(rt['field_name'])}",
                    "field_name": rt["field_name"],
                    "size": rt["size"],
                    "access": rt["access"],
                    "desc": rt["desc"],
                    "read_sensitive": se["read_sensitive"],
                    "read_action": se["read_action"],
                    "modified_write": rt.get("modified_write") or "",
                    "read_side_effect": se["read_side_effect"],
                    "side_effect_source": se["side_effect_source"],
                    "fields": rt["fields"],
                })
            peripherals.append({
                "name": pident,
                "label": exp_p,
                "node": exp_p,
                "path": f"/{exp_p}",
                "category": cat,
                "compatible": [grp] if grp else ([pdesc[:48]] if pdesc else []),
                "base": exp_pbase,
                "base_hex": f"0x{exp_pbase:08x}",
                "size": block_size,
                "size_hex": f"0x{block_size:x}",
                "status": "okay",
                "irq": ", ".join(irqs[:3]),
                "pinctrl": [],
                "gpios": [],
                "is_console": False,
                "regs": regs_inst,
            })

    _collect_regs = None
    peripherals.sort(key=lambda p: p["base"])
    return {
        "kind": "svd",
        "path": str(path),
        "name": path.name,
        "title": f"{dev_name}" + (f" ({cpu_info.get('name')})" if cpu_info.get("name") else ""),
        "model": dev_name,
        "compatible": [dev_desc] if dev_desc else [],
        "cpu": cpu_info,
        "chosen": {},
        "memory": [],
        "peripherals": peripherals,
        "subdevices": [],
        "partitions": [],
        "stats": {
            "peripherals_total": len(peripherals),
            "peripherals_enabled": len(peripherals),
            "peripherals_disabled": 0,
            "registers": total_regs,
            "read_sensitive_registers": read_sensitive_count,
            "subdevices": 0,
            "partitions": 0,
            "memory_regions": 0,
        },
        "notes": [],
    }


# ====================================================================
# 6. 顶层加载入口 + 设备树 ↔ Altium 原理图/PCB 交叉核对
# ====================================================================

def load_hw_map(path: str, offset: int = 0) -> dict:
    """统一加载 .dtb / .dts / .dtsi / .svd（或内嵌 FDT 的固件/.itb/resource.img，支持指定容器偏移）。"""
    p = Path(str(path or "").strip().strip('"')).expanduser()
    if not p.is_file():
        raise RuntimeError(f"文件不存在：{p}")
    # An explicit negative offset used to be silently treated as zero and
    # triggered an unrelated auto-scan.  Reject it at the API boundary so a
    # caller cannot accidentally inspect a different embedded FDT than the
    # one it requested.
    try:
        off = int(offset or 0)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("设备树偏移必须为非负整数") from exc
    if off < 0:
        raise ValueError("设备树偏移必须为非负整数")
    if off:
        with p.open("rb") as f:
            f.seek(off)
            hdr = f.read(40)
            if len(hdr) < 40 or hdr[:4] != b"\xd0\x0d\xfe\xed":
                raise ValueError(f"偏移 0x{off:x} 处不是合法的二进制设备树（FDT magic 0xd00dfeed）")
            tsize, off_struct, off_strings = struct.unpack_from(">III", hdr, 4)
            version, last_version = struct.unpack_from(">II", hdr, 20)
            if not (48 <= tsize <= MAX_FDT_BLOB_BYTES):
                raise ValueError(f"偏移 0x{off:x} 处设备树大小异常（{tsize} 字节）")
            if (not 40 <= off_struct < tsize or not 40 <= off_strings < tsize
                    or version < 2 or version > 32 or last_version < 2
                    or last_version > version):
                raise ValueError(f"偏移 0x{off:x} 处设备树结构偏移或版本无效")
            f.seek(off)
            blob = f.read(tsize)
        root, aliases, ph_map = _parse_fdt_tree(blob)
        try:
            notes = [f"从固件偏移 0x{off:x} 处提取 FDT 设备树（{len(blob)} 字节）"]
            return _extract_dt_hwmap(root, aliases, ph_map, "dtb", str(p), notes)
        finally:
            _destroy_dt_tree(root, ph_map)
    ext = p.suffix.lower()
    if ext == ".svd":
        return _parse_svd(p)
    if ext in (".dts", ".dtsi"):
        merged, macros, includes, missing = _load_dts_bundle(p)
        root, aliases, ph_map = _parse_dts_tree(merged, macros)
        try:
            notes = []
            if includes:
                notes.append(f"已自动展开 {len(includes)} 个本地 #include 文件：{', '.join(includes[:8])}"
                             + (" …" if len(includes) > 8 else ""))
            miss_names = [(m, m.split(" [", 1)[0].strip()) for m in missing]
            miss_dtsi = [m for m, name in miss_names if name.lower().endswith((".dtsi", ".dts"))]
            miss_hdr = [m for m, name in miss_names if not name.lower().endswith((".dtsi", ".dts"))]
            if miss_dtsi:
                notes.append(f"源码有 {len(miss_dtsi)} 个底层 .dtsi 未在本地目录找到（{', '.join(miss_dtsi[:4])}）；如需完整 SoC 基址可放在同目录或直接加载 .dtb")
            elif miss_hdr:
                notes.append(f"已跳过 {len(miss_hdr)} 个可选内核绑定宏头文件（如 {miss_hdr[0]}），不影响物理 MMIO 基址与引脚映射解析")
            return _extract_dt_hwmap(root, aliases, ph_map, "dts", str(p), notes)
        finally:
            _destroy_dt_tree(root, ph_map)

    # 先按二进制头部快速判别：0xd00dfeed / 固件内嵌 FDT，或文本格式的 .dts/.svd
    with p.open("rb") as f:
        head = f.read(512)
    stripped = head.lstrip()
    if stripped.startswith(b"<?xml") or b"<device" in head[:512]:
        return _parse_svd(p)
    if stripped.startswith((b"/dts-v1/", b"/*", b"//", b"#include")) and b"\x00" not in head[:256]:
        merged, macros, includes, missing = _load_dts_bundle(p)
        root, aliases, ph_map = _parse_dts_tree(merged, macros)
        try:
            notes = [f"展开 #include：{', '.join(includes[:8])}"] if includes else []
            if missing:
                notes.append(f"未找到底层头文件：{', '.join(missing[:4])}")
            return _extract_dt_hwmap(root, aliases, ph_map, "dts", str(p), notes)
        finally:
            _destroy_dt_tree(root, ph_map)

    blob, fdt_off = _extract_best_fdt(p)
    root, aliases, ph_map = _parse_fdt_tree(blob)
    try:
        notes = []
        if fdt_off > 0:
            notes.append(f"从容器偏移 0x{fdt_off:x} 处自动提取内嵌 FDT 设备树（{len(blob)} 字节）")
        return _extract_dt_hwmap(root, aliases, ph_map, "dtb", str(p), notes)
    finally:
        _destroy_dt_tree(root, ph_map)


# 常见 compatible / 芯片关键字映射：用于把设备树子设备与原理图元件 comment/pattern 精确配对
_CHIP_KEYWORDS = (
    "rk806", "rk808", "rk809", "rk817", "rk860", "hym8563", "pcf8563", "ds1307", "rx8025",
    "fusb302", "husb311", "tusb320", "hd3ss3220", "aw9523", "pca9555", "pca9535", "pca953x",
    "tca9539", "tca6416", "xl9535", "pcf8574", "ch438", "wk2124", "sc16is752",
    "at24", "24c02", "24c04", "24c08", "24c16", "24c32", "24c64", "24c256", "bl24c",
    "es8388", "es8316", "es8326", "es7210", "rt5640", "rt5651", "nau8822",
    "rtl8211", "rtl8111", "rtl8125", "rtl8367", "yt8531", "yt8521", "yt8512", "jl2101",
    "lan8720", "dp83848", "ip101", "sit1042", "tja1042", "tcan4550", "mcp2515",
    "ap6275", "ap6256", "ap6212", "rtl8821", "rtl8822", "aic8800",
    "w25q", "gd25q", "mx25l", "xt25f", "mt29f", "w25n",
    "mpu6050", "bmi160", "bmi270", "lsm6ds", "bme280", "sht3", "cht8305",
    "imx415", "ov13850", "gc2093", "lt6911", "it6616", "cw2015", "bq25700", "syr837",
    "atecc608", "atecc508", "se050", "pn532", "rc522",
)


def _extract_chip_token(text: str) -> str:
    low = str(text or "").lower()
    for kw in _CHIP_KEYWORDS:
        if kw in low:
            return kw
    # 取 compatible 逗号后的主芯片型号（如 "haoyu,hym8563" -> "hym8563"）
    if "," in low:
        tail = low.split(",", 1)[1].split("-", 1)[0].strip()
        if len(tail) >= 4 and any(c.isdigit() for c in tail):
            return tail
    return ""


def board_pins_from_schematic(hw_model: dict | None,
                              known_peripherals: list[str] | None = None) -> dict[str, list[str]]:
    """Derive peripheral -> board-net mappings directly from schematic MCU pins & net names.

    Works even when neither DTS nor CMSIS-SVD is available (bare-metal IoT
    boards), using ``BoardConnectivityIndex`` to connect pin names such as
    ``PB3``, ``PA9``, ``P0.13``, and ``GPIO0_B5`` to schematic nets and
    connectors.
    """
    if not hw_model:
        return {}
    from . import board_connectivity
    conn = board_connectivity.build_connectivity_index(hw_model)
    return conn.board_pins_map(known_peripherals=known_peripherals)


def board_pins_for_hwmap(hwmap: dict | None, hw_model: dict | None) -> dict[str, list[str]]:
    """把当前打开的板图网络/引脚关联到 hwmap 各外设（支持 GPIOA..K 与无 hwmap 的裸机直连）。"""
    out: dict[str, list[str]] = {}
    if not hw_model:
        return out
    schem_map = board_pins_from_schematic(hw_model)
    if not hwmap:
        return schem_map

    nl_nets = ((hw_model.get("sch_netlist") or {}).get("nets")) or []
    raw_nets = nl_nets or (hw_model.get("nets") or [])
    if not raw_nets and hw_model.get("kind") == "pinout":
        raw_nets = [
            {"name": str((c.get("pins") or [{}])[0].get("name") or c.get("comment") or ""),
             "pins": [{"designator": c.get("designator") or "", "pin": (c.get("pins") or [{}])[0].get("number") or ""}]}
            for c in (hw_model.get("components") or [])
        ]
    if not raw_nets:
        return schem_map

    # 预建大写网络名索引
    net_entries: list[tuple[str, str, list[dict]]] = []
    for n in raw_nets:
        nm = str(n.get("name") or "").strip()
        if nm:
            net_entries.append((nm, nm.upper(), n.get("pins") or []))

    for p in (hwmap.get("peripherals") or []):
        if p.get("status") not in ("okay", None, ""):
            continue
        pname = str(p.get("name") or "")
        if not pname:
            continue
        lbl = str(p.get("label") or pname).upper()
        tags: list[str] = []
        m = re.match(
            r"^(UART|SERIAL|USART|LPUART|I2C|SPI|QSPI|PWM|CAN|GMAC|ETH|ETHERNET|PCIE|SDMMC|SDHCI|MMC|SFC|FSPI|SARADC|GPIO)_?([A-K]|\d*)$",
            lbl,
        )
        if m:
            kind_u, idx_u = m.group(1), m.group(2)
            if kind_u in ("SERIAL", "USART", "LPUART"):
                kind_u = "UART"
            elif kind_u in ("ETHERNET", "ETH"):
                kind_u = "GMAC"
            tags.append(f"{kind_u}{idx_u}")
            if kind_u == "GPIO" and idx_u and len(idx_u) == 1 and idx_u.isalpha():
                # STM32/GD32/CH32 letter ports: GPIOB -> PB0..PB15 nets / pins
                tags.append(f"P{idx_u}")
            if kind_u == "GMAC":
                tags.append(f"RGMII{idx_u}" if idx_u else "RGMII")
                tags.append(f"ETH{idx_u}" if idx_u else "ETH")
        for dp in (p.get("pins") or []):
            base_pin = dp.split("(", 1)[0].strip().upper()
            if base_pin and base_pin not in tags:
                tags.append(base_pin)

        hits: list[str] = list(schem_map.get(pname.upper()) or schem_map.get(lbl) or [])
        for nm, nm_up, pins in net_entries:
            matched_t = False
            for t in tags:
                if len(t) == 2 and t[0] == "P" and t[1].isalpha():
                    # Match PB3 / PB12 style pin tokens cleanly without false positives on "POWER".
                    if re.search(rf"(?:^|[^A-Z0-9]){re.escape(t)}\d{{1,2}}(?:[^0-9]|$)", nm_up):
                        matched_t = True
                        break
                    continue
                pos = nm_up.find(t)
                if pos >= 0:
                    after = nm_up[pos + len(t):pos + len(t) + 1]
                    # 防止 UART1 误匹配 UART10
                    if not (t[-1].isdigit() and after.isdigit()):
                        matched_t = True
                        break
            if not matched_t:
                continue
            conns = [f"{pp.get('designator')}.{pp.get('pin')}" for pp in pins
                     if str(pp.get("designator") or "").upper().startswith(("J", "P", "CN", "CON", "TP", "U"))]
            desc = f"{nm} ({', '.join(conns[:2])})" if conns else nm
            if desc not in hits:
                hits.append(desc)
            if len(hits) >= 8:
                break
        if hits:
            out[pname] = hits[:8]

    # Preserve schematic-only peripheral bindings (e.g. GPIO ports absent from minimal DTS).
    existing_up = {k.upper() for k in out}
    for k, v in schem_map.items():
        if k.upper() not in existing_up and v:
            out[k] = v[:8]
    return out


def correlate_svd_dt(first, second):
    """Compare an SVD and a device tree by physical base address.

    The comparison is deliberately read-only.  Besides the base-address rows
    kept by the original API, return chip identity evidence so callers can
    distinguish a real same-board match from two unrelated maps that happen
    to share one common peripheral address.  A DTS often carries only a
    filename or a generic family name, therefore ``chip_status`` can be
    ``unknown`` or ``family_match`` without rejecting otherwise useful
    address evidence.
    """
    if not first or not second:
        return None
    svd, dt = (first, second) if first.get("kind") == "svd" else (second, first)
    if svd.get("kind") != "svd" or dt.get("kind") not in ("dts", "dtb"):
        return None
    by_base = {}
    svd_periphs = svd.get("peripherals") or []
    for p in svd_periphs:
        if isinstance(p.get("base"), int):
            by_base.setdefault(p["base"], []).append(p["name"])
    items = []
    unmatched_dt = []
    dt_periphs = dt.get("peripherals") or []
    for node in dt_periphs:
        base = node.get("base")
        if base not in by_base:
            if isinstance(base, int) and len(unmatched_dt) < 32:
                unmatched_dt.append({
                    "name": node.get("name") or "",
                    "base": base,
                    "base_hex": f"0x{base:08x}",
                    "status": node.get("status"),
                })
            continue
        items.append({"base": base, "base_hex": f"0x{base:08x}", "dt": node["name"],
                      "svd": by_base[base][:8], "aliases": len(by_base[base]),
                      "status": node.get("status")})
    _NON_CHIP_TOKEN_RE = re.compile(
        r"^(?:"
        r"cm\d+[a-z]*|cortex[a-z]?\d+[a-z]*|arm(?:v\d+[a-z]*|\d+[a-z]*)|aarch\d+|"
        r"rv\d+[a-z]*|riscv\d*|xtensa[a-z0-9]*|lx\d+|mips\d*[a-z]*|hazard\d+|"
        r"i2c\d*|i2s\d*|spi\d*|qspi\d*|uart\d*|usart\d*|usb\d*|can\d*|pwm\d*|adc\d*|dac\d*|dma\d*|"
        r"sha\d+|aes\d+|rsa\d+|crc\d+|ecc\d*|"
        r"rev\d+[a-z0-9]*|ver\d+[a-z0-9]*|v\d+[a-z0-9]*"
        r")$"
    )

    def identity_tokens(data):
        """Extract stable lower-case chip tokens from map metadata and path.

        Device-tree source frequently has no ``compatible`` property when a
        vendor include is absent.  The basename is still useful evidence, so
        include it while filtering generic words, CPU/ISA names, and verbose
        SVD prose descriptions.
        """
        fields = [
            data.get("title"),
            data.get("model"),
            data.get("name"),
            re.split(r"[\\/]", str(data.get("path") or ""))[-1],
        ]
        for entry in (data.get("compatible") or []):
            text = str(entry or "").strip()
            # Genuine compatible strings are short identifiers ("st,stm32f103"),
            # whereas SVD <description> can be a multi-sentence marketing blurb.
            if text and len(text) <= 64 and text.count(" ") <= 4:
                fields.append(text)
        blob = " ".join(str(v or "") for v in fields).lower()
        blob = re.sub(r"esp32[-_ ]([cshp]\d+)", r"esp32\1", blob)
        blob = re.sub(r"[^a-z0-9]+", " ", blob)
        tokens = []
        for raw_token in re.findall(r"[a-z]{2,}[a-z0-9]*\d+[a-z0-9]*", blob):
            if raw_token in {"device", "system", "generic", "unknown", "target"}:
                continue
            if _NON_CHIP_TOKEN_RE.match(raw_token):
                continue
            # CMSIS-SVD commonly writes a wildcard part suffix (for example
            # STM32F072x) while a DTS basename uses the concrete name.
            token = re.sub(r"x+$", "", raw_token) or raw_token
            if len(token) < 4 or _NON_CHIP_TOKEN_RE.match(token):
                continue
            if token not in tokens:
                tokens.append(token)
        return tokens[:16]

    def specific_tokens(tokens):
        """Drop generic family prefixes subsumed by a more specific part token on the same side."""
        uniq = list(dict.fromkeys(tokens))
        out_spec = []
        for tok in uniq:
            if any(other != tok and other.startswith(tok) for other in uniq):
                continue
            out_spec.append(tok)
        return out_spec

    svd_tokens = identity_tokens(svd)
    dt_tokens = identity_tokens(dt)
    svd_spec = specific_tokens(svd_tokens)
    dt_spec = specific_tokens(dt_tokens)
    exact = sorted(set(svd_spec) & set(dt_spec))
    family = []
    for left in svd_spec:
        for right in dt_spec:
            if left == right or min(len(left), len(right)) < 5:
                continue
            if left.startswith(right) or right.startswith(left):
                family.append((left, right))
    if exact:
        chip_status = "match"
        chip_message = "SVD 与设备树芯片标识一致"
    elif family:
        chip_status = "family_match"
        chip_message = "SVD 与设备树属于同一芯片家族，但具体型号标识不同"
    elif svd_tokens and dt_tokens:
        chip_status = "mismatch"
        chip_message = "SVD 与设备树芯片标识不一致，可能不是同一块板"
    else:
        chip_status = "unknown"
        chip_message = "缺少足够芯片标识，无法确认是否为同一块板"

    unmatched_svd = []
    dt_bases = {p.get("base") for p in dt_periphs if isinstance(p, dict)}
    for periph in svd_periphs:
        base = periph.get("base") if isinstance(periph, dict) else None
        if isinstance(base, int) and base not in dt_bases and len(unmatched_svd) < 32:
            unmatched_svd.append({
                "name": periph.get("name") or "",
                "base": base,
                "base_hex": f"0x{base:08x}",
            })

    # Apply pluggable Chip KB DTS-alias -> SVD-instance rules for DT peripherals
    # that did not match directly by physical base address (e.g. serial0 -> USART1
    # or an incomplete DTS lacking base ranges). Never fabricate alias matches when
    # chips explicitly mismatch.
    alias_matches = []
    if chip_status != "mismatch":
        svd_names = [str(p.get("name") or "") for p in svd_periphs if isinstance(p, dict) and p.get("name")]
        svd_by_name = {str(p.get("name") or "").upper(): p for p in svd_periphs if isinstance(p, dict) and p.get("name")}
        matched_dt_names = {str(it.get("dt") or "").lower() for it in items}
        chip_toks = list(dict.fromkeys(svd_tokens + dt_tokens))
        for node in dt_periphs:
            if not isinstance(node, dict):
                continue
            dname = str(node.get("name") or "")
            if not dname or dname.lower() in matched_dt_names:
                continue
            cands = chip_kb.match_dts_alias_to_svd(dname, svd_names, chip_toks)
            if not cands:
                label = str(node.get("label") or "")
                if label and label != dname:
                    cands = chip_kb.match_dts_alias_to_svd(label, svd_names, chip_toks)
            if not cands:
                continue
            svd_hits = [c["svd_name"] for c in cands[:4]]
            primary_svd = svd_by_name.get(svd_hits[0].upper()) or {}
            alias_matches.append({
                "dt": dname,
                "dt_base_hex": node.get("base_hex") or "",
                "svd": svd_hits,
                "svd_base_hex": primary_svd.get("base_hex") or "",
                "status": node.get("status"),
                "match_kind": "dts_alias_rule",
                "rule_pack": cands[0].get("rule_pack") or "",
                "confidence": 0.62,
                "provenance": "inferred",
            })
            if len(alias_matches) >= 32:
                break

    return {"svd": svd.get("name"), "dt": dt.get("name"), "items": items,
            "alias_matches": alias_matches,
            "unmatched_dt": unmatched_dt, "unmatched_svd": unmatched_svd,
            "matched": len(items), "alias_matched": len(alias_matches),
            "dt_total": len(dt_periphs),
            "svd_total": len(svd_periphs), "chip_status": chip_status,
            "chip_message": chip_message, "svd_tokens": svd_tokens,
            "dt_tokens": dt_tokens, "notes": list(dt.get("notes") or [])}


def find_read_sensitive_registers(hwmap: dict | None, addr: int, length: int = 4, *, family: str = "") -> list[dict]:
    """Return any read-sensitive registers overlapped by ``[addr, addr + length)``.

    Checks the active SVD/device-tree hwmap first, then supplements with Chip KB
    MMIO profiles so dynamic debug reads can warn or require confirmation before
    popping RX FIFOs or clearing sticky status bits.
    """
    if not isinstance(addr, int) or addr < 0:
        return []
    span = max(1, min(int(length or 4), 65536))
    end = addr + span
    hits: list[dict] = []
    seen: set[tuple[int, str]] = set()
    if isinstance(hwmap, dict):
        for periph in (hwmap.get("peripherals") or ()):
            if not isinstance(periph, dict):
                continue
            pbase = periph.get("base")
            psize = int(periph.get("size") or 0x400)
            if isinstance(pbase, int) and (pbase >= end or pbase + psize <= addr):
                continue
            pname = str(periph.get("name") or "")
            cat = str(periph.get("category") or "")
            for reg in (periph.get("regs") or ()):
                if not isinstance(reg, dict):
                    continue
                raddr = reg.get("addr")
                if not isinstance(raddr, int):
                    continue
                rsize = max(1, int(reg.get("size") or 4))
                if not (raddr < end and (raddr + rsize) > addr):
                    continue
                rsens = bool(reg.get("read_sensitive"))
                ract = str(reg.get("read_action") or "")
                rse = str(reg.get("read_side_effect") or "")
                src = str(reg.get("side_effect_source") or hwmap.get("kind") or "hwmap")
                if not rsens:
                    se = chip_kb.classify_read_sensitive(
                        reg.get("field_name") or reg.get("name") or "",
                        category=cat,
                        svd_read_action=ract,
                        desc=reg.get("desc") or "",
                    )
                    rsens = se["read_sensitive"]
                    ract = se["read_action"]
                    rse = se["read_side_effect"]
                    src = se["side_effect_source"] or src
                if rsens:
                    key = (raddr, str(reg.get("name") or ""))
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append({
                        "addr": raddr,
                        "addr_hex": f"0x{raddr:08x}",
                        "name": str(reg.get("name") or ""),
                        "field_name": str(reg.get("field_name") or ""),
                        "peripheral": pname,
                        "category": cat,
                        "size": rsize,
                        "read_sensitive": True,
                        "read_action": ract or "clear",
                        "read_side_effect": rse or "读取该寄存器可能产生硬件副作用",
                        "source": src,
                    })
    from . import mmio_db
    for kb_hit in mmio_db.find_read_sensitive_in_profile(addr, span, family_or_proc=family):
        key = (kb_hit["addr"], kb_hit["name"])
        if key not in seen:
            seen.add(key)
            hits.append(kb_hit)
    hits.sort(key=lambda x: x["addr"])
    return hits[:32]


def correlate_with_board(hwmap: dict | None, hw_model: dict | None, hw_debug: dict | None = None) -> dict:
    """将设备树 / SVD 外设及子总线芯片与当前打开的 Altium 原理图/PCB 做逐项软硬一致性核对。"""
    if not hwmap:
        return {"available": False, "items": [], "console": None, "summary": {}}
    if not hw_model or not (hw_model.get("components") or hw_model.get("nets")):
        return {"available": False, "items": [], "console": None, "summary": {},
                "note": "尚未打开硬件文件（Altium / KiCad / PDF 引脚表）；打开板图后将自动与设备树/SVD 交叉核对引脚、调试串口与板上芯片"}

    comps = hw_model.get("components") or []
    nl_nets = ((hw_model.get("sch_netlist") or {}).get("nets")) or []
    if hw_model.get("kind") == "pinout" and not nl_nets:
        all_net_names = [str((c.get("pins") or [{}])[0].get("name") or c.get("comment") or "")
                         for c in comps if (c.get("pins") or c.get("comment"))]
    else:
        all_net_names = [str(n.get("name") or "") for n in (nl_nets or hw_model.get("nets") or []) if n.get("name")]
    buses = (hw_debug or {}).get("buses") or []
    ifaces = (hw_debug or {}).get("interfaces") or []

    items: list[dict] = []
    console_match = None

    # 1. chosen.stdout-path 调试控制台串口 ↔ 板图串口网络与外露连接器核对
    chosen = hwmap.get("chosen") or {}
    cinfo = chosen.get("console") or {}
    if cinfo or chosen.get("stdout_path"):
        c_periph = str(cinfo.get("periph") or chosen.get("stdout_path") or "").upper()
        m_num = re.search(r"(?:UART|SERIAL|USART)_?(\d+)", c_periph)
        idx_tag = f"UART{m_num.group(1)}" if m_num else "UART"
        hit_nets = [n for n in all_net_names if idx_tag in n.upper() or (not m_num and "UART" in n.upper())]
        hit_buses = [b for b in buses if b.get("bus") == "UART" and (
            not m_num or idx_tag in str(b.get("group") or "").upper()
            or any(idx_tag in str(nn.get("name") or "").upper() for nn in (b.get("nets") or []))
        )]
        exposed = any(b.get("exposed") for b in hit_buses)
        connectors = []
        for b in hit_buses:
            for nn in (b.get("nets") or []):
                for pad in (nn.get("pads") or []):
                    des = str(pad.get("designator") or "")
                    if des.upper().startswith(("J", "P", "CN", "CON", "TP", "H")) and des not in connectors:
                        connectors.append(des)
        console_match = {
            "periph": cinfo.get("periph") or chosen.get("stdout_path"),
            "base_hex": cinfo.get("base_hex") or "",
            "baud": chosen.get("stdout_baud") or "",
            "board_nets": hit_nets[:8],
            "connectors": connectors[:6],
            "exposed": exposed,
            "verdict": "matched" if (hit_nets or hit_buses) else "dt_only",
        }
        items.append({
            "kind": "console",
            "verdict": console_match["verdict"],
            "dt_side": f"控制台 {console_match['periph']}"
                       + (f" @ {console_match['base_hex']}" if console_match["base_hex"] else "")
                       + (f" ({console_match['baud']})" if console_match["baud"] else ""),
            "board_side": (
                f"网络 {', '.join(hit_nets[:4])}"
                + (f" → 外露连接器 {', '.join(connectors[:4])}" if connectors else "（板内走线）")
            ) if (hit_nets or connectors) else "当前板图未检索到同名 UART 网络",
            "components": connectors[:4],
            "nets": hit_nets[:4],
        })

    # 2. 设备树 I2C / SPI / MDIO 从设备及带明确芯片型号的板级功能节点（如 wlan-platdata ap6275s）↔ 原理图 IC 位号配对
    matched_comp_des: set[str] = set()
    raw_net_list = nl_nets or (hw_model.get("nets") or [])
    comp_by_des = {str(c.get("designator") or "").upper(): c for c in comps if c.get("designator")}
    _ETH_PHY_TOKENS = ("yt8521", "yt8531", "yt8512", "rtl8211", "rtl8367", "jl2101", "lan8720", "dp83848", "ip101")

    for sub in (hwmap.get("subdevices") or []):
        bkind = sub.get("bus_kind") or ""
        chip_hint = str(sub.get("chip_hint") or "")
        if bkind == "board":
            # 仅对明确携带外围芯片/模块型号的板级节点（如 wlan-platdata wifi_chip_type="ap6275s"）参与芯片核对；
            # 若该板级虚拟声卡节点本身已 disabled 且板图无此芯片，不再与底层 I2C codec 重复刷屏
            tok = _extract_chip_token(chip_hint)
            if not tok:
                continue
        else:
            tok = _extract_chip_token(f"{sub.get('compatible') or ''} {sub.get('name') or ''} {chip_hint}")

        comp_hits = []
        matched_phy_models = []
        if tok:
            for c in comps:
                des = str(c.get("designator") or "")
                if not des or des.upper().startswith(("R", "C", "L", "FB", "D", "TP", "M")):
                    continue
                blob = f"{c.get('comment') or ''} {c.get('pattern') or ''}".lower()
                if tok in blob:
                    if des not in comp_hits:
                        comp_hits.append(des)
                    matched_comp_des.add(des.upper())

        # 同时检查总线名在原理图网络中是否存在（如 I2C6 -> I2C6_SDA/SCL，GMAC1 -> GMAC1_MDC/MDIO）
        bus_nm = str(sub.get("bus") or "").upper()
        m_bus = re.search(r"(I2C|SPI|GMAC|ETH)\d+", bus_nm)
        bus_tag = m_bus.group(0) if m_bus else ""
        if bus_tag.startswith("ETH"):
            bus_tag = "GMAC" + bus_tag[3:]
        bus_nets = []
        if bus_tag:
            for n in all_net_names:
                nup = n.upper()
                pos = nup.find(bus_tag)
                if pos >= 0 and not (bus_tag[-1].isdigit() and nup[pos + len(bus_tag):pos + len(bus_tag) + 1].isdigit()):
                    bus_nets.append(n)
                    if len(bus_nets) >= 4:
                        break

        # 特判 Linux 通用 MDIO 以太网 PHY（compatible = "ethernet-phy-ieee802.3-c22"）：
        # 通过该 GMAC 的 MDC/MDIO/RGMII 网络直连引脚，在原理图中反查具体 PHY 芯片（如 U3 YT8521S）！
        if not comp_hits and bkind == "mdio" and bus_tag:
            bus_net_set = {bn.upper() for bn in bus_nets}
            for nobj in raw_net_list:
                nm_u = str(nobj.get("name") or "").upper()
                if nm_u not in bus_net_set and not (bus_tag in nm_u and ("MDIO" in nm_u or "MDC" in nm_u or "RXD" in nm_u)):
                    continue
                for pin in (nobj.get("pins") or []):
                    pdes = str(pin.get("designator") or "").strip()
                    cobj = comp_by_des.get(pdes.upper())
                    if not cobj:
                        continue
                    cblob = f"{cobj.get('comment') or ''} {cobj.get('pattern') or ''}".lower()
                    if any(pt in cblob for pt in _ETH_PHY_TOKENS):
                        if pdes not in comp_hits:
                            comp_hits.append(pdes)
                            m_str = str(cobj.get("comment") or cobj.get("pattern") or "")
                            if m_str and m_str not in matched_phy_models:
                                matched_phy_models.append(m_str)
                        matched_comp_des.add(pdes.upper())

        st_label = "启用" if sub.get("status") == "okay" else "禁用"
        dt_desc = f"[{sub.get('bus')}] {sub.get('name')}"
        if sub.get("addr"):
            dt_desc += f" @ {sub['addr']}"
        compat_disp = sub.get("compatible") or ""
        if chip_hint and chip_hint.lower() not in compat_disp.lower():
            compat_disp = f"{compat_disp} · {chip_hint}" if compat_disp else chip_hint
        if compat_disp:
            dt_desc += f" ({compat_disp}, {st_label})"

        if comp_hits:
            verdict = "matched" if sub.get("status") == "okay" else "mismatch"
            model_note = f" ({', '.join(matched_phy_models[:2])})" if matched_phy_models else ""
            b_desc = f"板图器件 {', '.join(comp_hits[:4])}{model_note}" + (f" · 总线 {', '.join(bus_nets[:3])}" if bus_nets else "")
            if sub.get("status") != "okay":
                b_desc += "（注意：板上有此芯片/模块但设备树为 disabled！）"
        else:
            if bkind == "board" and sub.get("status") != "okay":
                continue
            verdict = "dt_only"
            if sub.get("status") != "okay":
                b_desc = "当前板图未见此器件，设备树亦已设为 disabled（公版预留项）"
            elif bkind == "mdio" and not bus_nets:
                b_desc = f"设备树启用了 {sub.get('bus')} PHY，但当前底板未引出 {bus_tag or sub.get('bus')} 总线网络"
            else:
                b_desc = (f"见总线 {', '.join(bus_nets[:3])}，但当前底板图未见此 IC（可能位于核心板 SoM 内）"
                          if bus_nets else "当前底板图未见该从设备（多为核心板 SoM 内部 PMIC/芯片或公版冗余启用项）")
        items.append({
            "kind": bkind or "subdevice",
            "verdict": verdict,
            "dt_side": dt_desc,
            "board_side": b_desc,
            "components": comp_hits[:4],
            "nets": bus_nets[:3],
        })

    # 3. 反向检查：板图已识别出的关键接口/功能芯片（RTC / EEPROM / PMIC / 扩展 IO / PHY / Wi-Fi / 看门狗），设备树里是否缺失
    # 注：纯电平转换收发器（如 RS485 SP3485/MAX485、CAN 收发器 SIT1042/TJA1042）直连 SoC UART/CAN，无需独立 DT 驱动节点
    _PASSIVE_TRANSCEIVERS = frozenset({"sp3485", "max485", "max3485", "sit3088", "sit1042", "tja1042"})
    dt_all_blob = " ".join(
        [f"{s.get('compatible') or ''} {s.get('name') or ''} {s.get('chip_hint') or ''}" for s in (hwmap.get("subdevices") or [])]
        + [" ".join(p.get("compatible") or []) + " " + str(p.get("name") or "") for p in (hwmap.get("peripherals") or [])]
    ).lower()
    for it in ifaces:
        des = str(it.get("designator") or "")
        if not des or des.upper() in matched_comp_des:
            continue
        model_s = str(it.get("model") or it.get("matched") or "").strip()
        tok = _extract_chip_token(model_s)
        if not tok or tok in _PASSIVE_TRANSCEIVERS:
            continue
        if tok not in dt_all_blob:
            items.append({
                "kind": "board_chip",
                "verdict": "board_only",
                "dt_side": f"设备树未检索到 {tok.upper()} 节点",
                "board_side": f"板图存在 {des} · {it.get('label') or it.get('type')} ({model_s})",
                "components": [des],
                "nets": [],
            })

    # 4. 已启用的核心总线/外设控制器（UART / I2C / SPI / GMAC / CAN / PCIe / SARADC / SFC）↔ 原理图网络对齐
    periph_nets = board_pins_for_hwmap(hwmap, hw_model)
    for p in (hwmap.get("peripherals") or []):
        if p.get("status") != "okay" or p.get("is_console"):
            continue
        cat = p.get("category") or ""
        if cat not in ("uart", "i2c", "spi", "ethernet", "can", "pcie", "adc", "flash_ctrl", "pwm"):
            continue
        pname = p.get("name") or ""
        pnets = periph_nets.get(pname) or []
        if not pnets:
            continue
        pin_note = f" · 引脚 {', '.join((p.get('pins') or [])[:4])}" if p.get("pins") else ""
        items.append({
            "kind": "periph_bus",
            "verdict": "matched",
            "dt_side": f"外设 {pname}" + (f" @ {p['base_hex']}" if p.get("base_hex") else "") + pin_note,
            "board_side": f"匹配板图网络：{', '.join(pnets[:4])}",
            "components": [],
            "nets": [x.split(" (", 1)[0] for x in pnets[:4]],
        })

    # 排序：控制台置顶 -> 状态冲突(mismatch) -> 仅板图存在(board_only) -> 软硬一致(matched) -> 仅设备树存在(dt_only)
    _VERDICT_ORDER = {"mismatch": 1, "board_only": 2, "matched": 3, "dt_only": 4}
    items.sort(key=lambda x: (0 if x.get("kind") == "console" else _VERDICT_ORDER.get(x.get("verdict") or "", 9)))

    summary = {
        "matched": sum(1 for x in items if x["verdict"] == "matched"),
        "mismatch": sum(1 for x in items if x["verdict"] == "mismatch"),
        "board_only": sum(1 for x in items if x["verdict"] == "board_only"),
        "dt_only": sum(1 for x in items if x["verdict"] == "dt_only"),
    }
    return {
        "available": True,
        "console": console_match,
        "summary": summary,
        "items": items[:120],
    }
