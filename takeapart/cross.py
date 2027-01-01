"""软硬联动：把硬件文件（PCB / 原理图）与固件文件、解包根目录放在一起分析。

只读、离线、无外部依赖：
- MCU / Flash 档案（chipdb）→ 建议的静态载入参数（proc / base / entry）
- 固件前若干 MB 字符串扫描 → 与板上 MCU / Flash 型号一致的证据（偏移 + 上下文）
- 固件大小与板上 Flash 容量拟合
- 合并原理图安全审查与固件体检发现，输出跨域联合风险
- 输出 Markdown 报告

所有读取都有上限（扫描窗口、匹配条数、发现条数），结果只作为排查线索。
"""

import os
import re
import struct
import time
from pathlib import Path

from . import chipdb
from . import fwhealth
from . import hwaudit
from . import hwthreat
from . import mmio_db
from .firmware import parse_dtb_summary
from .hardware import _is_exposed_designator, analyze_debug

SCAN_LIMIT = 4 * 1024 * 1024  # 固件字符串扫描窗口（前 4 MB）
MAX_MATCHES = 36
MAX_HINTS = 10
MAX_RISKS = 48
MAX_FW_FINDINGS = 16
MAX_AUDIT_RISKS = 12
MAX_ROOTFS_RISKS = 12
MAX_EVIDENCE_ITEMS = 16
MAX_MAPPING = 24
MAX_ROOTFS_EVIDENCE_FILES = 260
MAX_ROOTFS_EVIDENCE_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_FILE_BYTES = 256 * 1024
MAX_DTB_FILES = 4
MAX_ROOTFS_SCAN_FILES = 2400
MAX_ROOTFS_SCAN_SECONDS = 30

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

# ---------------- 硬件 → 固件攻击面映射用的词表 ----------------
# 这些只是静态线索：固件里出现某字符串不等于服务一定启用，需结合启动脚本/实测确认。
_WEAK_MAP = {
    "ro.secure=0": "Android ro.secure=0",
    "ro.debuggable=1": "Android ro.debuggable=1",
    "androidboot.selinux=permissive": "SELinux permissive",
    "init=/bin/sh": "init=/bin/sh 免密 shell",
    "telnetd": "telnetd 明文服务",
    "ftpd": "ftpd 明文服务",
    "tftpd": "tftpd 文件传输",
    "bootdelay=0": "U-Boot bootdelay=0",
    "-l /bin/sh": "免密 /bin/sh 登录",
    "getty --autologin": "getty 自动登录",
    "sulogin": "单用户模式",
}
_SERVICE_MAP = {
    "telnetd": "telnetd", "ftpd": "ftpd", "tftpd": "tftpd", "dropbear": "Dropbear SSH",
    "sshd": "OpenSSH", "httpd": "HTTP 服务", "lighttpd": "lighttpd", "uhttpd": "uhttpd",
    "boa": "Boa", "nginx": "nginx", "dnsmasq": "dnsmasq", "snmpd": "SNMP",
    "upnpd": "UPnP", "miniupnpd": "MiniUPnP", "mosquitto": "MQTT", "avahi": "mDNS",
    "hostapd": "Wi-Fi AP", "wpa_supplicant": "Wi-Fi 客户端", "bluetoothd": "蓝牙",
    "adb": "ADB", "fastboot": "Fastboot", "swupdate": "SWUpdate", "rauc": "RAUC",
    "mender": "Mender", "sysupgrade": "sysupgrade", "mtd": "MTD 写入", "flashcp": "flashcp",
    "fw_setenv": "U-Boot 环境改写", "getty": "串口 getty", "agetty": "agetty",
    "inetd": "inetd", "usb_modeswitch": "USB 模式切换",
}
_PROTECT_MAP = {
    "secure boot": "安全启动", "secure_boot": "安全启动", "verified boot": "Verified Boot",
    "android verified boot": "Android Verified Boot", "dm-verity": "dm-verity",
    "dm_verity": "dm-verity", "image verify": "镜像校验", "verify_image": "镜像校验",
    "signature verify": "签名校验", "signature check": "签名校验",
    "readout protection": "读出保护", "rdp level": "STM32 RDP 等级",
    "option byte": "STM32 选项字节", "jtag disable": "JTAG 禁用",
    "debug disable": "调试口禁用", "anti-rollback": "防回滚",
    "rollback protection": "防回滚", "efuse": "eFuse", "fuse": "熔丝",
}
_UPDATE_MAP = {
    "swupdate": "SWUpdate", "rauc": "RAUC", "mender": "Mender", "sysupgrade": "sysupgrade",
    "firmware upgrade": "固件升级", "fw_upgrade": "固件升级", "ota_update": "OTA 升级",
    "mtd write": "MTD 写入", "flashcp": "flashcp", "fw_setenv": "U-Boot 环境改写",
    "update.img": "update.img", "tftp": "TFTP", "fastboot": "Fastboot", "adb": "ADB",
}
_WATCHDOG_MAP = {
    "/dev/watchdog": "Linux watchdog 设备",
    "watchdogd": "watchdogd 喂狗守护进程",
    "wdioc_settimeout": "watchdog ioctl 设置超时",
    "wdioc_keepalive": "watchdog ioctl 喂狗",
    "wdioc_gettimeout": "watchdog ioctl 读取超时",
    "config_watchdog": "内核 watchdog 配置",
    "config_wdt": "内核 WDT 配置",
    "iwdg": "独立看门狗",
    "wwdg": "窗口看门狗",
    "hal_iwdg": "HAL IWDG",
    "hal_wwdg": "HAL WWDG",
    "ll_iwdg": "LL IWDG",
    "esp_task_wdt": "ESP-IDF 任务看门狗",
    "rtc_wdt": "RTC 看门狗",
    "wdt_init": "看门狗初始化",
    "wdt_enable": "看门狗使能",
    "wdt_start": "看门狗启动",
    "wdt_disable": "看门狗关闭",
    "wdt_stop": "看门狗停止",
    "wdt_reset": "看门狗喂狗/复位",
    "wdt_feed": "看门狗喂狗",
    "wdt_kick": "看门狗喂狗",
    "feed_watchdog": "喂狗函数",
    "kick_watchdog": "喂狗函数",
    "watchdog_timeout": "看门狗超时",
    "nowayout": "watchdog nowayout 选项",
    "watchdog_thresh": "内核看门狗阈值",
    "wdt-gpio": "GPIO 看门狗（设备树）",
    "gpio-wdt": "GPIO 看门狗（设备树）",
    "st,stm32-iwdg": "STM32 IWDG 设备树",
    "snps,dw-wdt": "DesignWare 看门狗",
    "cdns,wdt": "Cadence 看门狗",
    "atmel,at91rm9200-wdt": "Atmel 看门狗",
    "fsl,imx21-wdt": "i.MX 看门狗",
    "timeout-sec": "看门狗超时配置",
    "heartbeat": "心跳/喂狗间隔（需确认）",
    "watchdog": "watchdog 字符串/符号",
    "wdt": "wdt 符号/字符串",
}
_AUTH_MAP = {
    "lockout": "登录锁定", "max_attempts": "最大尝试次数", "failed_attempts": "失败尝试计数",
    "login_attempts": "登录尝试计数", "wrong password": "口令错误",
    "authentication failed": "认证失败", "too many attempts": "尝试次数过多",
    "passcode": "口令/解锁码", "pin_code": "PIN 码", "pincode": "PIN 码",
    "keypad": "键盘输入", "unlock": "解锁", "retry": "重试逻辑",
}
_TAMPER_MAP = {
    "tamper": "防拆检测", "anti-tamper": "防拆", "case_open": "外壳打开检测",
    "intrusion": "入侵检测", "zeroize": "密钥清零", "secure erase": "安全擦除",
    "key erase": "密钥擦除", "wipe": "擦除",
}
_TIME_MAP = {
    "ntp": "NTP 时间同步", "ntpd": "NTP 服务", "chrony": "时间同步", "hwclock": "RTC 读写",
    "settimeofday": "设置系统时间", "clock_settime": "设置系统时间", "certificate": "证书",
    "notafter": "证书有效期", "expires": "过期时间", "license": "授权/许可证",
    "trial": "试用期", "rtc": "RTC 时钟", "timestamp": "时间戳",
}
_EEPROM_MAP = {
    "eeprom": "EEPROM", "nvram": "NVRAM", "i2cget": "I2C 读工具", "i2cset": "I2C 写工具",
}
_BOOT_MAP = {
    "bootdelay": "U-Boot bootdelay", "bootcmd": "U-Boot bootcmd", "boot menu": "启动菜单",
    "download mode": "下载模式", "dfu": "USB DFU", "fastboot": "Fastboot",
    "esptool": "esptool 下载", "stm32cubeprogrammer": "STM32 下载工具",
    "st-link": "ST-Link 下载", "rom boot": "ROM 启动", "bootrom": "BootROM",
    "maskrom": "MaskROM", "rockusb": "RockUSB", "rkdeveloptool": "rkdeveloptool",
    "sunxi-fel": "sunxi-fel", "mtkclient": "mtkclient", "odin": "Odin 下载",
    "serial download": "串口下载", "usb download": "USB 下载", "isp": "ISP 下载",
}
_FIELDBUS_MAP = {
    "socketcan": "SocketCAN", "canopen": "CANopen", "j1939": "J1939", "isotp": "ISO-TP",
    "obd": "OBD-II", "modbus": "Modbus", "rs485": "RS-485", "rs-485": "RS-485",
    "profibus": "Profibus", "bacnet": "BACnet", "dnp3": "DNP3", "canbus": "CAN 总线",
}
_RFID_MAP = {
    "nfc": "NFC", "rfid": "RFID", "mifare": "MIFARE", "iso14443": "ISO14443",
    "iso15693": "ISO15693", "felica": "FeliCa", "pn532": "PN532", "rc522": "RC522",
    "mfrc522": "MFRC522", "crypto1": "Crypto1", "desfire": "MIFARE DESFire",
    "ntag": "NTAG", "em4100": "EM4100", "wiegand": "Wiegand",
}
_CELLULAR_MAP = {
    "imsi": "IMSI", "iccid": "ICCID", "sms": "短信", "pdu": "短信 PDU", "ppp": "PPP 拨号",
    "qmi": "QMI", "mbim": "MBIM", "quectel": "Quectel", "sim7600": "SIM7600",
    "ec20": "EC20", "ec25": "EC25", "air724": "Air724", "simcom": "SIMCom",
    "modem": "Modem", "cellular": "蜂窝", "at_command": "AT 命令", "at command": "AT 命令",
}
_GNSS_MAP = {
    "nmea": "NMEA", "gprmc": "NMEA GPRMC", "gpgga": "NMEA GPGGA", "gnrmc": "NMEA GNRMC",
    "gnss": "GNSS", "gps": "GPS", "ublox": "u-blox", "neo-6m": "NEO-6M", "neo-7m": "NEO-7M",
    "neo-8m": "NEO-8M", "atgm": "ATGM", "ubx": "UBX", "rtcm": "RTCM",
}
_SENSOR_MAP = {
    "mpu6050": "MPU6050", "mpu9250": "MPU9250", "bmi160": "BMI160", "bmi270": "BMI270",
    "lsm6ds": "LSM6DS", "lis3dh": "LIS3DH", "adxl345": "ADXL345", "hmc5883": "HMC5883",
    "qmc5883": "QMC5883", "bme280": "BME280", "bmp280": "BMP280", "sht3": "SHT3x",
    "imu": "IMU", "accel": "加速度计", "gyro": "陀螺仪", "magnetometer": "磁力计",
    "compass": "电子罗盘", "iio": "IIO 子系统",
}
_ACTUATOR_MAP = {
    "relay": "继电器", "motor": "电机", "pwm": "PWM", "solenoid": "电磁阀",
    "valve": "阀门", "stepper": "步进电机", "servo": "舵机", "drv8825": "DRV8825",
    "a4988": "A4988", "l298": "L298", "tb6612": "TB6612", "uln2003": "ULN2003",
}
_PMIC_MAP = {
    "pmic": "PMIC", "axp192": "AXP192", "axp223": "AXP223", "rk808": "RK808",
    "brownout": "欠压检测", "brown-out": "欠压检测", "bor": "BOR 欠压复位",
    "voltage glitch": "电压毛刺", "vdd_core": "核心电压", "regulator": "稳压器",
    "dcdc": "DCDC", "ldo": "LDO",
}
_BACKUP_MAP = {
    "vbat": "VBAT 备份域", "vbatt": "VBAT 备份域", "backup": "备份域", "bkp": "备份寄存器",
    "bbram": "BBSRAM", "battery-backed": "电池备份", "rtc backup": "RTC 备份", "tamper": "防拆",
}
_KEYPAD_MAP = {
    "keypad": "矩阵键盘", "key_matrix": "矩阵键盘", "key_row": "键盘行线",
    "key_col": "键盘列线", "kbd": "键盘", "button": "按键", "tact": "轻触按键",
}


# (key, token->label, firmware limit, rootfs limit)
_TOKEN_MAPS = (
    ("services", _SERVICE_MAP, 12, 14),
    ("weak", _WEAK_MAP, 10, 12),
    ("protection", _PROTECT_MAP, 10, 10),
    ("update", _UPDATE_MAP, 8, 10),
    ("watchdog", _WATCHDOG_MAP, 12, 12),
    ("auth", _AUTH_MAP, 10, 10),
    ("tamper", _TAMPER_MAP, 8, 8),
    ("time", _TIME_MAP, 8, 8),
    ("eeprom", _EEPROM_MAP, 8, 8),
    ("boot", _BOOT_MAP, 10, 10),
    ("fieldbus", _FIELDBUS_MAP, 10, 10),
    ("rfid", _RFID_MAP, 8, 8),
    ("cellular", _CELLULAR_MAP, 10, 10),
    ("gnss", _GNSS_MAP, 8, 8),
    ("sensor", _SENSOR_MAP, 8, 8),
    ("actuator", _ACTUATOR_MAP, 8, 8),
    ("pmic", _PMIC_MAP, 8, 8),
    ("backup", _BACKUP_MAP, 8, 8),
    ("keypad", _KEYPAD_MAP, 8, 8),
)


def _build_token_index():
    idx = {}
    for key, mapping, fw_lim, root_lim in _TOKEN_MAPS:
        for token, label in mapping.items():
            idx.setdefault(token.lower(), []).append((key, label, fw_lim, root_lim))
    return idx


# 所有词表合并为一个正则，一次扫描 4MB 固件/解包文本即可提取全部证据；
# 允许下划线作为标识符分隔：HAL_IWDG_Refresh / wdt_init / esp_task_wdt_reset 也能命中。
_TOKEN_INDEX = _build_token_index()
_TOKEN_KEYS = sorted(_TOKEN_INDEX, key=len, reverse=True)
_TOKEN_PAT = r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(k) for k in _TOKEN_KEYS) + r")(?![A-Za-z0-9])"
_RE_ALL_S = re.compile(_TOKEN_PAT, re.I)
_RE_ALL_B = re.compile(_TOKEN_PAT.encode("ascii"), re.I)
_RE_AT_S = re.compile(r"(?<![A-Za-z0-9])(?:AT\+[A-Z]{2,}|AT#|AT\$|AT%|AT\^)[A-Z0-9_]*", re.I)
_RE_AT_B = re.compile(_RE_AT_S.pattern.encode("ascii"), re.I)
_RE_WD_TIMEOUT_S = re.compile(
    r"(?:timeout-sec|heartbeat|wdt[_-]?timeout|watchdog[_-]?timeout)\s*[=:]\s*(\d{1,5})", re.I)
_RE_WD_TIMEOUT_B = re.compile(_RE_WD_TIMEOUT_S.pattern.encode("ascii"), re.I)
_EVIDENCE_KEYS = ("console", "bootargs", "compatible", "model", "services", "weak",
                  "protection", "update", "init_shell", "watchdog", "auth", "tamper",
                  "time", "eeprom", "boot", "fieldbus", "rfid", "cellular", "gnss",
                  "sensor", "actuator", "pmic", "backup", "keypad")

_RE_CONSOLE_S = re.compile(r"console=(tty[A-Za-z0-9_.-]+)(?:,(\d{3,7}))?", re.I)
_RE_CONSOLE_B = re.compile(rb"console=(tty[A-Za-z0-9_.-]+)(?:,(\d{3,7}))?", re.I)
_RE_BOOTARGS_S = re.compile(r"(?:bootargs|cmdline)\s*[=:]\s*([\x20-\x7e]{4,200})", re.I)
_RE_BOOTARGS_B = re.compile(rb"(?:bootargs|cmdline)\s*[=:]\s*([\x20-\x7e]{4,200})", re.I)
_RE_COMPAT_S = re.compile(r"(?:compatible|model)\s*[=:]\s*[\"']?([A-Za-z0-9,._+\-/]{3,80})")
_RE_COMPAT_B = re.compile(rb"(?:compatible|model)\s*[=:]\s*[\"']?([A-Za-z0-9,._+\-/]{3,80})")
_RE_VENDOR_COMPAT_S = re.compile(
    r"\b((?:rockchip|st|espressif|nxp|fsl|ti|allwinner|mediatek|raspberrypi|brcm|amlogic|"
    r"microchip|atmel|nordic|nvidia|qcom|qualcomm|realtek|hisilicon|ingenic|sophgo|starfive|"
    r"arm|google|samsung|huawei|xiaomi|tuya|beken|winner|actions|loongson|spreadtrum|"
    r"unisoc|aspeed|nuvoton),)[a-z0-9._-]+", re.I)
_RE_VENDOR_COMPAT_B = re.compile(_RE_VENDOR_COMPAT_S.pattern.encode("ascii"), re.I)
_RE_GETTY_S = re.compile(r"(?:getty|agetty|login)\b[^\n]{0,80}?(tty[A-Za-z0-9_.-]+)", re.I)
_RE_INIT_SHELL_S = re.compile(
    r"(?:init\s*=\s*/bin/sh|-l\s+/bin/sh|/bin/sh\s+-l|getty\s+--autologin|--autologin\s+root)", re.I)
_RE_INIT_SHELL_B = re.compile(_RE_INIT_SHELL_S.pattern.encode("ascii"), re.I)
_RE_DTB_PROP_S = re.compile(
    r"^\s*(compatible|model|stdout-path|bootargs|linux,stdout-path)\s*=\s*(.+?);\s*$", re.M)
_RE_BOOT_NET = re.compile(
    r"(?:^|[^A-Z0-9])(BOOT0|BOOT1|BOOTSEL|BOOT_MODE|BOOT_CFG|STRAP\d*|RECOVERY)(?:$|[^A-Z0-9])")
_RE_BOOT_NET_ESP = re.compile(r"(?:^|[^A-Z0-9])(GPIO0|GPIO_?0)(?:$|[^A-Z0-9])")
_RE_USB_NET = re.compile(
    r"(?:^|[^A-Z0-9])(USB_?D[PMN]|USB_?DP|USB_?DM|USB_?D\+|USB_?D-|D\+|D-)(?:$|[^A-Z0-9])")
_RE_CAN_NET = re.compile(r"(?:^|[^A-Z0-9])(CAN_?H|CAN_?L|CAN_?TX|CAN_?RX)(?:$|[^A-Z0-9])")
_RE_ETH_NET = re.compile(
    r"(?:^|[^A-Z0-9])(ETH_?[A-Z0-9]*|MDI[PM]?[0-9]*|RMII|MII)(?:$|[^A-Z0-9])")
_RE_RJ45 = re.compile(r"(RJ45|ETHERNET|LAN|WLAN|WIFI|USB|TYPE-?C|TYPEC|MICRO|MINI|OTG)", re.I)
# 仅凭网络名也能识别部分功能单元（板上没有型号/封装时仍能给出软硬联动线索）
_RE_NET_RFID = re.compile(r"(?<![A-Z0-9])(NFC|RFID|MIFARE|PN532|RC522|MFRC522|ST25R|CLRC663|WIEGAND)(?![A-Z0-9])", re.I)
_RE_NET_GNSS = re.compile(r"(?<![A-Z0-9])(GPS|GNSS|NMEA|UBX|GPRMC|GPGGA|NEO[-_]?[678]M)(?![A-Z0-9])", re.I)
_RE_NET_SENSOR = re.compile(
    r"(?<![A-Z0-9])(IMU|ACCEL|GYRO|MAG|MPU6050|BMI160|LSM6DS|ADXL\d*|HMC5883|QMC5883|BME280|SENSOR)(?![A-Z0-9])", re.I)
_RE_NET_ACTUATOR = re.compile(
    r"(?<![A-Z0-9])(RELAY|MOTOR|SOLENOID|VALVE|SERVO|STEPPER|PWM\d*)(?![A-Z0-9])", re.I)
_RE_NET_PMIC = re.compile(
    r"(?<![A-Z0-9])(PMIC|AXP\d*|RK808|BROWNOUT|VDD_CORE|VCC_CORE)(?![A-Z0-9])", re.I)
_RE_NET_KEYPAD = re.compile(
    r"(?<![A-Z0-9])(KEYPAD|KBD|KEY_ROW\d*|KEY_COL\d*|KEY_IN\d*|KEY_OUT\d*|"
    r"BUTTON\d*|MATRIX_KEY|KEY\d+)(?![A-Z0-9])", re.I)
_RE_NET_BACKUP = re.compile(
    r"(?<![A-Z0-9])(VBAT|VBATT|VBACKUP|VBAT_BACKUP|BKP|BBRAM|SRAM_BAT|RTC_BAT|BACKUP)(?![A-Z0-9])", re.I)
_RE_NET_OTP = re.compile(
    r"(?<![A-Z0-9])(OTP|EFUSE|E_FUSE|FUSE|SECURITY|SECURE_BOOT|LOCK_BIT|RDP)(?![A-Z0-9])", re.I)

_ELF_MACHINES = {
    3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 62: "x86-64",
    83: "AVR", 94: "Xtensa", 105: "MSP430", 183: "AArch64", 243: "RISC-V",
}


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


def _ev_item(value, label="", source=""):
    return {"value": str(value or "")[:200], "label": str(label or "")[:80],
            "source": str(source or "")[:200]}


def _add_ev(ev, key, value, label="", source="", limit=MAX_EVIDENCE_ITEMS):
    value = str(value or "").strip()
    if not value:
        return
    bucket = ev.setdefault(key, [])
    if len(bucket) >= limit:
        return
    if any(x.get("value") == value and x.get("source") == source for x in bucket):
        return
    bucket.append(_ev_item(value, label, source))


def _scan_tokens_b(data, ev):
    """一次扫描固件窗口，把命中的词表 token 分发到对应证据桶（每个桶有上限）。"""
    seen = set()
    for m in _RE_ALL_B.finditer(data):
        tok = m.group(0).decode("ascii", "ignore").lower()
        if not tok:
            continue
        for key, label, fw_lim, _root_lim in _TOKEN_INDEX.get(tok, ()):
            bucket = ev.setdefault(key, [])
            if len(bucket) >= fw_lim:
                continue
            k = (key, tok)
            if k in seen:
                continue
            seen.add(k)
            bucket.append(_ev_item(tok, label, "firmware@%#x" % m.start()))


def _scan_tokens_text(text, src, ev):
    """一次扫描解包文本，把命中的词表 token 分发到对应证据桶（每个桶有上限）。"""
    seen = set()
    for m in _RE_ALL_S.finditer(text):
        tok = m.group(0).lower()
        for key, label, _fw_lim, root_lim in _TOKEN_INDEX.get(tok, ()):
            k = (key, tok)
            if k in seen:
                continue
            seen.add(k)
            _add_ev(ev, key, tok, label, src, root_lim)


def _elf_arch(data):
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return ""
    cls = data[4]
    end = "<" if data[5] == 1 else ">"
    try:
        mach, = struct.unpack_from(end + "H", data, 18)
    except struct.error:
        return ""
    bits = 64 if cls == 2 else 32
    name = _ELF_MACHINES.get(mach, "machine %d" % mach)
    return "%s %d-bit %s" % (name, bits, "LE" if end == "<" else "BE")


def _fw_text_evidence(data):
    """从固件扫描窗口提取启动参数、串口控制台、服务/保护/升级/看门狗等线索（有上限）。"""
    ev = {k: [] for k in _EVIDENCE_KEYS}
    for m in _RE_CONSOLE_B.finditer(data):
        val = m.group(1).decode("ascii", "ignore")
        if m.group(2):
            val += "," + m.group(2).decode("ascii", "ignore")
        _add_ev(ev, "console", val, "串口控制台", "firmware@%#x" % m.start(), 6)
        if len(ev["console"]) >= 6:
            break
    for m in _RE_BOOTARGS_B.finditer(data):
        val = m.group(1).decode("latin1", "ignore").strip()
        _add_ev(ev, "bootargs", val, "启动参数", "firmware@%#x" % m.start(), 6)
        if len(ev["bootargs"]) >= 6:
            break
    for m in _RE_COMPAT_B.finditer(data):
        val = m.group(1).decode("latin1", "ignore").strip()
        if len(val) < 3:
            continue
        key = "model" if m.group(0).lower().startswith(b"model") else "compatible"
        _add_ev(ev, key, val, "设备树/型号", "firmware@%#x" % m.start(), 8)
        if len(ev[key]) >= 8:
            break
    for m in _RE_VENDOR_COMPAT_B.finditer(data):
        _add_ev(ev, "compatible", m.group(1).decode("ascii", "ignore").lower(),
                "设备树 compatible", "firmware@%#x" % m.start(), 12)
        if len(ev["compatible"]) >= 12:
            break
    _scan_tokens_b(data, ev)
    for m in _RE_WD_TIMEOUT_B.finditer(data):
        val = m.group(0).decode("ascii", "ignore").strip()
        if val and not any(x["value"] == val for x in ev["watchdog"]):
            ev["watchdog"].append(_ev_item(val, "看门狗超时", "firmware@%#x" % m.start()))
        if len(ev["watchdog"]) >= 12:
            break
    for m in _RE_AT_B.finditer(data):
        val = m.group(0).decode("ascii", "ignore").strip()
        if val and not any(x["value"] == val for x in ev["cellular"]):
            ev["cellular"].append(_ev_item(val, "AT 命令", "firmware@%#x" % m.start()))
        if len(ev["cellular"]) >= 10:
            break
    for m in _RE_INIT_SHELL_B.finditer(data):
        _add_ev(ev, "init_shell", m.group(0).decode("ascii", "ignore"),
                "免密/自动登录", "firmware@%#x" % m.start(), 6)
        if len(ev["init_shell"]) >= 6:
            break
    return ev


def _extract_embedded_dtb(data: bytes):
    """在固件窗口（如 uImage / FIT / Android boot / 原始镜像）内搜索首个合法 FDT 设备树并解析。"""
    start = 0
    tried = 0
    while tried < 6:
        idx = data.find(b"\xd0\x0d\xfe\xed", start)
        if idx < 0 or idx + 40 > len(data):
            break
        tried += 1
        tsize = struct.unpack_from(">I", data, idx + 4)[0]
        if 64 <= tsize <= min(4 * 1024 * 1024, len(data) - idx):
            parsed = parse_dtb_summary(data[idx:idx + tsize])
            if parsed and (parsed.get("model") or parsed.get("compatible") or parsed.get("peripherals")):
                parsed["offset"] = "0x%x" % idx
                return parsed
        start = idx + 4
    return None


def _bounded_files(root, limit, skip_dirs=(), deadline=None, stats=None):
    """Yield bounded files with lazy scandir traversal and no giant name list."""
    yielded = 0
    stack = []
    try:
        try:
            stack.append(os.scandir(root))
        except OSError:
            return
        if stats is not None:
            stats["visited_dirs"] = stats.get("visited_dirs", 0) + 1
        while stack and yielded < limit:
            if deadline is not None and time.monotonic() > deadline:
                if stats is not None:
                    stats["truncated"] = True
                    stats["stop_reason"] = "deadline"
                return
            it = stack[-1]
            try:
                entry = next(it)
            except StopIteration:
                it.close()
                stack.pop()
                continue
            except OSError:
                it.close()
                stack.pop()
                continue
            if entry.name.startswith(".") or entry.is_symlink():
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    rel_dir = Path(entry.path).relative_to(Path(root)).as_posix()
                    if entry.name in skip_dirs or rel_dir in skip_dirs or any(
                            rel_dir.startswith(str(x).rstrip("/") + "/") for x in skip_dirs):
                        continue
                    stack.append(os.scandir(entry.path))
                    if stats is not None:
                        stats["visited_dirs"] = stats.get("visited_dirs", 0) + 1
                elif entry.is_file(follow_symlinks=False):
                    if stats is not None:
                        stats["visited_files"] = stats.get("visited_files", 0) + 1
                    yield Path(entry.path)
                    yielded += 1
            except OSError:
                continue
    finally:
        for it in reversed(stack):
            try:
                it.close()
            except OSError:
                pass


def _pinpoint_rootfs_targets(root_p: Path):
    """在解包根文件系统里定位启动链拉起的守护进程、硬件交互目标 ELF 与端侧 AI 模型文件。"""
    if not root_p or not root_p.is_dir():
        return {"init_cmds": [], "elf_targets": [], "ai_models": [],
                "scan": {"visited_files": 0, "truncated": False, "stop_reason": ""}}
    init_cmds = []
    init_bins = set()
    deadline = time.monotonic() + MAX_ROOTFS_SCAN_SECONDS
    truncated = False
    stop_reason = ""
    visited = 0
    for rel_dir in ("etc/inittab", "etc/rc.local", "etc/init.d", "etc/systemd/system", "lib/systemd/system"):
        if time.monotonic() > deadline:
            truncated, stop_reason = True, "deadline"
            break
        p = root_p / rel_dir
        files = [p] if p.is_file() else (_bounded_files(p, 80) if p.is_dir() else [])
        for fp in files:
            visited += 1
            if time.monotonic() > deadline:
                truncated, stop_reason = True, "deadline"
                break
            try:
                if fp.is_symlink() or not fp.is_file() or fp.stat().st_size > 128 * 1024:
                    continue
                txt = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rpath = fp.relative_to(root_p).as_posix()
            for line in txt.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.lower().startswith("execstart="):
                    s = s.split("=", 1)[1].strip().lstrip("-+@!")
                for m in re.finditer(r"(?:/usr/local|/usr|/opt|/app|/oem)?/(?:s?bin)/([A-Za-z0-9_.-]+)", s):
                    bname = m.group(1)
                    if bname not in ("sh", "ash", "bash", "env", "true", "false", "echo", "mkdir", "mount", "chmod"):
                        init_bins.add(bname)
                        if len(init_cmds) < 20:
                            init_cmds.append({"binary": bname, "script": rpath, "line": s[:120]})

    _SKIP_LIBS = ("libc.so", "libc-", "libm.so", "libgcc", "libstdc++", "libpthread",
                  "libdl.so", "librt.so", "ld-linux", "ld-musl", "ld-uClibc", "libcrypto", "libssl")
    _MODEL_EXTS = {".rknn", ".rkllm", ".tflite", ".onnx", ".gguf", ".ggml", ".safetensors", ".ncnn", ".pdmodel"}
    _ROLE_PATTERNS = (
        ("看门狗喂狗", (b"/dev/watchdog", b"WDIOC_KEEPALIVE", b"WDIOC_SETTIMEOUT", b"watchdog_feed")),
        ("串口/调试通信", (b"/dev/ttyS", b"/dev/ttyFIQ", b"/dev/ttyAMA", b"/dev/ttyUSB", b"/dev/ttyACM", b"cfsetospeed")),
        ("工业总线(CAN/485)", (b"can0", b"PF_CAN", b"RS485", b"TIOCSRS485", b"modbus")),
        ("外设总线(I2C/SPI/GPIO)", (b"/dev/i2c-", b"/dev/spidev", b"/sys/class/gpio", b"/dev/gpiochip")),
        ("闪存/分区改写", (b"/dev/mtd", b"MEMERASE", b"fw_setenv", b"mtd_write")),
        ("端侧NPU/模型推理", (b"rknn_init", b"librknnrt", b"TfLiteInterpreter", b"OrtSession", b".rknn", b".rkllm", b".tflite", b".onnx")),
        ("蜂窝/AT指令", (b"AT+CSQ", b"AT+CGMI", b"AT+CPIN", b"/dev/cdc-wdm")),
    )
    elf_targets = []
    ai_models = []
    scanned_elfs = 0
    visited = 0
    walk_stats = {}
    for fp in _bounded_files(root_p, MAX_ROOTFS_SCAN_FILES,
                             skip_dirs=("proc", "sys", "dev", "usr/share", "lib/modules"),
                             deadline=deadline, stats=walk_stats):
        if time.monotonic() > deadline:
            truncated, stop_reason = True, "deadline"
            break
        visited += 1
        try:
            rel = fp.relative_to(root_p).as_posix()
            sz = fp.stat().st_size
        except OSError:
            continue
        fn = fp.name
        ext = fp.suffix.lower()
        if ext in _MODEL_EXTS and len(ai_models) < 16:
            ai_models.append({"rel": rel, "path": str(fp), "name": fn, "size": sz, "size_label": _fmt_size(sz), "format": ext.lstrip(".")})
            continue
        if sz < 256 or sz > 16 * 1024 * 1024 or scanned_elfs >= 180:
            continue
        if any(fn.startswith(p) for p in _SKIP_LIBS) or fn == "busybox":
            continue
        try:
            with fp.open("rb") as f:
                head = f.read(64)
                if head[:4] != b"\x7fELF":
                    continue
                f.seek(0)
                blob = f.read(min(sz, 2 * 1024 * 1024))
        except OSError:
            continue
        scanned_elfs += 1
        roles = []
        clues = []
        for rlabel, pats in _ROLE_PATTERNS:
            matched = [pt.decode("ascii", "ignore") for pt in pats if pt in blob]
            if matched:
                roles.append(rlabel)
                for mc in matched[:2]:
                    if mc not in clues:
                        clues.append(mc)
        started = fn in init_bins
        if not roles and not started:
            continue
        elf_targets.append({
            "rel": rel, "path": str(fp), "name": fn,
            "arch": _elf_arch(head), "size_label": _fmt_size(sz),
            "started_by_init": started,
            "roles": roles, "clues": clues[:6],
            "score": len(roles) * 2 + (3 if started else 0),
        })
    if walk_stats.get("truncated"):
        truncated, stop_reason = True, walk_stats.get("stop_reason") or "deadline"
    elif visited >= MAX_ROOTFS_SCAN_FILES:
        truncated, stop_reason = True, "file_budget"
    elf_targets.sort(key=lambda x: (-x["score"], x["rel"]))
    return {
        "init_cmds": init_cmds[:16],
        "elf_targets": elf_targets[:16],
        "ai_models": ai_models[:12],
        "scan": {"visited_files": visited, "truncated": truncated,
                 "stop_reason": stop_reason},
    }


def _pair_dtb_with_board(dtb_list, model, debug):
    """把 DTB 中的启用的外设/I2C 从设备与板图上的实际芯片位号配对。"""
    if not dtb_list:
        return []
    comps = (model or {}).get("components") or []
    ifaces = (debug or {}).get("interfaces") or []
    pairs = []
    seen = set()
    for dtb in dtb_list:
        for dev in dtb.get("i2c_devices") or []:
            compat = str(dev.get("compatible") or "").lower()
            token = compat.split(",", 1)[-1].replace("-", "").upper()
            if len(token) < 4:
                continue
            hit_c = next((c for c in comps
                          if token[:6] in ("%s %s" % (c.get("comment") or "", c.get("pattern") or "")).upper().replace("-", "")), None)
            if hit_c:
                des = hit_c.get("designator") or "?"
                key = ("i2c", des, dev["node"])
                if key not in seen:
                    seen.add(key)
                    pairs.append({
                        "kind": "I2C 从设备",
                        "board": "%s (%s)" % (des, hit_c.get("comment") or hit_c.get("pattern") or ""),
                        "dtb": "%s/%s (%s, 地址 %s)" % (dev["bus"], dev["node"], dev["compatible"], dev["addr"]),
                    })
        for per in dtb.get("peripherals") or []:
            pk = per["kind"]
            if pk == "ethernet":
                eth = next((x for x in ifaces if x.get("type") == "ethernet"), None)
                if eth and ("eth", eth["designator"], per["node"]) not in seen:
                    seen.add(("eth", eth["designator"], per["node"]))
                    pairs.append({
                        "kind": "以太网 MAC↔PHY",
                        "board": "%s (%s)" % (eth["designator"], eth.get("model") or ""),
                        "dtb": "%s @ %s (%s)" % (per["node"], per.get("reg") or "?", per.get("extra") or per.get("compatible") or ""),
                    })
            elif pk == "watchdog":
                key = ("wdt", per["node"])
                if key not in seen:
                    seen.add(key)
                    pairs.append({
                        "kind": "看门狗节点",
                        "board": "板载看门狗 / SoC WDT",
                        "dtb": "%s @ %s %s" % (per["node"], per.get("reg") or "?", per.get("extra") or ""),
                    })
    return pairs[:16]
def _dtb_evidence(path, rel, ev, dtb_out=None):
    try:
        if path.stat().st_size > 8 * 1024 * 1024:
            return
        raw_dtb = path.read_bytes()
        parsed = parse_dtb_summary(raw_dtb)
        if parsed and dtb_out is not None:
            parsed["source"] = "rootfs:" + rel
            dtb_out.append(parsed)
        from .firmware import dtb_text
        text = (dtb_text(str(path), 0, max_lines=4000) or {}).get("text") or ""
    except Exception:
        return
    src = "rootfs:" + rel
    for m in _RE_DTB_PROP_S.finditer(text):
        key, raw = m.group(1), m.group(2).strip()
        vals = re.findall(r'"([^"]*)"', raw) or [raw]
        for val in vals[:4]:
            val = str(val).strip()
            if not val:
                continue
            if key == "compatible":
                _add_ev(ev, "compatible", val, "DTB compatible", src, 12)
            elif key == "model":
                _add_ev(ev, "model", val, "DTB model", src, 8)
            elif key in ("stdout-path", "linux,stdout-path"):
                _add_ev(ev, "console", val, "DTB stdout-path", src, 8)
            elif key == "bootargs":
                _add_ev(ev, "bootargs", val, "DTB bootargs", src, 8)
                for arg in val.split():
                    if arg.lower().startswith("console="):
                        _add_ev(ev, "console", arg[8:], "DTB bootargs", src, 8)


def _rootfs_text_evidence(text, rel, ev):
    src = "rootfs:" + rel
    for m in _RE_CONSOLE_S.finditer(text):
        val = m.group(1)
        if m.group(2):
            val += "," + m.group(2)
        _add_ev(ev, "console", val, "串口控制台", src, 12)
        if len(ev["console"]) >= 12:
            break
    for m in _RE_GETTY_S.finditer(text):
        _add_ev(ev, "console", m.group(1), "getty 串口", src, 12)
        if len(ev["console"]) >= 12:
            break
    for m in _RE_BOOTARGS_S.finditer(text):
        _add_ev(ev, "bootargs", m.group(1).strip(), "启动参数", src, 10)
        if len(ev["bootargs"]) >= 10:
            break
    for m in _RE_INIT_SHELL_S.finditer(text):
        _add_ev(ev, "init_shell", m.group(0), "免密/自动登录", src, 10)
        if len(ev["init_shell"]) >= 10:
            break
    _scan_tokens_text(text, src, ev)
    for m in _RE_AT_S.finditer(text):
        _add_ev(ev, "cellular", m.group(0).strip(), "AT 命令", src, 10)
        if len(ev["cellular"]) >= 10:
            break
    for m in _RE_WD_TIMEOUT_S.finditer(text):
        _add_ev(ev, "watchdog", m.group(0).strip(), "看门狗超时", src, 12)
        if len(ev["watchdog"]) >= 12:
            break


def _rootfs_evidence(root, rootfs_info, dtb_out=None):
    """扫描解包目录中的启动脚本/配置/DTB，提取与硬件接口相关的固件线索（文件数与字节数有上限）。"""
    ev = {k: [] for k in _EVIDENCE_KEYS}
    root_p = Path(root)
    if not root_p.is_dir():
        return ev
    scanned = 0
    total = 0
    deadline = time.monotonic() + MAX_ROOTFS_SCAN_SECONDS
    truncated = False
    stop_reason = ""
    dtb_done = 0
    seen = set()
    walk_stats = {}
    for p in _bounded_files(root_p, MAX_ROOTFS_SCAN_FILES,
                            skip_dirs=("proc", "sys", "dev"),
                            deadline=deadline, stats=walk_stats):
        if time.monotonic() > deadline:
            truncated, stop_reason = True, "deadline"
            break
        if scanned >= MAX_ROOTFS_EVIDENCE_FILES or total >= MAX_ROOTFS_EVIDENCE_BYTES:
            truncated, stop_reason = True, "evidence_budget"
            break
        try:
            rel = p.relative_to(root_p).as_posix()
        except ValueError:
            continue
        if rel in seen:
            continue
        seen.add(rel)
        if p.name.lower().endswith(".dtb") and dtb_done < MAX_DTB_FILES:
            dtb_done += 1
            _dtb_evidence(p, rel, ev, dtb_out)
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_size > MAX_EVIDENCE_FILE_BYTES:
            continue
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:1024]:
            continue
        scanned += 1
        total += len(raw)
        _rootfs_text_evidence(raw.decode("utf-8", "replace"), rel, ev)
    if walk_stats.get("truncated"):
        truncated, stop_reason = True, walk_stats.get("stop_reason") or "deadline"
    elif walk_stats.get("visited_files", 0) >= MAX_ROOTFS_SCAN_FILES:
        truncated, stop_reason = True, "file_budget"
    ev["_scan"] = {"scanned_files": scanned, "scanned_bytes": total,
                   "visited_dirs": walk_stats.get("visited_dirs", 0),
                   "visited_files": walk_stats.get("visited_files", 0),
                   "truncated": truncated,
                   "stop_reason": stop_reason}
    return ev


def _canon_arch_one(label):
    s = str(label or "").upper()
    if not s:
        return ""
    if "AARCH64" in s or "ARM64" in s:
        return "arm64"
    if "ARM" in s:
        return "arm"
    if "MIPS" in s:
        return "mips"
    if "RISC-V" in s or "RISCV" in s:
        return "riscv"
    if "XTENSA" in s:
        return "xtensa"
    if "AVR" in s:
        return "avr"
    if "MSP430" in s:
        return "msp430"
    if "8051" in s:
        return "8051"
    if "PIC" in s:
        return "pic"
    if "STM8" in s:
        return "stm8"
    if "TRICORE" in s:
        return "tricore"
    if "COLDFIRE" in s or "M68K" in s:
        return "coldfire"
    if "X86" in s:
        return "x86"
    return ""


def _canon_arch(label):
    s = str(label or "")
    if "/" in s:
        cans = {_canon_arch_one(part) for part in s.split("/")}
        cans.discard("")
        return next(iter(cans)) if len(cans) == 1 else ""
    return _canon_arch_one(s)


def _merge_evidence(fw_ev, root_ev, fw_info, rootfs_info, mcu):
    keys = _EVIDENCE_KEYS
    ev = {k: [] for k in keys}
    for src in (fw_ev or {}, root_ev or {}):
        for k in keys:
            for item in src.get(k) or []:
                _add_ev(ev, k, item.get("value"), item.get("label"), item.get("source"),
                        MAX_EVIDENCE_ITEMS)
    board = []
    for c in mcu or []:
        pr = c.get("profile") or {}
        label = pr.get("arch_label") or c.get("arch") or ""
        can = _canon_arch(label)
        if can:
            board.append({"designator": c.get("designator") or "",
                          "model": c.get("comment") or c.get("matched") or "",
                          "label": label, "arch": can})
    board_cans = sorted({x["arch"] for x in board})
    fw_arch = (fw_info or {}).get("elf_arch") or ""
    root_archs = (rootfs_info or {}).get("elf_archs") or []
    root_arch = ""
    root_can = ""
    for row in root_archs:
        if isinstance(row, (list, tuple)) and row:
            can = _canon_arch(row[0])
            if can:
                root_arch = str(row[0])
                root_can = can
                break
    fw_can = _canon_arch(fw_arch) or root_can
    match = None
    if board_cans and fw_can:
        match = fw_can in board_cans
    ev["arch"] = {
        "board": board, "firmware": fw_arch, "rootfs": root_arch,
        "board_canon": board_cans, "firmware_canon": fw_can, "match": match,
    }
    matches = []
    for item in ev.get("compatible") or []:
        val = str(item.get("value") or "")
        nv = _norm(val)
        if not nv:
            continue
        for c in mcu or []:
            fam = _norm((c.get("profile") or {}).get("family") or "")
            if fam and len(fam) >= 3 and (fam in nv or nv.endswith(fam)):
                matches.append({"compatible": val, "designator": c.get("designator") or "",
                                "family": fam})
                break
    ev["pairing"] = {"compatible_matches": matches[:8]}
    return ev


def _net_designators(model):
    """网络名 → 连接器件位号集合（同时支持原理图网表与 PCB 焊盘）。"""
    net_des = {}
    nl = (model or {}).get("sch_netlist") or {}
    for net in nl.get("nets") or []:
        name = str(net.get("name") or "")
        if not name:
            continue
        s = net_des.setdefault(name, set())
        for p in net.get("pins") or []:
            d = str(p.get("designator") or "")
            if d:
                s.add(d)
    comps = {c.get("index"): c for c in (model or {}).get("components") or []
             if c.get("index") is not None}
    for p in (model or {}).get("pads") or []:
        name = str(p.get("net_name") or "")
        if not name:
            continue
        comp = comps.get(p.get("component")) or {}
        d = str(comp.get("designator") or "")
        if d:
            net_des.setdefault(name, set()).add(d)
    return net_des


def _build_surface(model, debug):
    """硬件攻击面清单：调试/启动/存储/网络/工业总线/USB/安全芯片与连接器/测试点。"""
    model = model or {}
    debug = debug or {}
    net_des = _net_designators(model)
    comp_nets = {}
    for name, ds in net_des.items():
        for d in ds:
            comp_nets.setdefault(d, []).append(name)

    def exposed_nets(des):
        out = []
        for name in comp_nets.get(des) or []:
            if any(_is_exposed_designator(x) for x in net_des.get(name) or () if x != des):
                out.append(name)
        return out

    debug_items = []
    for b in debug.get("buses") or []:
        bus = str(b.get("bus") or "")
        if bus not in ("SWD", "JTAG", "UART", "I2C", "SPI"):
            continue
        nets = []
        des = set()
        exposed_des = set()
        for n in b.get("nets") or []:
            name = str(n.get("name") or "")
            if name:
                nets.append(name)
            for p in n.get("pads") or []:
                d = str(p.get("designator") or "")
                if not d:
                    continue
                des.add(d)
                if _is_exposed_designator(d):
                    exposed_des.add(d)
        debug_items.append({
            "bus": bus, "group": b.get("group") or "", "signals": list(b.get("signals") or []),
            "confidence": b.get("confidence") or "",
            "exposed": bool(b.get("exposed") or exposed_des),
            "nets": nets[:12], "designators": sorted(des)[:16],
            "exposed_designators": sorted(exposed_des)[:8],
        })

    mcu = debug.get("mcu") or []
    mcu_fams = {_norm((c.get("profile") or {}).get("family") or "") for c in mcu}
    is_esp = any(f.startswith("ESP") for f in mcu_fams)

    boot = []
    seen_boot = set()
    for name in sorted(net_des):
        up = str(name).upper()
        hit = _RE_BOOT_NET.search(up)
        if not hit and is_esp:
            hit = _RE_BOOT_NET_ESP.search(up)
        if not hit or name in seen_boot:
            continue
        seen_boot.add(name)
        ds = net_des.get(name) or set()
        exposed_des = sorted(x for x in ds if _is_exposed_designator(x))
        boot.append({
            "net": name, "signal": hit.group(1), "exposed": bool(exposed_des),
            "designators": sorted(ds)[:10], "exposed_designators": exposed_des[:6],
        })
        if len(boot) >= 12:
            break

    storage = []
    for c in debug.get("flash") or []:
        des = str(c.get("designator") or "")
        cap = chipdb.decode_flash(c.get("comment")) or chipdb.decode_flash(c.get("pattern")) or {}
        ex = exposed_nets(des) if des else []
        storage.append({
            "kind": cap.get("kind") or "flash", "designator": des,
            "model": str(c.get("comment") or c.get("matched") or "").strip(),
            "capacity_bytes": c.get("capacity_bytes") or cap.get("capacity_bytes"),
            "capacity_label": c.get("capacity_label") or cap.get("capacity_label") or "",
            "exposed": bool(ex), "exposed_nets": ex[:6],
        })

    interfaces = list(debug.get("interfaces") or [])
    usb_conns = []
    conn_count = 0
    tp_count = 0
    for c in model.get("components") or []:
        if hwaudit._is_testpoint(c):
            tp_count += 1
            continue
        if not hwaudit._is_connector(c):
            continue
        conn_count += 1
        blob = hwaudit._blob(c)
        if any(k in blob for k in ("USB", "TYPE-C", "TYPEC", "MICRO", "MINI", "OTG")):
            usb_conns.append({"designator": str(c.get("designator") or ""),
                              "model": str(c.get("comment") or c.get("pattern") or "").strip()})

    def has_iface(typ):
        return any(str(x.get("type")) == typ for x in interfaces)

    has_ethernet = has_iface("ethernet") or any(
        "RJ45" in hwaudit._blob(c) or "ETHERNET" in hwaudit._blob(c)
        for c in model.get("components") or [] if hwaudit._is_connector(c))
    if not has_ethernet:
        has_ethernet = any(_RE_ETH_NET.search(str(n).upper()) for n in net_des)
    has_wifi = has_iface("wifi_bt") or any(f.startswith("ESP") for f in mcu_fams)
    has_cellular = has_iface("cellular")
    has_can = has_iface("can") or any(_RE_CAN_NET.search(str(n).upper()) for n in net_des)
    has_rs485 = has_iface("rs485")
    has_debug_bridge = has_iface("debug_bridge")
    has_usb = bool(usb_conns) or has_debug_bridge or any(
        _RE_USB_NET.search(str(n).upper()) for n in net_des)
    has_secure = has_iface("secure")
    has_eeprom = has_iface("eeprom")
    has_watchdog = has_iface("watchdog")

    net_names_upper = [str(n).upper() for n in net_des]

    def any_net(regex):
        return any(regex.search(n) for n in net_names_upper)

    has_rfid = has_iface("rfid") or any_net(_RE_NET_RFID)
    has_gnss = has_iface("gnss") or any_net(_RE_NET_GNSS)
    has_sensor = has_iface("sensor") or any_net(_RE_NET_SENSOR)
    has_actuator = has_iface("actuator") or any_net(_RE_NET_ACTUATOR)
    has_pmic = has_iface("pmic") or any_net(_RE_NET_PMIC)
    has_keypad = any_net(_RE_NET_KEYPAD)
    has_backup = any_net(_RE_NET_BACKUP)
    has_otp = any_net(_RE_NET_OTP)
    has_uart = any(x["bus"] == "UART" for x in debug_items)
    has_swd_jtag = any(x["bus"] in ("SWD", "JTAG") for x in debug_items)
    has_i2c = any(x["bus"] == "I2C" for x in debug_items)
    has_spi = any(x["bus"] == "SPI" for x in debug_items)
    flags = {
        "has_ethernet": has_ethernet, "has_wifi": has_wifi, "has_cellular": has_cellular,
        "has_network": has_ethernet or has_wifi or has_cellular,
        "has_usb": has_usb, "has_debug_bridge": has_debug_bridge,
        "has_can": has_can, "has_rs485": has_rs485,
        "has_uart": has_uart, "has_swd_jtag": has_swd_jtag,
        "has_i2c": has_i2c, "has_spi": has_spi,
        "has_secure_element": has_secure, "has_eeprom": has_eeprom,
        "has_watchdog": has_watchdog, "has_rfid": has_rfid, "has_gnss": has_gnss,
        "has_sensor": has_sensor, "has_actuator": has_actuator, "has_pmic": has_pmic,
        "has_keypad": has_keypad, "has_backup": has_backup, "has_otp": has_otp,
    }
    return {
        "debug": debug_items, "boot": boot, "storage": storage,
        "interfaces": interfaces[:40], "usb_connectors": usb_conns[:8],
        "connectors": conn_count, "testpoints": tp_count, "flags": flags,
    }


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
    ev = _fw_text_evidence(data)
    embedded_dtb = _extract_embedded_dtb(data)
    if embedded_dtb:
        src_d = "firmware:dtb@%s" % (embedded_dtb.get("offset") or "0x0")
        if embedded_dtb.get("model"):
            _add_ev(ev, "model", embedded_dtb["model"], "内嵌DTB model", src_d, 8)
        for cp in embedded_dtb.get("compatible") or []:
            _add_ev(ev, "compatible", cp, "内嵌DTB compatible", src_d, 12)
        if embedded_dtb.get("stdout_path"):
            _add_ev(ev, "console", embedded_dtb["stdout_path"], "内嵌DTB stdout-path", src_d, 8)
        if embedded_dtb.get("bootargs"):
            _add_ev(ev, "bootargs", embedded_dtb["bootargs"], "内嵌DTB bootargs", src_d, 8)
    # 裸机无符号固件：扫描 32 位 MMIO 外设常量池（即使零字符串也能定位 IWDG / USART / GPIO / RDP / 反调试）
    fam_hint = ""
    # Leave the base unspecified when no board MCU profile is available.  The
    # raw scanner can then use a Cortex-M vector table to infer RP2040's
    # 0x10000000 flash window instead of inheriting the STM32 legacy default.
    base_hint = None
    if mcu:
        base_hint = 0x08000000
        pr0 = mcu[0].get("profile") or {}
        fam_hint = pr0.get("family") or pr0.get("proc") or ""
        try:
            if pr0.get("base"):
                base_hint = int(str(pr0["base"]), 0)
        except ValueError:
            pass
    mmio_scan = mmio_db.scan_raw_mmio(data, fam_hint, base_hint)
    if mmio_scan and mmio_scan.get("hits"):
        for h in mmio_scan["hits"]:
            cat = h["category"]
            src_m = "mmio@0x%x" % h["ea"]
            if cat == "watchdog":
                _add_ev(ev, "watchdog", "%s(0x%08x)" % (h["register"], h["mmio"]),
                        "裸机MMIO看门狗寄存器" + ("+0xAAAA喂狗魔数" if mmio_scan.get("iwdg_magic") else ""), src_m, 12)
            elif cat == "uart":
                _add_ev(ev, "console", "%s(0x%08x)" % (h["register"], h["mmio"]), "裸机MMIO串口寄存器", src_m, 12)
            elif cat == "protection":
                _add_ev(ev, "protection", "%s(0x%08x)" % (h["register"], h["mmio"]), h["desc"], src_m, 12)
            elif cat == "tamper":
                _add_ev(ev, "tamper", "%s(0x%08x)" % (h["register"], h["mmio"]), "裸机MMIO防拆寄存器", src_m, 8)
            elif cat == "rtc":
                _add_ev(ev, "time", "%s(0x%08x)" % (h["register"], h["mmio"]), "裸机MMIO RTC", src_m, 8)
            elif cat == "fieldbus":
                _add_ev(ev, "fieldbus", "%s(0x%08x)" % (h["register"], h["mmio"]), "裸机MMIO CAN", src_m, 8)
    info = {
        "path": str(p), "name": p.name, "size": size, "size_label": _fmt_size(size),
        "scanned": len(data), "truncated": size > len(data),
        "magic": magic, "markers": markers,
        "matches": matches, "hints": hints,
        "elf_arch": _elf_arch(data),
        "evidence": ev,
        "embedded_dtb": embedded_dtb,
        "mmio": mmio_scan,
    }
    return info


def _risk(severity, title, detail="", suggestion="", source="joint", rule="", evidence=None,
          path="", rid="", hardware="", firmware=""):
    return {
        "severity": severity, "title": title, "detail": detail, "suggestion": suggestion,
        "source": source, "rule": rule, "evidence": evidence or {}, "path": path, "id": rid,
        "hardware": hardware, "firmware": firmware,
    }


def _ev_values(evidence, key):
    return [str(x.get("value") or "") for x in (evidence or {}).get(key) or []]


def _ev_labels(evidence, key):
    return [str(x.get("label") or x.get("value") or "") for x in (evidence or {}).get(key) or []]


def _ev_sources(evidence, key):
    return [str(x.get("source") or "") for x in (evidence or {}).get(key) or []]


def _fit(fw_size, flash):
    cands = [c for c in flash if c.get("capacity_bytes")]
    if not cands or fw_size is None:
        return None
    def candidate(c):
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

    candidates = [candidate(c) for c in cands]
    # Prefer the smallest device that can contain the image. If none can,
    # retain the largest device so the overflow finding remains conservative.
    fitting = [row for row in candidates if row["fits"]]
    selected = min(fitting or candidates, key=lambda row: row["capacity_bytes"])
    result = dict(selected)
    result.update({
        "candidates": candidates[:8],
        "candidate_count": len(candidates),
        "ambiguous": len(candidates) > 1,
        "selection_confidence": "low" if len(candidates) > 1 else "high",
        "selection_reason": (
            "多个存储器候选，按可容纳固件的最小容量选择，需人工确认启动介质"
            if len(candidates) > 1 else "唯一容量候选"
        ),
    })
    return result


def _build_mapping(surface, evidence, risks, fit, mcu, flash, has_creds=False):
    """把「板上的物理接口」与「固件里找到的证据」逐条对应起来，方便判断攻击路径。"""
    rows = []

    def add(sev, hw, fw, conclusion, rule=""):
        if len(rows) >= MAX_MAPPING:
            return
        rows.append({"severity": sev, "hardware": hw, "firmware": fw,
                     "conclusion": conclusion, "rule": rule})

    services = set(_ev_values(evidence, "services"))
    weak = set(_ev_values(evidence, "weak"))
    consoles = _ev_values(evidence, "console")
    inits = _ev_values(evidence, "init_shell")
    protects = _ev_labels(evidence, "protection")
    updates = _ev_labels(evidence, "update")
    compat = _ev_values(evidence, "compatible")
    flags = surface.get("flags") or {}
    mcu_desc = "、".join("%s %s" % (c.get("designator") or "?", c.get("comment") or c.get("matched") or "?")
                         for c in (mcu or [])[:3])
    flash_desc = "、".join("%s %s %s" % (c.get("designator") or "?",
                                         c.get("comment") or c.get("matched") or "?",
                                         c.get("capacity_label") or "")
                           for c in (flash or [])[:3])
    if compat:
        add("info", "板上 MCU/SoC：%s" % (mcu_desc or "未识别"),
            "固件设备树/型号：%s" % "、".join(compat[:4]),
            "固件与板卡对应关系线索（compatible/model）", "map-compatible")

    for b in surface.get("debug") or []:
        bus = b.get("bus") or ""
        if bus not in ("UART", "SWD", "JTAG", "I2C", "SPI"):
            continue
        hw = "%s %s%s%s" % (
            bus, b.get("group") or "",
            "（外露：%s）" % "、".join(b.get("exposed_designators") or []) if b.get("exposed") else "（板内）",
            " · 网络 " + "、".join((b.get("nets") or [])[:4]) if b.get("nets") else "")
        if bus == "UART":
            bits = []
            if consoles:
                bits.append("串口控制台 " + "、".join(consoles[:3]))
            if inits:
                bits.append("免密/自动登录 " + "、".join(inits[:3]))
            fw = "；".join(bits) if bits else "未发现串口控制台/登录线索"
            if b.get("exposed") and (consoles or inits):
                add("high", hw, fw, "物理串口可能直接进入控制台/登录 shell", "map-uart-console")
            else:
                add("medium" if b.get("exposed") else "low", hw, fw,
                    "UART 调试口，可接串口观察启动日志/尝试进入控制台", "map-uart")
        elif bus in ("SWD", "JTAG"):
            bits = []
            if protects:
                bits.append("保护线索 " + "、".join(protects[:3]))
            else:
                bits.append("未发现读出保护/调试锁定线索")
            if any("凭据" in str(r.get("title") or "") for r in risks if r.get("source") == "fw"):
                bits.append("固件含硬编码凭据")
            fw = "；".join(bits)
            if b.get("exposed"):
                add("high" if not protects else "medium", hw, fw,
                    "调试口可读写内部 Flash/RAM，可绕过固件登录或提取密钥", "map-swd-jtag")
            else:
                add("low", hw, fw, "板内调试总线，需先接触芯片引脚", "map-swd-jtag")
        else:
            bits = []
            if flags.get("has_eeprom"):
                bits.append("板上存在 EEPROM")
            if services:
                bits.append("固件服务 " + "、".join(sorted(services)[:4]))
            add("medium" if b.get("exposed") else "low", hw, "；".join(bits) or "未发现对应固件线索",
                ("%s 总线外露，可挂接/监听外设" % bus) if b.get("exposed")
                else ("%s 总线（板内）" % bus), "map-bus")

    for b in surface.get("boot") or []:
        hw = "启动引脚 %s%s" % (
            b.get("net") or b.get("signal") or "?",
            "（外露：%s）" % "、".join(b.get("exposed_designators") or []) if b.get("exposed") else "")
        bits = []
        if updates:
            bits.append("固件升级/写入线索 " + "、".join(updates[:3]))
        if services & {"fastboot", "adb", "tftp"}:
            bits.append("下载服务 " + "、".join(sorted(services & {"fastboot", "adb", "tftp"})))
        if protects:
            bits.append("保护线索 " + "、".join(protects[:2]))
        add("high" if (b.get("exposed") and bits and not protects) else
            ("medium" if b.get("exposed") else "low"),
            hw, "；".join(bits) or "未发现下载/升级线索",
            "可改变启动模式（ROM/USB/UART 下载或外部启动）" if b.get("exposed") else "启动配置引脚",
            "map-boot")

    for s in surface.get("storage") or []:
        hw = "存储 %s %s %s%s" % (
            s.get("designator") or "?", s.get("model") or "",
            s.get("capacity_label") or "",
            "（总线外露：%s）" % "、".join(s.get("exposed_nets") or []) if s.get("exposed") else "")
        bits = []
        if fit:
            bits.append("固件 %s / 容量 %s（%s）" % (
                fit.get("firmware_label") or "?", fit.get("capacity_label") or "?",
                "可放入" if fit.get("fits") else "超出容量"))
        if protects:
            bits.append("保护线索 " + "、".join(protects[:3]))
        else:
            bits.append("未发现安全启动/签名校验线索")
        if s.get("exposed"):
            concl = ("可离线读取/改写 Flash，固件有保护线索但需验证是否可绕过" if protects
                     else "可离线读取/改写 Flash，绕过启动校验或植入后门")
            sev = "medium" if protects else "high"
        else:
            concl, sev = "板载存储", "info"
        add(sev, hw, "；".join(bits), concl, "map-storage")

    for it in surface.get("interfaces") or []:
        typ = it.get("type") or ""
        hw = "%s %s %s" % (it.get("designator") or "?", it.get("label") or typ, it.get("model") or "")
        if typ in ("ethernet", "wifi_bt", "cellular"):
            net_svcs = sorted(services & {
                "httpd", "lighttpd", "uhttpd", "boa", "nginx", "dnsmasq", "snmpd", "upnpd",
                "miniupnpd", "mosquitto", "avahi", "dropbear", "sshd", "telnetd", "ftpd",
            })
            fw = "网络服务 " + "、".join(net_svcs[:6]) if net_svcs else "未发现网络服务线索"
            weak_net = bool(set(net_svcs) & {"telnetd", "ftpd"}) or bool(weak & {"telnetd", "ro.secure=0", "ro.debuggable=1"})
            add("high" if weak_net else "medium", hw, fw,
                "网络可达的攻击面：可对固件网络服务做端口/认证/命令注入测试", "map-network")
        elif typ == "debug_bridge":
            fw = "串口控制台 " + "、".join(consoles[:3]) if consoles else "未发现串口控制台线索"
            add("medium", hw, fw, "USB 转串口桥通常连接调试 UART，可被主机直接访问", "map-debug-bridge")
        elif typ == "secure":
            fw = "固件含硬编码凭据/私钥" if has_creds else "未发现明文凭据线索"
            add("high" if has_creds else "info", hw, fw,
                "有安全芯片但固件仍含明文凭据时，凭据可被离线提取复用" if has_creds else "安全芯片/安全单元",
                "map-secure")
        elif typ == "eeprom":
            add("low", hw, "固件可能读写 EEPROM 配置/凭据", "外露/可接触的 EEPROM 可被替换或嗅探", "map-eeprom")
        elif typ in ("can", "rs485"):
            fw = "固件含 CAN/串口服务线索" if services else "未发现对应协议服务线索"
            add("medium" if typ == "can" else "low", hw, fw,
                "工业总线攻击面：可注入/重放报文或伪造外设", "map-industrial")
        elif typ == "watchdog":
            continue  # 看门狗对应关系由 threats.mapping 的 map-watchdog 统一给出
        elif typ == "supervisor":
            add("info", hw, "未发现 WDI/WDO 网络时仅作复位监控",
                "复位监控芯片（不一定带看门狗，需结合 WDI/WDO 引脚确认）", "map-supervisor")
        elif typ == "rfid":
            rfid_vals = _ev_values(evidence, "rfid")
            fw = "固件 RFID/NFC 线索 " + "、".join(rfid_vals[:4]) if rfid_vals else "未发现 RFID 协议线索"
            add("medium" if rfid_vals else "low", hw, fw,
                "RFID/NFC 攻击面：可读 UID、嗅探/重放、克隆卡片或爆破 MIFARE 密钥", "map-rfid")
        elif typ == "gnss":
            gnss_vals = _ev_values(evidence, "gnss")
            fw = "固件 GNSS 线索 " + "、".join(gnss_vals[:4]) if gnss_vals else "未发现 NMEA/UBX 线索"
            add("medium" if gnss_vals else "low", hw, fw,
                "GNSS 攻击面：可串口注入/伪造 NMEA/UBX，欺骗位置或时间", "map-gnss")
        elif typ == "sensor":
            sensor_vals = _ev_values(evidence, "sensor")
            fw = "固件传感器线索 " + "、".join(sensor_vals[:4]) if sensor_vals else "未发现传感器访问线索"
            add("medium" if sensor_vals else "low", hw, fw,
                "传感器攻击面：可嗅探/伪造 I2C/SPI 读数，绕过环境/姿态/防拆检测", "map-sensor")
        elif typ == "actuator":
            act_vals = _ev_values(evidence, "actuator")
            fw = "固件执行器线索 " + "、".join(act_vals[:4]) if act_vals else "未发现继电器/电机控制线索"
            add("high" if act_vals else "medium", hw, fw,
                "执行器攻击面：可强制继电器/电机动作或阻塞反馈，影响安全功能", "map-actuator")
        elif typ == "pmic":
            pmic_vals = _ev_values(evidence, "pmic")
            fw = "固件电源/欠压线索 " + "、".join(pmic_vals[:4]) if pmic_vals else "未发现 PMIC/欠压线索"
            add("medium", hw, fw,
                "PMIC/电源攻击面：可评估电压毛刺/欠压故障注入绕过启动或认证校验", "map-pmic")
        else:
            add("info", hw, "", "板载外围器件", "map-interface")
    return rows


def _build_next_steps(surface, evidence, rootfs_info, arch_match):
    steps = []
    flags = surface.get("flags") or {}
    debug_items = surface.get("debug") or []
    consoles = _ev_values(evidence, "console")
    services = sorted(set(_ev_values(evidence, "services")))

    def add(text):
        if text and text not in steps and len(steps) < 8:
            steps.append(text)

    uart = [b for b in debug_items if b.get("bus") == "UART" and b.get("exposed")]
    if uart:
        nets = "、".join((uart[0].get("nets") or [])[:4])
        add("连接外露 UART（%s）：用 3.3V USB-TTL 观察启动日志，确认是否进入登录 shell 或 U-Boot 控制台%s。" % (
            nets or "TX/RX/GND", "（固件线索：%s）" % "、".join(consoles[:2]) if consoles else ""))
    if any(b.get("bus") in ("SWD", "JTAG") and b.get("exposed") for b in debug_items):
        add("连接外露 SWD/JTAG：用 OpenOCD/J-Link 读取 Flash/RAM，核对读出保护（RDP/CRP）是否真正生效。")
    boot = [b for b in surface.get("boot") or [] if b.get("exposed")]
    if boot:
        add("尝试改变启动引脚 %s 电平（配合复位），观察是否进入 ROM/USB/UART 下载或外部启动模式。" %
            "、".join((b.get("net") or "") for b in boot[:3]))
    storage = [s for s in surface.get("storage") or [] if s.get("exposed")]
    if storage:
        add("用 flashrom/编程器离线读取 %s，与现有固件对比并测试改写后能否通过启动校验。" %
            "、".join((s.get("designator") or "Flash") for s in storage[:2]))
    if flags.get("has_network"):
        net_svcs = sorted(set(services) & {
            "httpd", "lighttpd", "uhttpd", "boa", "nginx", "dnsmasq", "snmpd", "upnpd",
            "miniupnpd", "mosquitto", "avahi", "dropbear", "sshd", "telnetd", "ftpd",
        })
        add("对板载网络接口做端口扫描，重点测试固件中的网络服务%s。" % (
            "（%s）" % "、".join(net_svcs[:5]) if net_svcs else ""))
    if flags.get("has_usb"):
        add("检查 USB 接口在启动/复位时的枚举行为，确认是否存在 ADB/Fastboot/DFU/大容量存储等下载或调试模式。")
    if flags.get("has_can"):
        add("用 CAN 分析仪监听/重放报文，检查固件 CAN 服务是否存在认证或过滤。")
    if rootfs_info:
        add("在解包目录里优先审计启动脚本、Web/CGI 与网络守护进程，重点检查 system()/popen()/strcpy 等危险调用，并用 qemu-user 模拟验证。")
    if arch_match is False:
        add("固件架构与板上 MCU/SoC 不一致：先确认固件与板卡是否匹配，或从镜像中解包出对应子固件再分析。")
    return steps[:8]


def _analyze_rootfs(root):
    try:
        res = fwhealth.analyze_rootfs(root, reveal=False)
    except Exception as e:
        return None, "解包目录体检失败：%s" % e
    findings = list(res.get("findings") or [])
    titles = [str(f.get("title") or "") for f in findings]
    accounts = res.get("accounts") or {}
    arch_counts = {}
    for e in res.get("elfs") or []:
        a = str(e.get("arch") or "").strip()
        if a:
            arch_counts[a] = arch_counts.get(a, 0) + 1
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
        "elf_archs": sorted(arch_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6],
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
        "exposed": bool(b.get("exposed")),
    } for b in (dbg.get("buses") or [])]
    surface = _build_surface(model, dbg)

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
        if fit and fit.get("ambiguous"):
            notes.append("板上存在多个带容量的存储器候选；固件容量匹配仅按可容纳它的最小候选估算，需确认实际启动介质。")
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

    fw_ev = (fw_info or {}).get("evidence") or {}
    dtb_list = []
    if fw_info and fw_info.get("embedded_dtb"):
        dtb_list.append(fw_info["embedded_dtb"])
    root_ev = _rootfs_evidence(root_path, rootfs_info, dtb_list) if root_path else {}
    pinpointed = _pinpoint_rootfs_targets(Path(root_path)) if root_path else {"init_cmds": [], "elf_targets": [], "ai_models": []}
    dtb_pairs = _pair_dtb_with_board(dtb_list, model, dbg)
    evidence = _merge_evidence(fw_ev, root_ev, fw_info, rootfs_info, mcu)
    arch_info = evidence.get("arch") or {}
    if arch_info.get("match") is True:
        notes.append("固件架构（%s）与板上 MCU/SoC（%s）一致。" % (
            arch_info.get("firmware") or arch_info.get("rootfs") or "?",
            "、".join(b.get("label") or "" for b in arch_info.get("board") or []) or "?"))
    elif arch_info.get("match") is False:
        notes.append("固件架构（%s）与板上 MCU/SoC（%s）不一致，请确认固件与板卡是否匹配。" % (
            arch_info.get("firmware") or arch_info.get("rootfs") or "?",
            "、".join(b.get("label") or "" for b in arch_info.get("board") or []) or "?"))
    compat_matches = (evidence.get("pairing") or {}).get("compatible_matches") or []
    if compat_matches:
        notes.append("固件设备树/型号字符串与板上芯片家族匹配：" + "、".join(
            "%s ↔ %s %s" % (m["compatible"], m["designator"], m["family"])
            for m in compat_matches[:4]))
    exposed_debug = [b for b in surface.get("debug") or []
                     if b.get("exposed") and b.get("bus") in ("SWD", "JTAG", "UART")]
    if exposed_debug:
        notes.append("板上调试接口外露：" + "、".join(
            "%s(%s)" % (b["bus"], "、".join(b.get("exposed_designators") or []) or "连接器/测试点")
            for b in exposed_debug[:4]) + "。")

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
        elif (fw_info.get("mmio") or {}).get("vector_table"):
            vt = fw_info["mmio"]["vector_table"]
            suggested = {
                "proc": "ARM:ARMv7-M",
                "base": vt.get("inferred_base") or "0x08000000",
                "entry": vt.get("reset_handler") or "",
                "firmware": fw_path,
                "loadable": True,
                "note": "从 Cortex-M 向量表自动推断基址 %s 与复位入口 %s（初始 SP %s）" % (
                    vt.get("inferred_base"), vt.get("reset_handler"), vt.get("initial_sp")),
            }
        else:
            suggested = {"proc": "", "base": "", "entry": "", "firmware": fw_path, "loadable": False,
                         "note": "板图未识别到 MCU 型号；请参考固件线索手动选择架构与基址"}
    elif suggested and fw_info and (fw_info.get("mmio") or {}).get("vector_table"):
        vt = fw_info["mmio"]["vector_table"]
        if not suggested.get("entry") and vt.get("reset_handler"):
            suggested["entry"] = vt["reset_handler"]
        if not suggested.get("base") and vt.get("inferred_base"):
            suggested["base"] = vt["inferred_base"]
        suggested["loadable"] = True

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
    privkey = any("私钥" in str(f.get("title") or "")
                  for f in (rootfs_info or {}).get("findings") or [])
    weak_remote = has_telnet or has_sh or has_empty_pw
    auth_ev = evidence.get("auth") or []
    threats = hwthreat.analyze_threats(
        model, debug=dbg, surface=surface, evidence=evidence,
        fw_info=fw_info, rootfs_info=rootfs_info, has_creds=has_creds or privkey)
    wd = threats.get("watchdog") or {}

    flags = surface.get("flags") or {}
    debug_items = surface.get("debug") or []
    services = set(_ev_values(evidence, "services"))
    weak_ev = set(_ev_values(evidence, "weak"))
    consoles = _ev_values(evidence, "console")
    inits = _ev_values(evidence, "init_shell")
    protects = _ev_labels(evidence, "protection")
    updates = _ev_labels(evidence, "update")
    has_protect = bool(protects)
    has_console = bool(consoles)
    has_init_shell = bool(inits)
    has_update = bool(updates) or bool(services & {"swupdate", "rauc", "mender", "sysupgrade",
                                                   "mtd", "flashcp", "fw_setenv"})
    has_telnet_any = has_telnet or ("telnetd" in services) or ("telnetd" in weak_ev)
    has_sh_any = has_sh or has_init_shell or ("-l /bin/sh" in weak_ev)
    weak_remote_any = has_telnet_any or has_sh_any or has_empty_pw
    uart_items = [x for x in debug_items if x.get("bus") == "UART"]
    uart_exposed = any(x.get("exposed") for x in uart_items)
    swd_jtag_items = [x for x in debug_items if x.get("bus") in ("SWD", "JTAG")]
    swd_jtag_exposed = any(x.get("exposed") for x in swd_jtag_items)
    i2c_exposed = any(x.get("bus") == "I2C" and x.get("exposed") for x in debug_items)
    spi_exposed = any(x.get("bus") == "SPI" and x.get("exposed") for x in debug_items)
    boot_exposed = [b for b in surface.get("boot") or [] if b.get("exposed")]
    storage_exposed = [s for s in surface.get("storage") or [] if s.get("exposed")]
    flash_exposed = bool(storage_exposed) or "flash-exposed" in audit_rules
    net_ifaces = [i for i in surface.get("interfaces") or []
                  if i.get("type") in ("ethernet", "wifi_bt", "cellular")]
    has_network = bool(flags.get("has_network")) or bool(net_ifaces)
    usb_services = services & {"adb", "fastboot", "usb_modeswitch"}
    net_services = services & {
        "httpd", "lighttpd", "uhttpd", "boa", "nginx", "dnsmasq", "snmpd", "upnpd",
        "miniupnpd", "mosquitto", "avahi", "dropbear", "sshd", "telnetd", "ftpd",
    }
    arch_info = evidence.get("arch") or {}
    flash_desc = "、".join("%s %s" % (s.get("designator") or "?", s.get("model") or "")
                           for s in surface.get("storage") or []) or "Flash"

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
        if consoles:
            weak_bits.append("串口控制台 %s" % "、".join(consoles[:3]))
        if inits:
            weak_bits.append("免密/自动登录 %s" % "、".join(inits[:3]))
        sev = "high" if (("SWD" in debug_buses or "JTAG" in debug_buses) or has_telnet or has_sh) else "medium"
        risks.append(_risk(
            sev, "板上调试/串口（%s）与固件弱登录叠加" % "/".join(debug_buses),
            "板上发现 %s 调试总线；固件体检发现：%s。接触设备即可读取/控制固件，而固件侧又存在无需口令或明文登录的入口。"
            % ("/".join(debug_buses), "、".join(weak_bits)),
            "量产固件关闭 telnetd / 免密 shell 并设置口令；硬件侧禁用或保护调试口（选项字节/熔丝/仅保留受控工装）。",
            "joint", "joint-debug-weak-login",
            hardware="、".join(debug_buses), firmware="、".join(weak_bits)))
    # 2) 硬编码凭据 + 调试/串口暴露
    if has_creds and debug_buses and rootfs_info:
        risks.append(_risk(
            "medium", "固件含硬编码凭据，且板上调试/串口暴露",
            "固件体检发现 %d 处疑似硬编码凭据（默认打码）；板上存在 %s 调试/串口，接触设备即可提取固件并复用凭据。"
            % (rootfs_info.get("credentials") or 0, "/".join(debug_buses)),
            "移除固件中的硬编码凭据（改为每设备唯一密钥或安全存储），并限制调试口访问。",
            "joint", "joint-creds-debug", hardware="、".join(debug_buses),
            firmware="硬编码凭据 ×%d" % (rootfs_info.get("credentials") or 0)))
    # 3) 固件大小超过 Flash 容量
    if fit and not fit["fits"]:
        risks.append(_risk(
            "high", "固件大小超过板上 Flash 容量",
            "固件 %s 大于 %s %s 的 %s（超出 %s）。可能不是该板固件、经过压缩/加密，或实际使用外部存储/更大容量 Flash。"
            % (fit["firmware_label"], fit["designator"], fit["model"], fit["capacity_label"],
               fit["spare_label"]),
            "核对固件与板卡是否匹配；若为压缩/加密镜像，先解包或解密后再比较大小。",
            "joint", "joint-fw-too-big", hardware=flash_desc,
            firmware="固件 %s / 容量 %s" % (fit["firmware_label"], fit["capacity_label"])))
    # 4) Flash 总线暴露 + 固件
    if flash_exposed and fw_info:
        extra = ""
        if fit:
            extra = "；板上 Flash 容量 %s，固件 %s" % (fit["capacity_label"], fit["firmware_label"])
        prot_txt = ("固件发现保护线索：%s" % "、".join(protects[:4])) if has_protect else \
            "固件扫描窗口/解包目录未发现安全启动、签名校验或读出保护线索（仍需实测确认）"
        risks.append(_risk(
            "medium" if has_protect else "high",
            "外部 Flash 总线暴露，固件可被离线读取/篡改",
            "原理图/焊盘分析发现 Flash 总线引出到连接器或测试点%s。攻击者可离线读取或改写固件；%s。"
            % (extra, prot_txt),
            "对 Flash 总线加保护/灌封，固件启用安全启动与镜像签名/加密。",
            "joint", "joint-flash-exposed", hardware=flash_desc, firmware=prot_txt))
    # 5) UART 外露 + 固件串口控制台
    if uart_exposed and has_console:
        uart = next((x for x in uart_items if x.get("exposed")), uart_items[0])
        hw = "UART %s（%s）" % (
            "、".join(uart.get("exposed_designators") or []) or "连接器/测试点",
            "、".join((uart.get("nets") or [])[:4]) or "TX/RX")
        risks.append(_risk(
            "high", "外露 UART 与固件串口控制台叠加",
            "板上 UART 调试口外露（%s）；固件侧发现串口控制台线索：%s（来源：%s）。连接串口即可观察启动过程，可能直接进入登录 shell 或引导程序。"
            % (hw, "、".join(consoles[:3]),
               "、".join(_ev_sources(evidence, "console")[:2]) or "固件/解包目录"),
            "量产固件关闭串口控制台/自动登录；硬件侧移除或隔离 UART 测试点/排针。",
            "joint", "joint-uart-console", hardware=hw,
            firmware="、".join(consoles[:3])))
    # 6) 网络接口 + 固件网络服务
    if has_network and (weak_remote_any or net_services):
        iface_txt = "、".join("%s %s（%s）" % (i.get("designator") or "?", i.get("label") or i.get("type"),
                                             i.get("model") or "")
                              for i in net_ifaces[:4]) or "MCU 集成无线"
        svc_txt = "、".join(sorted(net_services)[:8]) or "（弱登录线索）"
        sev = "high" if weak_remote_any else "medium"
        risks.append(_risk(
            sev, "板载网络接口与固件网络服务叠加",
            "板上存在网络接口：%s；固件侧发现网络服务/弱登录线索：%s。网络可达时可直接对固件服务做认证绕过、命令注入或拒绝服务测试。"
            % (iface_txt, svc_txt + ("；telnetd/免密 shell/空口令" if weak_remote_any else "")),
            "关闭不必要的网络服务（尤其 telnetd/ftpd），对管理接口做认证与输入校验；网络侧加防火墙/隔离。",
            "joint", "joint-network-services", hardware=iface_txt, firmware=svc_txt))
    # 7) USB 接口 + 固件下载/调试服务
    if flags.get("has_usb") and (usb_services or (flags.get("has_debug_bridge") and has_console)):
        usb_txt = "、".join(x.get("designator") or "USB"
                            for x in surface.get("usb_connectors") or []) or "USB/调试桥"
        fw_bits = []
        if usb_services:
            fw_bits.append("固件下载/调试服务 " + "、".join(sorted(usb_services)))
        if flags.get("has_debug_bridge") and has_console:
            fw_bits.append("USB 转串口桥 + 串口控制台 " + "、".join(consoles[:2]))
        risks.append(_risk(
            "high" if usb_services else "medium",
            "USB 接口与固件下载/调试服务叠加",
            "板上存在 USB/调试桥接口（%s）；%s。可通过 USB 直接进入下载/调试模式或访问串口控制台。"
            % (usb_txt, "；".join(fw_bits)),
            "量产固件关闭 ADB/Fastboot/DFU 等调试下载接口，禁用 USB 转串口控制台或做鉴权。",
            "joint", "joint-usb-debug", hardware=usb_txt, firmware="；".join(fw_bits)))
    # 8) 安全芯片存在但固件仍含明文凭据/私钥
    if flags.get("has_secure_element") and (has_creds or privkey):
        sec_txt = "、".join("%s %s" % (i.get("designator") or "?", i.get("model") or "")
                            for i in surface.get("interfaces") or [] if i.get("type") == "secure")
        risks.append(_risk(
            "high" if privkey else "medium",
            "板上有安全芯片，但固件仍含硬编码凭据/私钥",
            "板上检测到安全芯片（%s），但固件体检发现%s。凭据/私钥可能直接存在于未受保护的 Flash/固件中，可被离线提取。"
            % (sec_txt or "安全芯片", "内嵌私钥" if privkey else "硬编码凭据"),
            "将密钥/凭据迁移到安全芯片或每设备唯一密钥，移除固件中的明文凭据。",
            "joint", "joint-secure-element-plaintext", hardware=sec_txt or "安全芯片",
            firmware="私钥" if privkey else "硬编码凭据"))
    # 9) 启动模式引脚外露 + 固件下载/升级线索
    if boot_exposed and (has_update or bool(services & {"fastboot", "adb", "tftp"})):
        boot_txt = "、".join((b.get("net") or "") for b in boot_exposed[:4])
        fw_txt = "、".join(updates[:4]) or "、".join(sorted(services & {"fastboot", "adb", "tftp"}))
        risks.append(_risk(
            "high", "启动模式引脚外露，固件存在下载/升级入口",
            "启动引脚 %s 引出到连接器/测试点；固件侧发现下载/升级线索：%s。可尝试改变启动模式进入 ROM/USB/UART 下载或外部启动。"
            % (boot_txt, fw_txt),
            "量产时隔离/移除启动模式跳线，启用读出保护与安全启动，并关闭未签名的下载/升级入口。",
            "joint", "joint-boot-download", hardware=boot_txt, firmware=fw_txt))
    # 10) 固件架构与板上 MCU/SoC 不一致
    if arch_info.get("match") is False:
        board_txt = "、".join("%s %s" % (b.get("designator") or "?", b.get("label") or "")
                              for b in arch_info.get("board") or [])
        fw_txt = (arch_info.get("firmware") or arch_info.get("rootfs")
                  or arch_info.get("firmware_canon") or "?")
        risks.append(_risk(
            "high" if arch_info.get("firmware") else "medium",
            "固件架构与板上 MCU/SoC 不一致",
            "板上 MCU/SoC 架构：%s；固件/解包 ELF 架构：%s。可能固件与板卡不匹配，或需要先解包/提取对应子镜像。"
            % (board_txt or "?", fw_txt),
            "核对固件与板卡型号是否匹配；若为容器镜像，先解包出对应架构的子固件再分析。",
            "joint", "joint-arch-mismatch", hardware=board_txt, firmware=fw_txt))
    # 11) 固件升级/写入入口存在但未发现签名校验线索
    if has_update and not has_protect and (has_network or flags.get("has_usb")
                                           or swd_jtag_exposed or uart_exposed):
        risks.append(_risk(
            "medium", "固件存在升级/写入入口，未发现签名校验线索",
            "固件中发现升级/写入线索：%s；扫描窗口与解包目录中未发现安全启动、签名校验或 dm-verity 线索（静态推断，需验证）。"
            % "、".join(updates[:4]),
            "确认固件更新包是否做签名校验与防回滚；升级入口仅对已认证会话开放。",
            "joint", "joint-unsigned-update", firmware="、".join(updates[:4])))
    # 12) 外露 I2C/SPI + EEPROM + 硬编码凭据
    if (i2c_exposed or spi_exposed) and flags.get("has_eeprom") and has_creds:
        risks.append(_risk(
            "medium", "外露 I2C/SPI 总线连接 EEPROM，固件含硬编码凭据",
            "板上 I2C/SPI 总线引出到连接器/测试点，并存在 EEPROM；固件体检发现 %d 处疑似硬编码凭据。可尝试挂接/替换 EEPROM 或嗅探总线。"
            % (rootfs_info.get("credentials") or 0),
            "对总线做隔离/灌封，配置数据做完整性校验或加密存储，移除硬编码凭据。",
            "joint", "joint-bus-eeprom-creds", hardware="I2C/SPI + EEPROM",
            firmware="硬编码凭据 ×%d" % (rootfs_info.get("credentials") or 0)))
    # 13) 看门狗：硬件 + 固件喂狗线索 + 调试/固件访问
    wd_state = wd.get("state") or "none"
    wd_hw = bool(wd.get("present"))
    wd_fw = bool(wd.get("fw_present"))
    if wd_state == "hw+fw" and (exposed_debug or flash_exposed or boot_exposed or swd_jtag_exposed):
        sev = "high" if (wd.get("exposed") or swd_jtag_exposed or uart_exposed) else "medium"
        risks.append(_risk(
            sev, "看门狗硬件与固件喂狗线索可被逆向/外部喂狗绕过",
            "板上看门狗：%s；固件侧：%s。可尝试在固件副本中 patch 初始化/喂狗逻辑，"
            "或通过外露 WDI/WDO 外部喂狗/断开复位，使 CPU 在暂停、转储或篡改时不被复位%s。"
            % (wd.get("hardware_summary") or "?", wd.get("firmware_summary") or "?",
               "；结合复位/看门狗超时还可能清除认证失败计数" if auth_ev else ""),
            "启用读出保护/关闭调试口并保护 WDI/WDO 走线；关键防拆/防爆破逻辑不要只依赖看门狗，"
            "喂狗路径做完整性校验，必要时使用窗口看门狗/独立时钟。",
            "joint", "joint-watchdog-bypass",
            hardware=wd.get("hardware_summary") or "看门狗",
            firmware=wd.get("firmware_summary") or "喂狗线索"))
    if wd.get("exposed"):
        risks.append(_risk(
            "high" if wd.get("reset_link") else "medium",
            "看门狗 WDI/WDO/复位网络外露",
            "看门狗相关网络 %s 引出到连接器/测试点。可外部驱动 WDI 保持目标存活、固定 WDI 触发复位循环，"
            "或通过 WDO/复位网络注入复位/故障。" % ("、".join(wd.get("exposed_nets") or []) or "WDI/WDO"),
            "量产时移除/隔离看门狗测试点与排针，WDI/WDO 走线尽量内层并加保护。",
            "joint", "joint-watchdog-exposed",
            hardware="外露网络 " + ("、".join(wd.get("exposed_nets") or []) or "WDI/WDO"),
            firmware=wd.get("firmware_summary") or ""))
    if wd_hw and not wd_fw and (fw_info or rootfs_info):
        risks.append(_risk(
            "medium", "板上有看门狗硬件，但固件未发现喂狗线索",
            "板上发现看门狗/监控硬件（%s），但固件扫描窗口与解包目录中未出现看门狗字符串/配置。"
            "可能是隐藏喂狗（GPIO 翻转/定时器中断）、看门狗被固定电平禁用，或安全/功能设计缺失。"
            % (wd.get("hardware_summary") or "看门狗"),
            "用示波器测 WDI 波形确认是否周期性喂狗；在固件中搜索定时器 ISR/GPIO 输出定位隐藏喂狗；"
            "若确实未启用，确认看门狗是否为安全要求。",
            "joint", "joint-watchdog-hw-no-fw",
            hardware=wd.get("hardware_summary") or "看门狗",
            firmware=wd.get("firmware_summary") or "未发现线索"))
    if (not wd_hw) and wd_fw and (exposed_debug or swd_jtag_exposed):
        risks.append(_risk(
            "medium", "无外部看门狗，固件内部/软件看门狗可被 patch 绕过",
            "板上未发现外部看门狗，但固件出现看门狗线索（%s）；同时调试/串口外露。"
            "可尝试 patch 内部 WDT 初始化/喂狗，避免调试暂停时被复位。"
            % (wd.get("firmware_summary") or "看门狗线索"),
            "若内部看门狗用于防调试/防篡改，应结合读出保护与调试口锁定；不要仅依赖软件看门狗。",
            "joint", "joint-watchdog-fw-only",
            hardware="无外部看门狗；调试口外露",
            firmware=wd.get("firmware_summary") or ""))
    if (auth_ev or weak_remote_any) and (wd_hw or boot_exposed or swd_jtag_exposed or uart_exposed):
        risks.append(_risk(
            "medium", "认证重试限制可能被复位/看门狗超时清除",
            "固件存在认证/锁定线索（%s）%s；板上存在看门狗/复位/调试入口。"
            "若失败计数只保存在 RAM，复位或看门狗超时可能将其清零，从而允许自动复位+重试爆破。"
            % ("、".join(str(x.get("value") or "") for x in auth_ev[:4]) or "弱登录/空口令",
               "（看门狗：%s）" % (wd.get("hardware_summary") or "") if wd_hw else ""),
            "失败计数持久化到防篡改存储并做完整性保护；复位后保留锁定状态；限制复位/看门狗超时带来的重试窗口。",
            "joint", "joint-auth-reset",
            hardware=wd.get("hardware_summary") if wd_hw else "复位/启动/调试入口",
            firmware="、".join(str(x.get("value") or "") for x in auth_ev[:4]) or "弱登录/空口令"))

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
    notes.append("接口/固件线索均为静态推断：固件里出现某字符串不代表服务已启用，需结合启动脚本或实测确认。")
    mapping = _build_mapping(surface, evidence, risks, fit, mcu, flash,
                             has_creds=has_creds or privkey)
    for row in threats.get("mapping") or []:
        if len(mapping) >= MAX_MAPPING:
            break
        mapping.append(row)
    next_steps = _build_next_steps(surface, evidence, rootfs_info, arch_info.get("match"))
    for s in threats.get("next_steps") or []:
        if s and s not in next_steps and len(next_steps) < 10:
            next_steps.append(s)
    next_steps = next_steps[:10]
    notes.extend(threats.get("notes") or [])

    return {
        "board": {"mcu": mcu, "flash": flash, "buses": buses},
        "surface": surface,
        "evidence": evidence,
        "dtb": dtb_list[:4],
        "dtb_board_pairs": dtb_pairs,
        "elf_targets": pinpointed.get("elf_targets") or [],
        "ai_models": pinpointed.get("ai_models") or [],
        "init_cmds": pinpointed.get("init_cmds") or [],
        "mmio": (fw_info or {}).get("mmio"),
        "threats": threats,
        "mapping": mapping,
        "next_steps": next_steps,
        "firmware": fw_info,
        "rootfs": rootfs_info,
        "rootfs_scan": (root_ev or {}).get("_scan") or {},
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
        if sug.get("entry"):
            lines.append("- 复位入口：`%s`" % sug["entry"])
        if sug.get("debug"):
            lines.append("- 调试接口：%s" % sug["debug"])
        if sug.get("qemu"):
            lines.append("- qemu-user：`qemu-%s`" % sug["qemu"])
        if sug.get("note"):
            lines.append("- 说明：%s" % sug["note"])
    else:
        lines.append("- 未识别到 MCU 档案，无法给出载入参数")
    lines.append("")

    mmio = res.get("mmio") or {}
    if mmio.get("hits"):
        lines += ["## 裸机固件 MMIO 外设寄存器定位（%s）" % (mmio.get("family") or "MCU"), ""]
        if mmio.get("vector_table"):
            vt = mmio["vector_table"]
            lines.append("- 向量表：初始 SP `%s` · Reset_Handler `%s`" % (vt.get("initial_sp"), vt.get("reset_handler")))
        for h in mmio["hits"][:16]:
            lines.append("- `0x%08x` → `%s` (`0x%08x`, %s)：%s" % (
                h["ea"], h["register"], h["mmio"], h["peripheral"], h["desc"]))
        lines.append("")

    dtb_pairs = res.get("dtb_board_pairs") or []
    if dtb_pairs:
        lines += ["## 设备树（DTB）↔ 板图器件对应", ""]
        for dp in dtb_pairs:
            lines.append("- **%s**：板图 `%s` ↔ DTB `%s`" % (dp["kind"], dp["board"], dp["dtb"]))
        lines.append("")

    elf_targets = res.get("elf_targets") or []
    if elf_targets:
        lines += ["## 根文件系统关键硬件交互 ELF 目标", ""]
        for et in elf_targets[:12]:
            st_tag = " [启动链自启]" if et.get("started_by_init") else ""
            lines.append("- `%s`（%s, %s）%s：%s（线索：%s）" % (
                et["rel"], et.get("arch") or "?", et.get("size_label") or "",
                st_tag, "、".join(et.get("roles") or []) or "自启守护进程",
                "、".join(et.get("clues") or []) or "init"))
        lines.append("")

    ai_models = res.get("ai_models") or []
    if ai_models:
        lines += ["## 固件内置端侧 AI 模型", ""]
        for am in ai_models:
            lines.append("- `%s`（%s, %s）" % (am["rel"], am["format"].upper(), am["size_label"]))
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

    surface = res.get("surface") or {}
    sflags = surface.get("flags") or {}
    lines += ["## 硬件攻击面", ""]
    dbg_items = surface.get("debug") or []
    if dbg_items:
        lines.append("- 调试/外设总线：")
        for b in dbg_items[:16]:
            state = ("外露（%s）" % "、".join(b.get("exposed_designators") or [])) if b.get("exposed") else "板内"
            lines.append("  - %s %s · %s · %s%s" % (
                b.get("bus") or "?", b.get("group") or "", state,
                "、".join((b.get("nets") or [])[:4]) or "无网络",
                (" · 信号 " + "/".join(b.get("signals") or [])) if b.get("signals") else ""))
    else:
        lines.append("- 调试/外设总线：（未识别）")
    if surface.get("boot"):
        lines.append("- 启动配置引脚：" + "、".join(
            "%s%s" % (b.get("net") or "?", "（外露）" if b.get("exposed") else "")
            for b in surface["boot"][:8]))
    if surface.get("storage"):
        lines.append("- 存储：" + "、".join(
            "%s %s %s%s" % (s.get("designator") or "?", s.get("model") or "",
                            s.get("capacity_label") or "", "（总线外露）" if s.get("exposed") else "")
            for s in surface["storage"][:8]))
    if surface.get("interfaces"):
        lines.append("- 接口/功能器件：")
        for it in surface["interfaces"][:16]:
            lines.append("  - %s %s（%s）" % (
                it.get("designator") or "?", it.get("label") or it.get("type"), it.get("model") or ""))
    lines.append("- 连接器 %s 个 / 测试点 %s 个" % (surface.get("connectors", 0), surface.get("testpoints", 0)))
    flag_labels = [("has_ethernet", "以太网"), ("has_wifi", "Wi-Fi/蓝牙"), ("has_cellular", "蜂窝"),
                   ("has_usb", "USB"), ("has_can", "CAN"), ("has_rs485", "RS-485/232"),
                   ("has_secure_element", "安全芯片"), ("has_eeprom", "EEPROM"),
                   ("has_watchdog", "看门狗"), ("has_rfid", "NFC/RFID"), ("has_gnss", "GNSS"),
                   ("has_sensor", "传感器"), ("has_actuator", "执行器"), ("has_pmic", "PMIC"),
                   ("has_keypad", "键盘"), ("has_backup", "备份域"), ("has_otp", "OTP/熔丝")]
    on = [label for key, label in flag_labels if sflags.get(key)]
    if on:
        lines.append("- 物理能力：" + "、".join(on))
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

    ev = res.get("evidence") or {}
    lines += ["## 固件证据", ""]
    arch = ev.get("arch") or {}
    if arch.get("board") or arch.get("firmware") or arch.get("rootfs"):
        board_txt = "、".join("%s %s" % (b.get("designator") or "", b.get("label") or "")
                              for b in arch.get("board") or [])
        lines.append("- 架构：板上 %s；固件 %s；解包 ELF %s；一致性 %s" % (
            board_txt or "?", arch.get("firmware") or "未识别", arch.get("rootfs") or "未识别",
            {True: "一致", False: "不一致", None: "无法判断"}[arch.get("match")]))
    ev_labels = {"console": "串口控制台", "bootargs": "启动参数", "compatible": "设备树 compatible",
                 "model": "设备树 model", "services": "服务/组件线索", "weak": "弱配置线索",
                 "protection": "保护/校验线索", "update": "升级/写入线索", "init_shell": "免密/自动登录",
                 "watchdog": "看门狗线索", "auth": "认证/锁定线索", "tamper": "防拆/擦除线索",
                 "time": "时间/RTC 线索", "eeprom": "EEPROM 线索", "boot": "启动/下载线索",
                 "fieldbus": "工业总线线索", "rfid": "NFC/RFID 线索", "cellular": "蜂窝/AT 线索",
                 "gnss": "GNSS 线索", "sensor": "传感器线索", "actuator": "执行器线索",
                 "pmic": "电源/PMIC 线索", "backup": "备份域线索", "keypad": "键盘/按键线索"}
    any_ev = False
    for key, label in ev_labels.items():
        items = ev.get(key) or []
        if not items:
            continue
        any_ev = True
        vals = []
        for x in items[:8]:
            v = str(x.get("value") or "")
            src = str(x.get("source") or "")
            vals.append("%s（%s）" % (v, src) if src else v)
        lines.append("- %s：%s" % (label, "、".join(vals)))
    if not any_ev:
        lines.append("- 未提取到可用的固件线索")
    lines.append("")

    threats = res.get("threats") or {}
    wd = threats.get("watchdog") or {}
    hyps = threats.get("hypotheses") or []
    if wd or hyps:
        lines += ["## 硬件威胁假设（含看门狗）", ""]
        if wd:
            lines.append("- 看门狗状态：%s（置信度 %s）" % (
                wd.get("state_label") or wd.get("state") or "?", wd.get("confidence") or "?"))
            lines.append("- 硬件依据：%s" % (wd.get("hardware_summary") or "?"))
            lines.append("- 固件依据：%s" % (wd.get("firmware_summary") or "?"))
            if wd.get("wdi_pin"):
                lines.append("- WDI 引脚：%s" % (wd["wdi_pin"].get("label") or "?"))
            if wd.get("reset_link"):
                lines.append("- 复位关联：WDO/复位网络与 MCU 复位相连")
            if wd.get("exposed_nets"):
                lines.append("- 外露网络：%s" % "、".join(wd["exposed_nets"][:8]))
            if wd.get("timeout_hints"):
                lines.append("- 超时/心跳线索：%s" % "、".join(wd["timeout_hints"][:6]))
            lines.append("- 结论：%s" % (wd.get("conclusion") or ""))
            lines.append("")
        if hyps:
            lines += ["| 严重度 | 假设 | 技术 | 硬件依据 | 软件推断 |",
                      "| --- | --- | --- | --- | --- |"]
            for h in hyps[:24]:
                lines.append("| %s | %s | %s | %s | %s |" % (
                    {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}.get(
                        h.get("severity"), h.get("severity") or ""),
                    _md_cell(h.get("title")), _md_cell("、".join(h.get("techniques") or [])),
                    _md_cell(h.get("hardware")), _md_cell(h.get("software"))))
            lines.append("")
            for h in hyps:
                lines.append("### [%s] %s" % (
                    {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}.get(
                        h.get("severity"), h.get("severity") or ""),
                    h.get("title") or ""))
                lines.append("")
                lines.append("- 置信度：%s" % (h.get("confidence") or "?"))
                if h.get("pairing"):
                    lines.append("- 证据配对：%s" % {
                        "both": "硬件 + 固件", "hardware": "仅硬件",
                        "firmware": "仅固件", "none": "无"}.get(h["pairing"], h["pairing"]))
                if h.get("techniques"):
                    lines.append("- 技术：%s" % "、".join(h["techniques"]))
                if h.get("hardware"):
                    lines.append("- 硬件依据：%s" % h["hardware"])
                if h.get("software"):
                    lines.append("- 软件推断：%s" % h["software"])
                if h.get("prereq"):
                    lines.append("- 前提：%s" % h["prereq"])
                if h.get("steps"):
                    lines.append("- 验证/利用步骤：")
                    for i, st in enumerate(h["steps"][:6], 1):
                        lines.append("  %d. %s" % (i, st))
                if h.get("impact"):
                    lines.append("- 影响：%s" % h["impact"])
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
        if fit.get("ambiguous"):
            lines.append("- 候选：%s 个，当前按最小可容纳候选估算（%s）" % (
                fit.get("candidate_count", 0), fit.get("selection_reason") or "需人工确认"))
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

    mapping = res.get("mapping") or []
    lines += ["## 软硬对应", ""]
    if mapping:
        lines += ["| 严重度 | 硬件接口 | 固件证据 | 结论 |", "| --- | --- | --- | --- |"]
        for row in mapping[:MAX_MAPPING]:
            lines.append("| %s | %s | %s | %s |" % (
                {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}.get(
                    row.get("severity"), row.get("severity") or ""),
                _md_cell(row.get("hardware")), _md_cell(row.get("firmware")),
                _md_cell(row.get("conclusion"))))
    else:
        lines.append("- 未形成软硬对应条目")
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
        if r.get("hardware"):
            lines.append("- 硬件证据：%s" % r["hardware"])
        if r.get("firmware"):
            lines.append("- 固件证据：%s" % r["firmware"])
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

    steps = res.get("next_steps") or []
    if steps:
        lines += ["## 建议下一步", ""]
        for s in steps:
            lines.append("- " + str(s))
        lines.append("")

    if res.get("notes"):
        lines += ["## 说明", ""]
        for n in res["notes"]:
            lines.append("- " + str(n))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
