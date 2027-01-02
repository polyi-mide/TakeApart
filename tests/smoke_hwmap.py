"""End-to-end regression & zero-leak test for Device Tree (.dtb/.dts) & CMSIS-SVD (.svd) co-analysis."""

import gc
import os
import struct
import sys
import tempfile
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart import svd_dtb, static_engine, lifecycle


def _align4(b: bytes) -> bytes:
    rem = len(b) % 4
    return b + (b"\x00" * ((4 - rem) % 4))


def _build_fdt(tree: dict) -> bytes:
    """最小纯标准库 FDT (.dtb) 构造器，用于合成 64-bit / ranges / phandle / 子总线设备树测试样本。"""
    str_offsets: dict[str, int] = {}
    str_buf = bytearray()

    def _str_off(name: str) -> int:
        if name not in str_offsets:
            str_offsets[name] = len(str_buf)
            str_buf.extend(name.encode("utf-8") + b"\x00")
        return str_offsets[name]

    struct_buf = bytearray()

    def _emit_node(name: str, body: dict):
        struct_buf.extend(struct.pack(">I", 1))  # FDT_BEGIN_NODE
        struct_buf.extend(_align4(name.encode("utf-8") + b"\x00"))
        for k, v in body.items():
            if k.startswith("/"):
                continue
            if isinstance(v, bytes):
                raw = v
            elif isinstance(v, str):
                raw = v.encode("utf-8") + b"\x00"
            elif isinstance(v, list) and all(isinstance(x, str) for x in v):
                raw = b"".join(x.encode("utf-8") + b"\x00" for x in v)
            elif isinstance(v, list) and all(isinstance(x, int) for x in v):
                raw = b"".join(struct.pack(">I", x & 0xFFFFFFFF) for x in v)
            elif v is True:
                raw = b""
            else:
                raise TypeError(f"Unsupported prop {k}: {v!r}")
            struct_buf.extend(struct.pack(">III", 3, len(raw), _str_off(k)))  # FDT_PROP
            struct_buf.extend(_align4(raw))
        for k, v in body.items():
            if k.startswith("/"):
                _emit_node(k[1:], v)
        struct_buf.extend(struct.pack(">I", 2))  # FDT_END_NODE

    _emit_node("", tree)
    struct_buf.extend(struct.pack(">I", 9))  # FDT_END

    hdr_sz = 40
    mem_rsv = b"\x00" * 16
    off_mem_rsv = hdr_sz
    off_struct = off_mem_rsv + len(mem_rsv)
    off_strings = off_struct + len(struct_buf)
    totalsize = off_strings + len(str_buf)

    hdr = struct.pack(
        ">IIIIIIIIII",
        0xD00DFEED,
        totalsize,
        off_struct,
        off_strings,
        off_mem_rsv,
        17,  # version
        16,  # last_comp_version
        0,   # boot_cpuid_phys
        len(str_buf),
        len(struct_buf),
    )
    return hdr + mem_rsv + bytes(struct_buf) + bytes(str_buf)


def _sample_rk_fdt() -> bytes:
    return _build_fdt({
        "model": "Synthetic RK3588 Carrier Board",
        "compatible": ["vendor,rk3588-carrier", "rockchip,rk3588"],
        "#address-cells": [2],
        "#size-cells": [2],
        "/aliases": {
            "serial2": "/serial@feb50000",
            "i2c3": "/i2c@feab0000",
            "spi0": "/spi@feb20000",
        },
        "/__symbols__": {
            "uart2": "/serial@feb50000",
            "wdt": "/watchdog@feaf0000",
            "i2c3": "/i2c@feab0000",
            "sfc": "/spi@feb20000",
            "gpio0": "/pinctrl/gpio@fd8a0000",
        },
        "/chosen": {
            "bootargs": "earlycon=uart8250,mmio32,0xfeb50000 console=ttyFIQ0",
            "stdout-path": "serial2:1500000n8",
        },
        "/cpus": {
            "#address-cells": [1],
            "#size-cells": [0],
        },
        "/memory@0": {
            "device_type": "memory",
            "reg": [0x0, 0x00200000, 0x1, 0x00000000],
        },
        "/pinctrl": {
            "compatible": "rockchip,rk3588-pinctrl",
            "#address-cells": [2],
            "#size-cells": [2],
            "ranges": True,
            "/gpio@fd8a0000": {
                "compatible": "rockchip,gpio-bank",
                "reg": [0x0, 0xFD8A0000, 0x0, 0x100],
                "phandle": [0x10],
            },
            "/uart2": {
                "/uart2m0-xfer": {
                    "phandle": [0x21],
                    "rockchip,pins": [0, 13, 10, 0x99, 0, 14, 10, 0x99],  # GPIO0_B5, GPIO0_B6
                },
            },
            "/i2c0": {
                "/i2c0m0-xfer": {
                    "rockchip,pins": [0, 1, 1, 0x99],
                },
            },
        },
        "/serial@feb50000": {
            "compatible": ["rockchip,rk3588-uart", "snps,dw-apb-uart"],
            "reg": [0x0, 0xFEB50000, 0x0, 0x100],
            "interrupts": [0, 333, 4],
            "pinctrl-names": "default",
            "pinctrl-0": [0x21],
            "status": "okay",
        },
        "/watchdog@feaf0000": {
            "compatible": ["rockchip,rk3588-wdt", "snps,dw-wdt"],
            "reg": [0x0, 0xFEAF0000, 0x0, 0x100],
            "status": "okay",
        },
        "/serial@feb60000": {
            "compatible": ["rockchip,rk3588-uart", "snps,dw-apb-uart"],
            "reg": [0x0, 0xFEB60000, 0x0, 0x100],
            "status": "disabled",
        },
        "/i2c@feab0000": {
            "compatible": "rockchip,rk3588-i2c",
            "reg": [0x0, 0xFEAB0000, 0x0, 0x1000],
            "#address-cells": [1],
            "#size-cells": [0],
            "status": "okay",
            "/hym8563@51": {
                "compatible": "haoyu,hym8563",
                "reg": [0x51],
                "int-gpios": [0x10, 11, 1],  # GPIO0.PB3
                "status": "okay",
            },
            "/eeprom@50": {
                "compatible": "atmel,24c02",
                "reg": [0x50],
                "status": "disabled",
            },
        },
        "/spi@feb20000": {
            "compatible": "rockchip,sfc",
            "reg": [0x0, 0xFEB20000, 0x0, 0x4000],
            "#address-cells": [1],
            "#size-cells": [0],
            "status": "okay",
            "/flash@0": {
                "compatible": ["winbond,w25q128", "jedec,spi-nor"],
                "reg": [0],
                "/partitions": {
                    "compatible": "fixed-partitions",
                    "#address-cells": [1],
                    "#size-cells": [1],
                    "/loader@0": {
                        "label": "loader",
                        "reg": [0x0, 0x400000],
                    },
                    "/env@400000": {
                        "label": "env",
                        "reg": [0x400000, 0x20000],
                        "read-only": True,
                    },
                },
            },
        },
        "/soc_mapped": {
            "compatible": "simple-bus",
            "#address-cells": [1],
            "#size-cells": [1],
            "ranges": [0x7E000000, 0x0, 0xFE000000, 0x01000000],
            "/saradc@7ec10000": {
                "compatible": "rockchip,rk3588-saradc",
                "reg": [0x7EC10000, 0x100],
                "status": "okay",
            },
        },
    })


def test_dtb_and_container(tmp: Path):
    fdt = _sample_rk_fdt()
    dtb_path = tmp / "carrier.dtb"
    dtb_path.write_bytes(fdt)

    hm = svd_dtb.load_hw_map(str(dtb_path))
    assert hm["kind"] == "dtb", hm["kind"]
    assert hm["chosen"]["console"]["periph"] == "UART2", hm["chosen"]
    assert hm["chosen"]["console"]["base_hex"] == "0xfeb50000", hm["chosen"]
    assert hm["chosen"]["stdout_baud"] == "1500000n8", hm["chosen"]

    by_name = {p["name"]: p for p in hm["peripherals"]}
    assert "UART2" in by_name and by_name["UART2"]["status"] == "okay"
    assert "GPIO0_B5(func10)" in by_name["UART2"]["pins"], by_name["UART2"]["pins"]
    assert any(r["name"] == "UART2_LSR" and r["addr"] == 0xFEB50014 for r in by_name["UART2"]["regs"])
    assert "GPIO0" in by_name and by_name["GPIO0"]["base"] == 0xFD8A0000
    assert "SARADC_7EC10000" in by_name and by_name["SARADC_7EC10000"]["base"] == 0xFEC10000
    assert by_name["SERIAL_FEB60000"]["status"] == "disabled"

    # 确保 /pinctrl/i2c0 没有误判为 I2C 从设备
    subs = {s["name"]: s for s in hm["subdevices"]}
    assert "hym8563@51" in subs and subs["hym8563@51"]["addr"] == "0x51"
    assert any("PB3" in g for g in subs["hym8563@51"]["gpios"]), subs["hym8563@51"]["gpios"]
    assert len(hm["partitions"]) == 2 and hm["partitions"][0]["label"] == "loader"

    # 容器内嵌 FDT（外层放一个假 FIT 头，内层在 0x2400 放真实硬件 FDT）
    fake_fit = _build_fdt({
        "description": "FIT Image",
        "/images": {"/kernel": {"description": "Linux"}},
        "/configurations": {"/conf-1": {"description": "default"}},
    })
    container = b"RSCE" + b"\x00" * 508 + fake_fit + b"\xff" * (0x2400 - 512 - len(fake_fit)) + fdt
    img_path = tmp / "resource.img"
    img_path.write_bytes(container)
    hm_emb = svd_dtb.load_hw_map(str(img_path))
    assert hm_emb["model"] == "Synthetic RK3588 Carrier Board", hm_emb["model"]
    assert any("0x2400" in n for n in hm_emb["notes"]), hm_emb["notes"]
    hm_off = svd_dtb.load_hw_map(str(img_path), offset=0x2400)
    assert hm_off["chosen"]["console"]["base_hex"] == "0xfeb50000"
    try:
        svd_dtb.load_hw_map(str(img_path), offset=-1)
    except ValueError as exc:
        assert "非负整数" in str(exc), exc
    else:
        raise AssertionError("negative FDT offset was silently auto-scanned")
    malformed = bytearray(container)
    # Keep the magic and size plausible, but point the structure block outside
    # the declared blob. Explicit-offset loading must reject this instead of
    # returning a partial empty map.
    struct.pack_into(">I", malformed, 0x2400 + 8, 0x7FFFFFF0)
    bad_path = tmp / "bad-resource.img"
    bad_path.write_bytes(malformed)
    try:
        svd_dtb.load_hw_map(str(bad_path), offset=0x2400)
    except ValueError as exc:
        assert "结构偏移" in str(exc), exc
    else:
        raise AssertionError("malformed explicit FDT offsets were accepted")
    # 验证剥离 /__symbols__（仅保留 /aliases serial2 + ethernet0）以及多段 reg-names（PCIe apb+dbi）与零循环引用垃圾
    stripped_fdt = _build_fdt({
        "model": "Stripped DTB Test",
        "#address-cells": [2],
        "#size-cells": [2],
        "/aliases": {
            "serial2": "/serial@feb50000",
            "ethernet0": "/ethernet@fe1b0000",
        },
        "/serial@feb50000": {
            "compatible": "snps,dw-apb-uart",
            "reg": [0x0, 0xFEB50000, 0x0, 0x100],
            "status": "okay",
        },
        "/ethernet@fe1b0000": {
            "compatible": "rockchip,rk3588-gmac",
            "reg": [0x0, 0xFE1B0000, 0x0, 0x10000],
            "status": "okay",
        },
        "/pcie@fe150000": {
            "compatible": "rockchip,rk3588-pcie",
            "reg": [0x0, 0xFE150000, 0x0, 0x10000,
                    0x0, 0xF5000000, 0x0, 0x400000,
                    0x9, 0x00000000, 0x0, 0x40000000],  # 第三段 1GB outbound 应被自动跳过
            "reg-names": ["apb", "dbi", "config"],
            "status": "okay",
        },
        "/can@fea60000": {
            "compatible": "rockchip,canfd-1.0",
            "reg": [0x0, 0xFEA60000, 0x0, 0x1000],
            "status": "okay",
        },
    })
    s_dtb_path = tmp / "stripped.dtb"
    s_dtb_path.write_bytes(stripped_fdt)
    gc.collect()
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        hm_strip = svd_dtb.load_hw_map(str(s_dtb_path))
        del hm_strip
        cyclic_leftovers = gc.collect()
    finally:
        if gc_was_enabled:
            gc.enable()
    assert cyclic_leftovers == 0, f"Expected 0 cyclic objects after load_hw_map, got {cyclic_leftovers}"
    hm_strip2 = svd_dtb.load_hw_map(str(s_dtb_path))
    s_names = {p["name"]: p for p in hm_strip2["peripherals"]}
    assert "UART2" in s_names and "GMAC0" in s_names, list(s_names)
    assert "PCIE_FE150000_DBI" in s_names and "PCIE_FE150000_CONFIG" not in s_names, list(s_names)
    assert any(r["field_name"] == "NBTP" for r in s_names["CAN_FEA60000"]["regs"])
    print("  [1/5] DTB & embedded FDT + stripped aliases + multi-reg + 0 cyclic GC objects: OK")
    return hm


def test_dts_source_and_includes(tmp: Path):
    dtsi = tmp / "soc_base.dtsi"
    dtsi.write_text("""
    / {
        #address-cells = <2>;
        #size-cells = <2>;
        aliases { serial2 = &uart2; };
        pinctrl: pinctrl {
            #address-cells = <2>;
            #size-cells = <2>;
            ranges;
            gpio0: gpio@fd8a0000 {
                compatible = "rockchip,gpio-bank";
                reg = <0x0 0xfd8a0000 0x0 (1 << 8)>;
            };
            uart2 {
                uart2m0_xfer: uart2m0-xfer {
                    rockchip,pins = <0 RK_PB5 10 &pcfg_pull_up>, <0 RK_PB6 10 &pcfg_pull_up>;
                };
            };
        };
        uart2: serial2: serial@feb50000 {
            compatible = "rockchip,rk3588-uart", "snps,dw-apb-uart";
            reg = <0x0 0xfeb50000 0x0 (0x200 >> 1)>;
            status = "disabled";
        };
        i2c3: i2c@feab0000 {
            compatible = "rockchip,rk3588-i2c";
            reg = <0x0 0xfeab0000 0x0 0x1000>;
            #address-cells = <1>;
            #size-cells = <0>;
            status = "disabled";
        };
    };
    """, encoding="utf-8")

    dts = tmp / "board.dts"
    dts.write_text("""
    /dts-v1/;
    #include "soc_base.dtsi"
    #define MY_RTC_ADDR 0x51
    / {
        model = "Source DTS Test Board";
        chosen { stdout-path = "serial2:1500000n8"; };
    };
    &uart2 {
        pinctrl-0 = <&uart2m0_xfer>;
        status = "okay";
    };
    &i2c3 {
        status = "okay";
        rtc: hym8563@51 {
            compatible = "haoyu,hym8563";
            reg = <MY_RTC_ADDR>;
            int-gpios = <&gpio0 RK_PB3 GPIO_ACTIVE_LOW>;
        };
    };
    """, encoding="utf-8")

    hm = svd_dtb.load_hw_map(str(dts))
    assert hm["kind"] == "dts"
    by_name = {p["name"]: p for p in hm["peripherals"]}
    assert by_name["UART2"]["status"] == "okay", by_name["UART2"]
    assert by_name["UART2"]["size"] == 0x100, by_name["UART2"]["size"]
    assert "GPIO0_B5(func10)" in by_name["UART2"]["pins"]
    assert by_name["I2C3"]["status"] == "okay"
    assert any(s["addr"] == "0x51" and "hym8563" in s["compatible"] for s in hm["subdevices"])
    print("  [2/5] Source .dts + #include .dtsi + &label override + macros: OK")


def test_svd_and_xxe_guard(tmp: Path):
    svd_file = tmp / "mcu.svd"
    svd_file.write_text("""<?xml version="1.0" encoding="utf-8"?>
    <device schemaVersion="1.1">
      <name>TESTMCU</name>
      <cpu><name>CM4</name><endian>little</endian></cpu>
      <size>32</size>
      <peripherals>
        <peripheral>
          <name>USART1</name>
          <groupName>USART</groupName>
          <baseAddress>0x40011000</baseAddress>
          <addressBlock><offset>0</offset><size>0x400</size><usage>registers</usage></addressBlock>
          <interrupt><name>USART1_IRQ</name><value>37</value></interrupt>
          <registers>
            <register>
              <name>ISR</name>
              <description>Interrupt and status</description>
              <addressOffset>0x1C</addressOffset>
              <access>read-only</access>
              <fields>
                <field><name>RXNE</name><bitOffset>5</bitOffset><bitWidth>1</bitWidth></field>
                <field><name>TXE</name><bitRange>[7:7]</bitRange></field>
              </fields>
            </register>
            <register>
              <name>CH%s</name>
              <dim>2</dim>
              <dimIncrement>4</dimIncrement>
              <addressOffset>0x30</addressOffset>
            </register>
          </registers>
        </peripheral>
        <peripheral derivedFrom="USART1">
          <name>USART2</name>
          <baseAddress>0x40004400</baseAddress>
        </peripheral>
      </peripherals>
    </device>
    """, encoding="utf-8")

    hm = svd_dtb.load_hw_map(str(svd_file))
    assert hm["kind"] == "svd" and hm["stats"]["peripherals_enabled"] == 2
    by_name = {p["name"]: p for p in hm["peripherals"]}
    u2_regs = {r["name"]: r for r in by_name["USART2"]["regs"]}
    assert u2_regs["USART2_ISR"]["addr"] == 0x4000441C
    assert len(u2_regs["USART2_ISR"]["fields"]) == 2
    assert u2_regs["USART2_CH1"]["addr"] == 0x40004434

    bad_svd = tmp / "xxe.svd"
    bad_svd.write_text('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><device/>', encoding="utf-8")
    blocked = False
    try:
        svd_dtb.load_hw_map(str(bad_svd))
    except ValueError as e:
        blocked = "<!ENTITY" in str(e)
    assert blocked, "XXE <!ENTITY must be rejected"
    print("  [3/5] CMSIS-SVD derivedFrom/dim/fields + XXE rejection: OK")


def test_board_correlation(hm_dtb: dict):
    fake_hw_model = {
        "components": [
            {"designator": "U8", "comment": "HYM8563TS", "pattern": "SOP-8"},
            {"designator": "U9", "comment": "AT24C02C", "pattern": "SOIC-8"},
            {"designator": "U15", "comment": "ES8388", "pattern": "QFN-28"},
            {"designator": "J12", "comment": "DEBUG_UART_HDR", "pattern": "HDR-1X4"},
        ],
        "sch_netlist": {
            "nets": [
                {"name": "UART2_TX_M0_GPIO0_B5", "pins": [{"designator": "J12", "pin": "2", "name": "TX"}]},
                {"name": "UART2_RX_M0_GPIO0_B6", "pins": [{"designator": "J12", "pin": "3", "name": "RX"}]},
                {"name": "I2C3_SDA_M0", "pins": [{"designator": "U8", "pin": "5", "name": "SDA"}]},
            ],
        },
    }
    fake_hw_debug = {
        "buses": [
            {
                "bus": "UART",
                "group": "UART2",
                "exposed": True,
                "nets": [{"name": "UART2_TX_M0_GPIO0_B5", "pads": [{"designator": "J12", "pin": "2"}]}],
            }
        ],
        "interfaces": [
            {"designator": "U15", "type": "Audio", "label": "音频编解码", "model": "ES8388"},
        ],
    }
    corr = svd_dtb.correlate_with_board(hm_dtb, fake_hw_model, fake_hw_debug)
    assert corr["available"] is True
    assert corr["console"]["verdict"] == "matched" and "J12" in corr["console"]["connectors"]
    sm = corr["summary"]
    assert sm["matched"] >= 2, sm     # console UART2 + HYM8563
    assert sm["mismatch"] == 1, sm    # AT24C02 on board but disabled in DT
    assert sm["board_only"] == 1, sm  # ES8388 on board but missing in DT
    bpins = svd_dtb.board_pins_for_hwmap(hm_dtb, fake_hw_model)
    assert "UART2" in bpins and any("J12.2" in x for x in bpins["UART2"]), bpins
    print("  [4/5] Device Tree <-> Schematic correlation & pin mapping: OK")
    return bpins


def test_ghidra_aarch64_struct_injection_and_memory(tmp: Path, hm_dtb: dict, bpins: dict):
    # 内存循环零泄漏压测：反复解析 DTB + 关联板图 60 轮（精确到字节级 Python 堆追踪）
    dtb_path = tmp / "carrier.dtb"
    gc.collect()
    tracemalloc.start()
    cur0, _ = tracemalloc.get_traced_memory()
    for _ in range(60):
        d = svd_dtb.load_hw_map(str(dtb_path))
        _ = svd_dtb.correlate_with_board(d, {"components": [], "nets": []})
        del d
    gc.collect()
    cur1, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    lifecycle.trim_process_memory()
    leaked_kb = (cur1 - cur0) / 1024.0
    assert leaked_kb < 64.0, f"Heap grew unexpectedly after 60 DTB rounds: +{leaked_kb:.1f} KB"

    if not static_engine.engine_ready():
        print("  [5/5] Memory soak OK (Ghidra vendor not present, skipped worker test)")
        return

    # 构造一段真实的 64 位 AArch64 裸机机器码（载入地址 0x00200000）：
    # func1 @ 0x00200000 (uart_putc, w0 = ch):
    #   movz x1, #0xfeb5, lsl #16   -> 0xd2bfd6a1  (x1 = 0xfeb50000 = UART2)
    # loop:
    #   ldr  w2, [x1, #0x14]        -> 0xb9401422  (读 UART2.LSR @ +0x14)
    #   tbz  w2, #5, loop           -> 0x3628ffe2  (等待 THRE bit5)
    #   str  w0, [x1, #0x0]         -> 0xb9000020  (写 UART2.RBR_THR_DLL @ +0x0)
    #   ret                         -> 0xd65f03c0
    #
    # func2 @ 0x00200020 (wdt_kick):
    #   movz x0, #0xfeaf, lsl #16   -> 0xd2bfd5e0  (x0 = 0xfeaf0000 = WDT)
    #   movz w1, #0x76              -> 0x52800ec1
    #   str  w1, [x0, #0x0c]        -> 0xb9000c01  (写 WDT.CRR @ +0x0c)
    #   ret                         -> 0xd65f03c0
    ins_func1 = [0xD2BFD6A1, 0xB9401422, 0x3628FFE2, 0xB9000020, 0xD65F03C0]
    pad = [0xD503201F] * 3  # nop 对齐到 +0x20
    ins_func2 = [0xD2BFD5E0, 0x52800EC1, 0xB9000C01, 0xD65F03C0]
    code_bytes = b"".join(struct.pack("<I", w) for w in (ins_func1 + pad + ins_func2))
    bin_path = tmp / "rk_stub_aarch64.bin"
    bin_path.write_bytes(code_bytes)

    eng = static_engine.StaticEngine(ROOT / "data")
    try:
        # 先打开裸二进制（此时未载入 DTB），再动态调用 apply_hwmap 测试运行时热注入！
        eng.start_open(str(bin_path), proc="ARM:ARMv8-A", base=0x00200000, entry=0x00200000)
        import time
        deadline = time.time() + 120
        while eng.busy() and time.time() < deadline:
            time.sleep(0.3)
        st = eng.job_status()
        assert st.get("state") == "done", f"Ghidra open failed: {st}"

        # 确保第二个函数 @ 0x200020 也被反编译测试
        payload = {
            "title": hm_dtb["title"],
            "kind": hm_dtb["kind"],
            "path": hm_dtb["path"],
            "memory": hm_dtb["memory"],
            "peripherals": [p for p in hm_dtb["peripherals"] if p["status"] == "okay"],
            "board_pins": bpins,
        }
        inj = eng.call("apply_hwmap", payload)
        assert inj["applied"] is True and inj["structs_added"] >= 2, inj

        dec1 = eng.call("decompile", {"ea": 0x00200000})
        c_text1 = dec1.get("text") or ""
        assert "UART2" in c_text1 and "LSR" in c_text1, f"Expected UART2.LSR in decompiled C:\n{c_text1}"

        mmio_res = eng.call("mmio", {"board_pins": bpins})
        assert mmio_res["supported"] is True and mmio_res["source"] == "dtb", mmio_res
        hit_regs = {it["register"]: it for it in mmio_res["items"]}
        assert "UART2_LSR" in hit_regs, f"Expected UART2_LSR in mmio xrefs, got: {list(hit_regs)}"
        assert any("J12.2" in n for n in hit_regs["UART2_LSR"]["board_nets"]), hit_regs["UART2_LSR"]
    finally:
        eng.cancel_and_close(timeout=2.0)
        assert not eng.alive(), "Ghidra worker must exit cleanly after cancel_and_close"

    print(f"  [5/5] Ghidra AArch64 struct injection (UART2.LSR in C!) + worker zero-orphan release + 60x heap delta ({leaked_kb:+.1f} KB): OK")


def test_fragment_pair(tmp):
    (tmp / "chip.dtsi").write_text("""
    / {
        soc {
            usb: usb@40005c00 { reg = <0x40005c00 0x400>; status = "disabled"; };
            dual: dual@40005000 { reg = <0x40005000 0x400 0x40005800 0x400>; clock-frequency = <DT_FREQ_M(8)>; flags = <BIT(3)>; status = "okay"; };
        };
        sram0: memory@20000000 { reg = <0x20000000 DT_SIZE_K(4)>; };
    };
    """, encoding="utf-8")
    source = tmp / "board.dtsi"
    source.write_text("#include <vendor/family/chip.dtsi>\n", encoding="utf-8")
    dt = svd_dtb.load_hw_map(str(source))
    assert dt["memory"][0]["base"] == 0x20000000 and dt["memory"][0]["size"] == 4096
    assert dt["memory"][0]["kind"] == "SRAM"
    assert len(dt["peripherals"]) == 2
    svd = {"kind": "svd", "name": "test.svd",
           "peripherals": [{"name": "USB", "base": 0x40005C00}]}
    pair = svd_dtb.correlate_svd_dt(dt, svd)
    assert pair == svd_dtb.correlate_svd_dt(svd, dt)
    assert pair["matched"] == 1 and pair["svd_total"] == 1
    assert pair["items"][0]["status"] == "disabled" and pair["items"][0]["base_hex"] == "0x40005c00"
    assert len(pair["unmatched_dt"]) == 1 and pair["unmatched_dt"][0]["base"] == 0x40005000
    assert not pair["unmatched_svd"] and pair["chip_status"] == "unknown"
    assert not svd_dtb.correlate_svd_dt(dt, dt)
    assert svd_dtb.correlate_svd_dt(svd, dict(dt, kind="dtb"))["matched"] == 1
    same_svd = dict(svd, title="STM32F072x", model="STM32F072x", compatible=["STM32F072x"])
    same_dt = dict(dt, title="stm32f072", model="", name="stm32f072.dtsi", path="/tmp/stm32f072.dtsi")
    same_pair = svd_dtb.correlate_svd_dt(same_svd, same_dt)
    assert same_pair["chip_status"] == "match", same_pair
    other_dt = dict(same_dt, title="stm32g0", name="stm32g0.dtsi", path="/tmp/stm32g0.dtsi")
    other_pair = svd_dtb.correlate_svd_dt(same_svd, other_dt)
    assert other_pair["chip_status"] == "mismatch" and "不是同一块板" in other_pair["chip_message"], other_pair
    # Verify DT_FREQ_* and BIT() expansion in cell parser
    assert svd_dtb._parse_dts_cells("DT_FREQ_M(8) DT_FREQ_K(400) BIT(3)", {}, {}) == [8_000_000, 400_000, 8]
    # A complete include path wins over the flattened copy. Respect explicit 64-bit cells.
    exact = tmp / "vendor" / "family"
    exact.mkdir(parents=True)
    (exact / "chip.dtsi").write_text("""
    / { #address-cells = <2>; #size-cells = <1>;
        memory@100000000 { reg = <1 0 0x1000>; };
    };
    """, encoding="utf-8")
    assert svd_dtb.load_hw_map(str(source))["memory"][0]["base"] == 0x100000000

    # Missing vendor paths must expose the concrete candidates that were
    # searched, rather than silently reducing the map to zero peripherals.
    # Basename fallback must also NEVER climb into ancestor directories (F-20),
    # even if an unrelated file with the same basename sits in a parent dir.
    (tmp / "armv6-m.dtsi").write_text(
        "/ { soc { decoy@40009000 { reg = <0x40009000 0x400>; }; }; };\n",
        encoding="utf-8",
    )
    isolated = tmp / "isolated_bundle"
    isolated.mkdir()
    missing = isolated / "missing.dtsi"
    missing.write_text("#include <vendor/missing/armv6-m.dtsi>\n", encoding="utf-8")
    missing_map = svd_dtb.load_hw_map(str(missing))
    notes = missing_map["notes"]
    assert not any("自动展开" in note and "armv6-m.dtsi" in note for note in notes), notes
    assert any("尝试路径" in note and "armv6-m.dtsi" in note for note in notes), notes
    assert not missing_map["peripherals"], missing_map["peripherals"]
    # An exact include with the same relative path in an ancestor workspace
    # must not be imported implicitly. Shared SDK roots require explicit opt-in.
    ancestor = tmp / "vendor" / "missing"
    ancestor.mkdir(parents=True)
    (ancestor / "armv6-m.dtsi").write_text(
        "/ { soc { ancestor@4000b000 { reg = <0x4000b000 0x400>; }; }; };\n",
        encoding="utf-8",
    )
    isolated_map = svd_dtb.load_hw_map(str(missing))
    assert not any("ANCESTOR" in str(p.get("name")) for p in isolated_map["peripherals"]), isolated_map
    old_include_dirs = os.environ.get("TAKEAPART_DTS_INCLUDE_DIRS")
    os.environ["TAKEAPART_DTS_INCLUDE_DIRS"] = str(tmp)
    try:
        opted_map = svd_dtb.load_hw_map(str(missing))
        assert any("ANCESTOR" in str(p.get("name")) for p in opted_map["peripherals"]), opted_map
    finally:
        if old_include_dirs is None:
            os.environ.pop("TAKEAPART_DTS_INCLUDE_DIRS", None)
        else:
            os.environ["TAKEAPART_DTS_INCLUDE_DIRS"] = old_include_dirs
    # Same-directory basename fallback still works when the sibling is present.
    (isolated / "armv6-m.dtsi").write_text(
        "/ { soc { real@4000a000 { reg = <0x4000a000 0x400>; }; }; };\n",
        encoding="utf-8",
    )
    sibling_map = svd_dtb.load_hw_map(str(missing))
    assert any("自动展开" in note and "armv6-m.dtsi" in note for note in sibling_map["notes"]), sibling_map["notes"]
    assert [p["base"] for p in sibling_map["peripherals"]] == [0x4000A000], sibling_map["peripherals"]

def main():
    for left, right, expected in (("esp32c3", "esp32", "family_match"),
                                  ("esp32", "esp32c3", "family_match"),
                                  ("esp32c3", "esp32c6", "mismatch"),
                                  ("esp32c3", "esp32c3", "match"),
                                  ("stm32f030", "stm32f072", "mismatch"),
                                  ("stm32f030", "stm32f0", "family_match"),
                                  ("stm32f0", "stm32f072", "family_match"),
                                  ("stm32mp151a", "stm32mp157c", "mismatch")):
        fam = "ESP32" if left.startswith("esp32") else ("STM32MP1" if left.startswith("stm32mp1") else "STM32F0")
        maps = (dict(kind="svd", title=fam, path=f"qa32/{left}.svd"),
                dict(kind="dts", compatible=[f"vendor,{fam.lower()}", f"vendor,{right}"], path=f"qa32/{right}.dtsi"))
        assert svd_dtb.correlate_svd_dt(*maps)["chip_status"] == expected, (left, right, svd_dtb.correlate_svd_dt(*maps))
    print("=== SMOKE HWMAP (DTB / DTS / SVD / Board / Ghidra) ===")
    with tempfile.TemporaryDirectory(prefix="ta_hwmap_") as td:
        tmp = Path(td)
        hm_dtb = test_dtb_and_container(tmp)
        test_dts_source_and_includes(tmp)
        test_svd_and_xxe_guard(tmp)
        test_fragment_pair(tmp)
        bpins = test_board_correlation(hm_dtb)
        test_ghidra_aarch64_struct_injection_and_memory(tmp, hm_dtb, bpins)
    print("HWMAP SMOKE: PASS")


if __name__ == "__main__":
    main()
