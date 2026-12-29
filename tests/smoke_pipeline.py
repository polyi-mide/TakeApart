"""End-to-end 4-layer full-chain pipeline smoke test:
  Layer 1 [Physical Hardware] : KiCad 8 (.kicad_sch + .kicad_pcb) & PDF pinout table
  Layer 2 [Device Tree / BSP] : .dts with RK3588 UART2/fiq-debugger, RKNN NPU, GMAC1 MDIO PHY, I2C6 RTC, disabled I2C2 IO expander
  Layer 3 [Firmware / Binary] : Unpacked RootFS (init script + unhardened AArch64 ELF daemon) + Ghidra StaticEngine MMIO decompilation
  Layer 4 [Edge-AI Models]    : RKNN v2 (RK3588 + custom_op), RKNN v2 (RK3568 mismatch), Pickle hook (posix.system RCE)
Also verifies SARIF v2.1.0 & Markdown export, ProjectStore v2 fields, Agent path-allowlist gate, and zero-leak cleanup.
"""

from __future__ import annotations

import gc
import json
import struct
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart import agent as agent_mod
from takeapart import lifecycle
from takeapart import modelfmt
from takeapart import pipeline
from takeapart import server


def _make_rknn_v2(target_platform: str, custom_op_lib: str = "") -> bytes:
    manifest = {
        "target_platform": target_platform,
        "ori_network_platform": "ONNX",
        "toolkit_version": "2.3.0",
        "quant_type": "i8",
        "inputs": [{"name": "images", "dtype": "INT8", "dims": [1, 3, 640, 640], "zp": -128, "scale": 0.00392}],
        "outputs": [{"name": "output0", "dtype": "FP16", "dims": [1, 84, 8400]}],
    }
    if custom_op_lib:
        manifest["custom_ops"] = [{"op_type": "CustomYoloDecode", "library": custom_op_lib}]
    jbytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    weights = b"\x11\x22\x33\x44" * 128
    # RKNN v2 header: magic (8B) + version u64 (2) + weights_size u64 + json_off u64 + json_len u64
    json_off = 48 + len(weights)
    hdr = b"RKNN\x00\x00\x00\x00" + struct.pack("<QQQQ", 2, len(weights), json_off, len(jbytes)) + (b"\x00" * 8)
    return hdr + weights + jbytes


def _make_malicious_pickle() -> bytes:
    # Minimal Pickle protocol 0 calling posix.system("id") — purely parsed statically, never executed!
    return b"cposix\nsystem\np0\n(S'id'\np1\ntp2\nRp3\n."


def _make_aarch64_edge_daemon_elf() -> bytes:
    """Valid 64-bit little-endian AArch64 ET_EXEC ELF (No PIE, No Canary):
    - Code @ 0x00200000 polls UART2_LSR (0xfeb50014) and writes UART2_THR (0xfeb50000)
    - Rodata embeds /dev/ttyFIQ0, /dev/i2c-6, socket, rknn_init, and model filenames
    """
    insns = [
        0xD2BFD6A1,  # movz x1, #0xfeb5, lsl #16 -> x1 = 0xfeb50000
        0xB9401422,  # ldr  w2, [x1, #0x14]      -> UART2.LSR
        0x372FFFE2,  # tbnz w2, #5, -4
        0xB9000020,  # str  w0, [x1]             -> UART2.THR
        0xD65F03C0,  # ret
    ]
    code = b"".join(struct.pack("<I", w) for w in insns)
    rodata = (
        b"\x00/dev/ttyFIQ0\x00/dev/i2c-6\x00/dev/rknpu\x00"
        b"socket\x00bind\x00listen\x00rknn_init\x00rknn_run\x00pickle.load\x00"
        b"vision_rk3588.rknn\x00legacy_rk3568.rknn\x00postproc_hook.pkl\x00"
    )
    payload = code + rodata
    vaddr = 0x00200000
    ehdr_size = 64
    phdr_size = 56
    code_off = 0x1000

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,          # ET_EXEC (No PIE)
        183,        # EM_AARCH64
        1,
        vaddr,
        ehdr_size,
        0,
        0,
        ehdr_size,
        phdr_size,
        1,
        0, 0, 0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,          # PT_LOAD
        5,          # PF_R | PF_X
        code_off,
        vaddr,
        vaddr,
        len(payload),
        len(payload),
        0x1000,
    )
    pad = b"\x00" * (code_off - len(ehdr) - len(phdr))
    return ehdr + phdr + pad + payload


KICAD_SCH = """(kicad_sch (version 20231120) (uuid "11111111-2222-3333-4444-555555555555")
  (lib_symbols
    (symbol "SoC:RK3588"
      (symbol "RK3588_1_1"
        (pin output line (at -5.08 0 0) (length 2.54) (name "UART2_TX_M0") (number "A1"))
        (pin input line (at -5.08 -2.54 0) (length 2.54) (name "UART2_RX_M0") (number "A2"))
        (pin bidirectional line (at -5.08 -5.08 0) (length 2.54) (name "I2C6_SDA") (number "B1"))
        (pin bidirectional line (at -5.08 -7.62 0) (length 2.54) (name "I2C2_SDA") (number "B2"))
        (pin output line (at -5.08 -10.16 0) (length 2.54) (name "GMAC1_MDIO") (number "C1"))))
    (symbol "Conn:Conn_01x02"
      (symbol "Conn_01x02_1_1"
        (pin passive line (at -2.54 0 0) (length 2.54) (name "Pin_1") (number "1"))
        (pin passive line (at -2.54 -2.54 0) (length 2.54) (name "Pin_2") (number "2"))))
    (symbol "IC:I2C_Dev"
      (symbol "I2C_Dev_1_1"
        (pin bidirectional line (at -2.54 0 0) (length 2.54) (name "SDA") (number "1")))))
  (symbol (lib_id "SoC:RK3588") (at 20 20 0) (unit 1) (uuid "u1")
    (property "Reference" "U1") (property "Value" "RK3588"))
  (symbol (lib_id "Conn:Conn_01x02") (at 40 20 0) (unit 1) (uuid "j9")
    (property "Reference" "J9") (property "Value" "DEBUG_UART_HDR"))
  (symbol (lib_id "IC:I2C_Dev") (at 40 25.08 0) (unit 1) (uuid "u2400")
    (property "Reference" "U2400") (property "Value" "HYM8563"))
  (symbol (lib_id "IC:I2C_Dev") (at 40 27.62 0) (unit 1) (uuid "u7201")
    (property "Reference" "U7201") (property "Value" "AW9523B"))
  (symbol (lib_id "IC:I2C_Dev") (at 40 30.16 0) (unit 1) (uuid "u3")
    (property "Reference" "U3") (property "Value" "YT8521SH"))
  (wire (pts (xy 14.92 20) (xy 37.46 20)))
  (wire (pts (xy 14.92 22.54) (xy 37.46 22.54)))
  (wire (pts (xy 14.92 25.08) (xy 37.46 25.08)))
  (wire (pts (xy 14.92 27.62) (xy 37.46 27.62)))
  (wire (pts (xy 14.92 30.16) (xy 37.46 30.16)))
  (global_label "UART2_TX_M0_DEBUG" (at 25 20 0))
  (global_label "UART2_RX_M0_DEBUG" (at 25 22.54 0))
  (global_label "I2C6_SDA_RTC" (at 25 25.08 0))
  (global_label "I2C2_SDA_EXP" (at 25 27.62 0))
  (global_label "GMAC1_MDIO" (at 25 30.16 0))
)
"""

KICAD_PCB = """(kicad_pcb (version 20221018)
  (net 1 "UART2_TX_M0_DEBUG")
  (net 2 "I2C6_SDA_RTC")
  (footprint "Package_BGA:RK3588" (layer "F.Cu") (at 20 20)
    (fp_text reference "U1" (at 0 -5) (layer "F.SilkS"))
    (fp_text value "RK3588" (at 0 5) (layer "F.SilkS"))
    (pad "A1" smd circle (at -2 0) (size 0.8 0.8) (layers "F.Cu" "F.Mask") (net 1 "UART2_TX_M0_DEBUG")))
  (footprint "Connector:PinHeader_1x02" (layer "F.Cu") (at 45 20)
    (fp_text reference "J9" (at 0 -3) (layer "F.SilkS"))
    (pad "1" thru_hole circle (at 0 0) (size 1.7 1.7) (drill 1.0) (layers "*.Cu" "*.Mask") (net 1 "UART2_TX_M0_DEBUG")))
  (gr_rect (start 0 0) (end 60 40) (layer "Edge.Cuts"))
  (segment (start 18 20) (end 45 20) (width 0.25) (layer "F.Cu") (net 1))
)
"""

BOARD_DTS = """/dts-v1/;
/ {
    model = "RK3588 Edge Vision Gateway";
    compatible = "vendor,rk3588-edge-gw", "rockchip,rk3588";
    #address-cells = <2>;
    #size-cells = <2>;

    aliases {
        serial2 = &uart2;
        ethernet1 = &gmac1;
        i2c2 = &i2c2;
        i2c6 = &i2c6;
    };

    chosen {
        bootargs = "earlycon=uart8250,mmio32,0xfeb50000 console=ttyFIQ0";
    };

    fiq-debugger {
        compatible = "rockchip,fiq-debugger";
        rockchip,serial-id = <2>;
        rockchip,baudrate = <1500000>;
        status = "okay";
    };

    uart2: serial@feb50000 {
        compatible = "rockchip,rk3588-uart", "snps,dw-apb-uart";
        reg = <0x0 0xfeb50000 0x0 0x100>;
        status = "disabled";
    };

    rknn_core0: rknn@fdab0000 {
        compatible = "rockchip,rk3588-rknn-core";
        reg = <0x0 0xfdab0000 0x0 0x10000>;
        status = "okay";
    };

    i2c6: i2c@fec80000 {
        compatible = "rockchip,rk3588-i2c";
        reg = <0x0 0xfec80000 0x0 0x1000>;
        #address-cells = <1>;
        #size-cells = <0>;
        status = "okay";

        hym8563: hym8563@51 {
            compatible = "haoyu,hym8563";
            reg = <0x51>;
            status = "okay";
        };
    };

    i2c2: i2c@fea90000 {
        compatible = "rockchip,rk3588-i2c";
        reg = <0x0 0xfea90000 0x0 0x1000>;
        #address-cells = <1>;
        #size-cells = <0>;
        status = "okay";

        aw9523: gpio-expander@5a {
            compatible = "awinic,aw9523";
            reg = <0x5a>;
            status = "disabled";
        };
    };

    gmac1: ethernet@fe1c0000 {
        compatible = "rockchip,rk3588-gmac", "snps,dwmac-4.20a";
        reg = <0x0 0xfe1c0000 0x0 0x10000>;
        status = "okay";

        mdio {
            #address-cells = <1>;
            #size-cells = <0>;
            rgmii_phy1: ethernet-phy@1 {
                compatible = "ethernet-phy-ieee802.3-c22";
                reg = <0x1>;
                status = "okay";
            };
        };
    };
};
"""


def main():
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside_td:
        tmp = Path(td)
        # 1. Build 4-layer AIoT target bundle
        hw_dir = tmp / "hardware"
        hw_dir.mkdir()
        sch_file = hw_dir / "gateway.kicad_sch"
        pcb_file = hw_dir / "gateway.kicad_pcb"
        sch_file.write_text(KICAD_SCH, encoding="utf-8")
        pcb_file.write_text(KICAD_PCB, encoding="utf-8")

        dts_file = tmp / "rk3588-edge-gw.dts"
        dts_file.write_text(BOARD_DTS, encoding="utf-8")

        rootfs = tmp / "rootfs"
        (rootfs / "etc" / "init.d").mkdir(parents=True)
        (rootfs / "usr" / "bin").mkdir(parents=True)
        (rootfs / "oem" / "models").mkdir(parents=True)

        (rootfs / "etc" / "shadow").write_text("root::19000:0:99999:7:::\n", encoding="utf-8")
        (rootfs / "etc" / "init.d" / "S95edge_ai").write_text(
            "#!/bin/sh\n/usr/bin/edge_vision --model /oem/models/vision_rk3588.rknn &\n",
            encoding="utf-8",
        )
        elf_file = rootfs / "usr" / "bin" / "edge_vision"
        elf_file.write_bytes(_make_aarch64_edge_daemon_elf())

        rknn_ok = rootfs / "oem" / "models" / "vision_rk3588.rknn"
        rknn_ok.write_bytes(_make_rknn_v2("RK3588", custom_op_lib="libcustom_yolo.so"))

        rknn_mismatch = rootfs / "oem" / "models" / "legacy_rk3568.rknn"
        rknn_mismatch.write_bytes(_make_rknn_v2("RK3568"))

        pkl_rce = rootfs / "oem" / "models" / "postproc_hook.pkl"
        pkl_rce.write_bytes(_make_malicious_pickle())
        rkllm_hint = rootfs / "oem" / "models" / "edge_hint.rkllm"
        rkllm_hint.write_bytes(b"private RKLLM sample without a public header")

        print("[1] Deep RKNN v2 container parser & custom_op audit")
        rknn_res = modelfmt.analyze(str(rknn_ok))
        assert rknn_res["format"] == "rknn"
        assert rknn_res.get("target_platform") == "RK3588", rknn_res
        assert len(rknn_res["tensors"]) == 2, rknn_res["tensors"]
        assert any("自定义算子" in (f.get("title") or "") or "custom" in (f.get("detail") or "").lower()
                   for f in rknn_res["findings"]), rknn_res["findings"]
        print("    RKNN v2 manifest parsed: target=RK3588, tensors=2, custom_op flagged")

        print("[2] Open Layer 1 (KiCad Sch+PCB), Layer 2 (.dts), and Layer 3 (AArch64 ELF in Ghidra)")
        hw_st = server.hw_open(server.HwOpenReq(path=str(sch_file)))
        assert hw_st["kind"] == "project" and len(hw_st["views"]) == 3, hw_st["views"]

        hm_st = server.hwmap_load(server.HwMapLoadReq(path=str(dts_file)))
        assert hm_st["open"] and hm_st["chosen"]["console"]["periph"] == "UART2", hm_st["chosen"]
        corr_verdicts = {it["verdict"] for it in hm_st["board_correlation"]["items"]}
        assert "matched" in corr_verdicts and "mismatch" in corr_verdicts, hm_st["board_correlation"]

        server.static.start_open(str(elf_file), proc="AARCH64:LE:64:v8A", base="0x00200000", entry="0x00200000")
        deadline = time.time() + 150
        while time.time() < deadline:
            js = server.static.job_status()
            if js.get("state") == "done":
                break
            if js.get("state") == "error":
                raise RuntimeError(f"Ghidra open failed: {js}")
            time.sleep(0.4)
        else:
            raise TimeoutError("Ghidra open timed out")

        print("[3] Run 4-layer full-chain causal pipeline via server API")
        rep = server.pipeline_run(server.PipelineReq(rootfs=str(rootfs)))
        sm = rep["summary"]
        print("    pipeline summary:", sm)
        assert sm["stages_active"] == 4, sm
        assert sm["max_layers_spanned"] == 4, sm
        assert sm["soc"] == "RK3588", sm
        assert sm["cross_layer_findings"] >= 4, sm
        assert isinstance(rep.get("rootfs_scan"), dict), rep.get("rootfs_scan")
        assert "truncated" in rep["rootfs_scan"], rep["rootfs_scan"]
        graph = rep.get("evidence_graph") or {}
        assert graph.get("version") == 1 and graph.get("nodes") and graph.get("edges"), graph
        ids = [n.get("evidence_id") for n in graph["nodes"]]
        assert len(ids) == len(set(ids)) and all(str(x).startswith("ev-") for x in ids), ids[:3]
        assert all(h.get("evidence_id") for c in rep["chains"] for h in c.get("hops") or []), "hop evidence id missing"
        cfg_anchors = rep["stages"]["firmware"].get("cfg_anchors") or []
        assert cfg_anchors and any(a.get("blocks") for a in cfg_anchors), cfg_anchors
        assert any(str(n.get("label") or "").startswith("CFG 基本块") for n in graph["nodes"]), graph
        assert any(str(e.get("relation") or "").startswith("cfg_") for e in graph["edges"]), graph
        print(f"    evidence graph: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges, stable IDs verified")
        hint = next(item for item in rep["stages"]["models"]["items"] if item["name"] == rkllm_hint.name)
        assert hint["format"] == "rkllm" and hint["format_confidence"] == "extension", hint
        assert hint["extension_only"] is True, hint

        rule_ids = {f["rule_id"] for f in rep["findings"]}
        for expected_rule in (
            "TA-CHAIN-MODEL-EXEC",
            "TA-CHAIN-MODEL-SOC-MISMATCH",
            "TA-CHAIN-CONSOLE-EXPOSED",
            "TA-CHAIN-HW-DT-CONFLICT",
        ):
            assert expected_rule in rule_ids, (expected_rule, rule_ids)

        # Verify Ghidra MMIO function hop (0x200000 -> UART2_LSR) in console causal chain
        console_chain = next(c for c in rep["chains"] if c["id"] == "chain-console")
        assert console_chain["layers_spanned"] == 3, console_chain
        ghidra_hop = next(h for h in console_chain["hops"] if h["action"].get("type") == "static_goto")
        assert int(ghidra_hop["action"]["ea"]) == 0x200000, ghidra_hop
        print("    4-layer causal chains & Ghidra MMIO hop (0x200000 -> UART2_LSR) verified")

        print("[4] Validate OASIS SARIF v2.1.0 & Markdown audit export")
        sarif_resp = server.pipeline_sarif_post(server.PipelineReq(rootfs=str(rootfs)))
        sarif_doc = json.loads(sarif_resp.body.decode("utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        results = sarif_doc["runs"][0]["results"]
        assert len(results) >= 4
        assert any(len(r.get("relatedLocations") or []) >= 3 for r in results), results[0]

        md_resp = server.pipeline_md_post(server.PipelineReq(rootfs=str(rootfs)))
        md_txt = md_resp.body.decode("utf-8")
        assert "TakeApart 全链路安全审计报告" in md_txt and "TA-CHAIN-MODEL-EXEC" in md_txt
        print(f"    SARIF v2.1.0 ({len(results)} results) & Markdown ({len(md_txt)} chars) validated")

        print("[5] Verify ProjectStore v2 (hwmap + models) & Agent full_chain_audit path gate")
        pdoc = server.projects_create(server.ProjectCreateReq(name="RK3588-FullChain-Test"))
        pid = pdoc["id"]
        try:
            upd = server.projects_update(pid, server.ProjectUpdateReq(
                board=str(sch_file),
                hwmap=str(dts_file),
                rootfs=[str(rootfs)],
                targets=[str(elf_file)],
                models=[str(rknn_ok)],
            ))
            assert upd["hwmap"] == str(dts_file) and upd["models"] == [str(rknn_ok)], upd
        finally:
            server.projects_delete(pid)

        # Agent path-allowlist check on full_chain_audit
        outside_root = Path(outside_td) / "unapproved_rootfs"
        outside_root.mkdir()
        mgr = agent_mod.AgentManager(tmp, tmp / "config.json", None, None, {})
        asked = []
        mgr._wait_approval = lambda name, args, reason="": (asked.append((name, reason)) or False)
        mgr._execute(
            {"id": "c1", "function": {"name": "full_chain_audit",
                                      "arguments": json.dumps({"rootfs": str(outside_root)})}},
            {"confirm_writes": True},
        )
        assert len(asked) == 1 and asked[0][0] == "full_chain_audit" and "路径" in asked[0][1], asked
        print("    ProjectStore v2 & Agent path-allowlist gate on full_chain_audit verified")

        print("[6] Teardown & zero-leak / zero-orphan verification")
        server.static_close()
        server.release_memory_all()
        gc.collect()
        assert server._pipeline_state["report"] is None
        assert server._hwmap_state["data"] is None
        assert not server.hw.path
        assert not lifecycle._tracked, lifecycle._tracked

    print("FULL-CHAIN PIPELINE SMOKE: PASS")


if __name__ == "__main__":
    main()
