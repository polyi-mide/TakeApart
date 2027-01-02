"""Structured capability registry and maturity matrix for TakeApart.

Preserves long-term roadmap visibility without deleting implemented modules or
mislabeling unverified / maintenance-only surfaces as core production claims.
Exposed via ``GET /api/capabilities`` and ``takeapart.headless capabilities``.
"""

from __future__ import annotations

from copy import deepcopy

MATRIX_SCHEMA_VERSION = "1.0"

# Tier definitions:
# - core: Primary defensible moat (cross-layer join, MMIO fingerprint, semantic
#         diff, physical side-effect guard, tamper-evident evidence graph).
# - stable: Production-tested feeders & workbench modules kept intact; new
#           marginal format expansion is frozen unless driven by core join needs.
# - maintenance: Working legacy/auxiliary capability in maintenance & security
#                hardening mode (bugfixes + DoS bounds only).
# - experimental: Working capability with explicit bounds/provenance warnings.
# - planned: Architectural placeholder with explicit trigger & next milestone.

CAPABILITY_MATRIX: list[dict] = [
    {
        "id": "evidence_join_loop",
        "name": "四层软硬件证据闭环（Hardware ↔ BSP/SVD/KB ↔ Firmware/MMIO ↔ Model）",
        "tier": "core",
        "maturity": "verified",
        "frozen_expansion": False,
        "modules": ["takeapart/pipeline.py", "takeapart/evidence_graph.py", "takeapart/mmio_index.py"],
        "provenance_support": ["vendor_svd", "dts_template", "chip_kb_profile", "ip_template_inferred", "user_reg_table", "raw_candidate"],
        "known_limits": [
            "加载基址未经分析师或真机确认前，MMIO→外设关联置信度强制封顶（不标 confirmed）",
            "无 SVD/DTS 芯片依赖 IP 模板偏移聚类或用户自定义寄存器表（显式标示 provenance）",
        ],
        "next_milestone": "扩展更多国产 RISC-V / 异构 64 位 SoC 回归样本",
    },
    {
        "id": "baremetal_degraded_join",
        "name": "无 DTS / 无 SVD 裸机与 RISC-V 诚实降级 Join",
        "tier": "core",
        "maturity": "verified_with_bounds",
        "frozen_expansion": False,
        "modules": ["takeapart/mmio_db.py", "takeapart/mmio_index.py", "takeapart/svd_dtb.py", "takeapart/board_connectivity.py"],
        "provenance_support": ["chip_kb_profile", "ip_template_inferred", "user_reg_table", "raw_candidate"],
        "known_limits": [
            "未知架构向量表窗口只输出低置信度 MMIO 候选，不伪造厂商寄存器名",
            "原理图无命名网络依赖封装引脚名（如 PB3/PA9）反推 GPIO/外设连接",
        ],
        "next_milestone": "补充常见国产 RISC-V TRM 机读导入与用户寄存器表 GUI 入口",
    },
    {
        "id": "mmio_ghidra_escalation",
        "name": "有界 CFG 引擎 ↔ Ghidra 函数级 PCode 升级握手",
        "tier": "core",
        "maturity": "verified_with_bounds",
        "frozen_expansion": False,
        "modules": ["takeapart/mmio_index.py", "takeapart/ghidra_worker.py", "takeapart/pipeline.py"],
        "provenance_support": ["cfg_reaching_def", "ghidra_xref", "ghidra_pcode_escalated"],
        "known_limits": [
            "纯 Python 引擎保持有界，无法解析入参基址/GOT/复杂结构体指针时显式吐出 base_unresolved",
            "Ghidra 未安装或未开启静态会话时，待升级函数保留 pending 状态而非静默丢弃",
        ],
        "next_milestone": "增加批量函数 PCode 升级预算配置与 UI 单函数重算按钮",
    },
    {
        "id": "semantic_version_diff",
        "name": "符号与语义级跨版本 Diff + Strip 函数匹配",
        "tier": "core",
        "maturity": "verified_with_bounds",
        "frozen_expansion": False,
        "modules": ["takeapart/version_diff.py", "takeapart/func_match.py", "takeapart/evidence_graph.py"],
        "provenance_support": ["exact", "probable", "candidate", "unknown"],
        "known_limits": [
            "Strip 函数匹配采用 CFG 形状 + MMIO 外设集 + 字符串 + 调用度两阶段打分，大规模重构后可能降级为 candidate/unknown",
        ],
        "next_milestone": "在真实多版本路由器/MCU 固件语料上校准匹配阈值",
    },
    {
        "id": "physical_side_effect_guard",
        "name": "SVD × 原理图网表联合读写物理副作用拦截（409 Guard）",
        "tier": "core",
        "maturity": "verified",
        "frozen_expansion": False,
        "modules": ["takeapart/debug_guards.py", "takeapart/board_connectivity.py", "takeapart/routes/debug_routes.py"],
        "provenance_support": ["svd_read_action", "svd_modified_write", "chip_kb_rule", "schematic_net_bfs"],
        "known_limits": [
            "网表穿透默认有界 BFS ≤ 3 跳（串阻/0Ω/磁珠/电平转换），不包含模拟电路 SPICE 仿真",
            "未打开原理图且未加载 SVD 时仅依赖 ChipKB 保守规则",
        ],
        "next_milestone": "覆盖 SWD/J-Link 原生写入命令并补充一次性确认令牌有效期",
    },
    {
        "id": "forensic_evidence_store",
        "name": "版本化证据图 Schema 协商、SQLite 哈希链审计与防篡改 Manifest",
        "tier": "core",
        "maturity": "verified",
        "frozen_expansion": False,
        "modules": ["takeapart/evidence_store.py", "takeapart/headless.py"],
        "provenance_support": ["sha256_audit_chain", "manifest_digest", "ed25519_optional"],
        "known_limits": [
            "Ed25519 非对称签名在安装可选依赖 cryptography 时启用；默认始终提供零依赖 SHA-256 链与 Manifest 完整性校验",
        ],
        "next_milestone": "提供独立免安装验签脚本并接入外部取证归档格式",
    },
    {
        "id": "chip_family_kb",
        "name": "可插拔版本化芯片家族知识库（ChipKB）与自动化生成回归",
        "tier": "core",
        "maturity": "verified_with_bounds",
        "frozen_expansion": False,
        "modules": ["takeapart/chip_kb.py", "takeapart/chip_kb/", "scripts/gen_chip_kb.py"],
        "provenance_support": ["builtin_pack", "external_pack", "generated_delta"],
        "known_limits": [
            "内置 MMIO 档案优先覆盖主流参考家族；社区/企业扩展通过 TAKEAPART_CHIP_KB_DIRS + gen_chip_kb.py 增量接入",
        ],
        "next_milestone": "扩大 CMSIS-Pack / Linux 内核 DTS 自动拉取覆盖并保持逐规则 CI 回归",
    },
    {
        "id": "firmware_unpack_parsers",
        "name": "多格式固件容器与文件系统解析（RKFW/FIT/UBIFS+fscrypt/SquashFS/CPIO/FAT 等）",
        "tier": "stable",
        "maturity": "verified",
        "frozen_expansion": True,
        "modules": ["takeapart/firmware.py", "takeapart/fwcontainers.py", "takeapart/rootfs.py", "takeapart/ubi.py", "takeapart/flashfs.py"],
        "provenance_support": ["observed"],
        "known_limits": [
            "已进入广度冻结与安全加固模式：不再为凑格式数主动新增冷门解包器，仅修真实样本缺陷与强化 Fuzz/DoS 边界",
        ],
        "next_milestone": "Linux CI 持续提升 UBIFS/JFFS2/Mach-O/SquashFS 覆盖率引导 Fuzz 深度",
    },
    {
        "id": "hardware_cad_parsers",
        "name": "硬件工程图解析与安全审计（Altium / KiCad / PDF 引脚表）",
        "tier": "stable",
        "maturity": "verified",
        "frozen_expansion": True,
        "modules": ["takeapart/hardware.py", "takeapart/kicad.py", "takeapart/kicad_sheets.py", "takeapart/pdf_pins.py", "takeapart/hwaudit.py"],
        "provenance_support": ["observed", "inferred"],
        "known_limits": [
            "广度冻结：保持现有 Altium/KiCad/PDF 解析稳定，重点服务板级连通图与写侧物理副作用追踪",
        ],
        "next_milestone": "无",
    },
    {
        "id": "model_security_audit",
        "name": "端侧 AI 模型结构解析、静态 Pickle 审计与 DoS 预算",
        "tier": "stable",
        "maturity": "verified",
        "frozen_expansion": True,
        "modules": ["takeapart/modelfmt.py", "takeapart/routes/model_routes.py"],
        "provenance_support": ["observed"],
        "known_limits": [
            "全仓禁止调用 pickle.load/torch.load 等反序列化原语（CI AST 门禁锁定）；新冷门模型格式默认冻结",
        ],
        "next_milestone": "维持多格式 DoS 预算与隔离子进程解析回归",
    },
    {
        "id": "parser_sandbox_isolation",
        "name": "不可信输入隔离子进程沙箱（parse_worker）",
        "tier": "core",
        "maturity": "verified_with_bounds",
        "frozen_expansion": False,
        "modules": ["takeapart/parse_worker.py", "takeapart/lifecycle.py"],
        "provenance_support": ["isolated_subprocess"],
        "known_limits": [
            "通过 Python -I + 受限环境变量 + Job Object/进程树回收隔离第三方 C 库崩溃面；支持 TAKEAPART_ISOLATED_PARSE 策略控制",
        ],
        "next_milestone": "在 Linux CI 叠加 bubblewrap/seccomp、Windows 叠加低完整性令牌",
    },
    {
        "id": "dynamic_debug_and_emu",
        "name": "动态调试（GDB/MI、QEMU-user 仿真、SWD/JTAG/串口探针）",
        "tier": "maintenance",
        "maturity": "verified_with_bounds",
        "frozen_expansion": True,
        "modules": ["takeapart/gdb_engine.py", "takeapart/emulator.py", "takeapart/probe.py", "takeapart/serial_probe.py"],
        "provenance_support": ["confirmed_by_runtime"],
        "known_limits": [
            "所有内存/寄存器读写受 debug_guards 统一 409 拦截保护；暂不新增冷门探针协议",
        ],
        "next_milestone": "将真机读回结果直接提升证据图 verification_status=confirmed_by_runtime",
    },
    {
        "id": "assistant_and_mcp",
        "name": "本地/云端分析助手与 MCP 只读扩展面",
        "tier": "maintenance",
        "maturity": "verified_with_bounds",
        "frozen_expansion": True,
        "modules": ["takeapart/agent.py", "takeapart/agent_tool_specs.py", "takeapart/agent_tool_surface.py", "takeapart/mcp_client.py"],
        "provenance_support": ["provider", "inferred"],
        "known_limits": [
            "工具调用遵循证据契约与写侧副作用二次确认，不绕过 API 安全边界",
        ],
        "next_milestone": "继续拆分内部子模块，保持提示词与核心证据闭环同步",
    },
    {
        "id": "heterogeneous_soc_multi_as",
        "name": "异构 64 位 SoC（如 RK3588 多核/多地址空间）深度地址归一化",
        "tier": "experimental",
        "maturity": "partial",
        "frozen_expansion": False,
        "modules": ["takeapart/mmio_index.py", "takeapart/chip_kb/rockchip.json"],
        "provenance_support": ["dts_template", "inferred", "unknown"],
        "known_limits": [
            "已支持 AArch64 ADRP+ADD 基础页合成与多地址空间标注；跨核共享/独占内存映射与 GOT 复杂重定位需依赖 Ghidra 升级",
        ],
        "next_milestone": "增加 64 位 SoC A核+M核双地址空间公开合成回归样本",
    },
    {
        "id": "coverage_guided_fuzz_ci",
        "name": "覆盖率引导 Fuzz 基础设施（Atheris / 合法种子语料 / 覆盖率统计）",
        "tier": "core",
        "maturity": "verified_with_bounds",
        "frozen_expansion": False,
        "modules": ["tests/fuzz_parsers.py", "tests/fuzz_atheris.py", ".github/workflows/fuzz.yml"],
        "provenance_support": ["observed"],
        "known_limits": [
            "Windows 本地运行快速合法种子结构变异 smoke；Linux CI / WSL2 运行 Atheris 覆盖率引导 Fuzz 并产出覆盖率报告",
        ],
        "next_milestone": "基于多轮 Nightly 基线稳定后开启 PR 分支覆盖率地板门禁",
    },
]


def get_capability_matrix() -> dict:
    """Return a deep-copied capability registry payload for API & CLI consumers."""
    items = deepcopy(CAPABILITY_MATRIX)
    by_tier: dict[str, int] = {}
    frozen_count = 0
    for item in items:
        tier = str(item.get("tier") or "unknown")
        by_tier[tier] = by_tier.get(tier, 0) + 1
        if item.get("frozen_expansion"):
            frozen_count += 1
    return {
        "schema_version": MATRIX_SCHEMA_VERSION,
        "policy": "tiered_freeze_no_deletion",
        "summary": {
            "total": len(items),
            "by_tier": by_tier,
            "frozen_expansion_count": frozen_count,
        },
        "capabilities": items,
    }
