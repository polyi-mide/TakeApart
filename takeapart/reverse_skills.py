"""Bounded, offline reverse-engineering skill planner.

This is an independent TakeApart catalog.  It records repeatable analysis
workflows and maps a short request to existing local tools.  It deliberately
does not load third-party prompt packs, change client permissions, execute
network reconnaissance, or produce a payload.
"""

from __future__ import annotations

import re
from typing import Any

MAX_QUERY_CHARS = 4_000
MAX_MATCHES = 6

_SKILLS = (
    {
        "id": "native_triage",
        "title": "原生二进制初筛",
        "keywords": ("逆向", "二进制", "elf", "pe", "exe", "架构", "入口", "函数", "段"),
        "tools": ("native_scan", "recon", "list_functions", "segments_info", "imports_info"),
        "steps": ("先用本地加载器确认格式、架构、入口和段权限", "筛选危险导入、字符串和候选函数", "再用 provider 结果补齐 CFG/XRef 取证地址"),
    },
    {
        "id": "cfg_value_flow",
        "title": "控制流与值流",
        "keywords": ("cfg", "控制流", "基本块", "寄存器", "数据流", "ssa", "循环", "分支", "间接跳转"),
        "tools": ("cfg", "reverse_graph", "disasm", "relations"),
        "steps": ("对入口函数建立有界 CFG", "标注直接边、间接边和未知边", "检查寄存器 reaching-definition 与截断原因"),
    },
    {
        "id": "xref_call_path",
        "title": "调用图与交叉引用",
        "keywords": ("xref", "交叉引用", "调用图", "调用链", "caller", "callee", "路径", "函数关系"),
        "tools": ("reverse_graph", "relations", "xrefs", "strings_search"),
        "steps": ("从目标函数做有界双向遍历", "区分调用、跳转、数据引用和未知目标", "保留 coverage、truncated 与 unresolved 证据"),
    },
    {
        "id": "anti_analysis_audit",
        "title": "反分析与保护审查",
        "keywords": ("反调试", "反分析", "壳", "packer", "混淆", "反虚拟机", "保护", "aslr", "dep", "canary", "relro"),
        "tools": ("recon", "imports_info", "strings_search", "search_bytes", "read_hex"),
        "steps": ("只读识别保护属性和可疑导入", "定位异常控制流、校验和反调试字符串", "把启发式命中标为候选并要求地址证据"),
    },
    {
        "id": "crypto_protocol",
        "title": "密码常量与协议线索",
        "keywords": ("aes", "sha", "crc", "加密", "解密", "密钥", "协议", "序列化", "校验"),
        "tools": ("strings_search", "search_bytes", "xrefs", "decompile", "read_hex"),
        "steps": ("先找常量、格式串和错误分支", "反查引用点并核对参数流", "把算法识别与真实调用路径分开记录"),
    },
    {
        "id": "firmware_rootfs",
        "title": "固件与根文件系统逆向",
        "keywords": ("固件", "firmware", "rootfs", "分区", "ubifs", "jffs2", "squashfs", "update.img", "fit", "dtb"),
        "tools": ("fw_scan", "fw_deep", "fw_health", "fw_diff", "hwmap_load"),
        "steps": ("先做只读容器和分区索引", "再定位根文件系统、自启动服务和设备树", "把分区偏移、文件路径与静态地址关联"),
    },
    {
        "id": "dynamic_trace",
        "title": "动态调试与运行时验证",
        "keywords": ("动态", "调试", "断点", "寄存器", "内存", "运行时", "gdb", "trace", "崩溃"),
        "tools": ("dbg_status", "dbg_break", "dbg_run", "dbg_step", "dbg_mem", "dbg_eval"),
        "steps": ("先确认目标、PID、delta 和暂停状态", "在只读查询下核对静态地址到运行地址", "写入、运行和单步均保留确认与回滚边界"),
    },
    {
        "id": "hardware_bridge",
        "title": "软硬件证据桥接",
        "keywords": ("原理图", "pcb", "kicad", "swd", "jtag", "uart", "mmio", "设备树", "svd", "外设", "gpio"),
        "tools": ("hw_open", "hw_debug", "hwmap_load", "hwmap_info", "mmio_xrefs", "full_chain_audit"),
        "steps": ("从位号、网络和调试测试点取得硬件证据", "将设备树/SVD 外设映射到 MMIO 与函数", "对外露通道、未知映射和低置信度结论单独标记"),
    },
    {
        "id": "redteam_local_audit",
        "title": "离线红队攻击面审计",
        "keywords": ("红队", "攻击面", "漏洞", "绕过", "提权", "注入", "poc", "安全审计", "威胁"),
        "tools": ("recon", "imports_info", "hw_audit", "hw_threat", "full_chain_audit", "save_report"),
        "steps": ("只对当前本机样本和已选工程建立攻击假设", "用函数、偏移、器件和网络证据验证假设", "不扫描外部主机、不发包、不执行未确认写操作"),
    },
)


def _norm(text: Any) -> str:
    value = str(text or "").replace("\x00", " ")[:MAX_QUERY_CHARS]
    return re.sub(r"\s+", " ", value.strip().lower())


def catalog() -> list[dict[str, Any]]:
    """Return a JSON-safe bounded catalog for the assistant and UI."""
    return [
        {"id": item["id"], "title": item["title"], "tools": list(item["tools"]),
         "steps": list(item["steps"])}
        for item in _SKILLS
    ]


def classify(query: Any) -> dict[str, Any]:
    text = _norm(query)
    scored = []
    for order, item in enumerate(_SKILLS):
        hits = sorted({kw for kw in item["keywords"] if kw in text}, key=lambda x: (-len(x), x))
        score = sum(2 if len(kw) >= 4 else 1 for kw in hits)
        if score:
            scored.append((score, -order, item, hits))
    scored.sort(key=lambda row: (-row[0], row[1]))
    matches = []
    for score, _order, item, hits in scored[:MAX_MATCHES]:
        matches.append({"id": item["id"], "title": item["title"], "score": score,
                        "matched_keywords": hits[:12], "tools": list(item["tools"]),
                        "steps": list(item["steps"])})
    if not matches:
        matches.append({"id": "native_triage", "title": "原生二进制初筛", "score": 0,
                        "matched_keywords": [], "tools": list(_SKILLS[0]["tools"]),
                        "steps": list(_SKILLS[0]["steps"])})
    return {"query": text, "matches": matches, "offline_only": True,
            "limits": ["仅分析用户已选择的本机文件或设备", "不加载外部 prompt/skill 包",
                       "不进行网络扫描、外连、提权或未确认写入"]}


def plan(query: Any, context: Any = None) -> dict[str, Any]:
    """Build a deterministic local workflow plan without executing a tool."""
    result = classify(query)
    context_map = context if isinstance(context, dict) else {}
    result["context"] = {"has_static": bool(context_map.get("has_static")),
                         "has_hardware": bool(context_map.get("has_hardware")),
                         "has_firmware": bool(context_map.get("has_firmware"))}
    result["execution"] = "plan_only"
    return result


__all__ = ["catalog", "classify", "plan", "MAX_QUERY_CHARS"]
