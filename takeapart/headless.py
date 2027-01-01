"""Headless CLI entrypoint for TakeApart evidence-graph pipelines, diffing & verification.

Designed for CI, batch firmware triage, and automated regression without
starting the FastAPI web server or WebView2 desktop GUI.

Examples:
    python -B -m takeapart.headless pipeline --board board.kicad_sch --hwmap mcu.svd \\
        --firmware app.bin --out-json graph.json --out-sqlite graph.sqlite \\
        --out-sarif report.sarif --out-md report.md
    python -B -m takeapart.headless diff v1.sqlite v2.sqlite --out-json diff.json
    python -B -m takeapart.headless verify graph.sqlite --evidence-id ev-firmware-... --status analyst_verified
    python -B -m takeapart.headless chipkb
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import chip_kb, evidence_graph, evidence_store, pipeline


def _load_graph_file(path_str: str) -> dict:
    p = Path(path_str).expanduser().resolve()
    if p.suffix.lower() in {".sqlite", ".sqlite3", ".db"}:
        return evidence_store.load_sqlite_graph(p)
    return json.loads(p.read_text(encoding="utf-8"))


def _cmd_pipeline(args: argparse.Namespace) -> int:
    as_override = None
    if args.load_base or args.runtime_base or args.base_status:
        as_override = {
            "load_base": args.load_base or "",
            "runtime_base": args.runtime_base or "",
            "bus": args.bus or "cpu-physical",
            "mapping_source": args.base_source or ("cli_verified" if args.base_status in ("analyst_verified", "confirmed_by_runtime") else "cli_specified"),
            "verification_status": args.base_status or "unverified",
        }
    report = pipeline.run_full_pipeline(
        board_path=args.board or "",
        hwmap_path=args.hwmap or "",
        firmware_path=args.firmware or "",
        rootfs_path=args.rootfs or "",
        model_paths=args.model or [],
        address_space_override=as_override,
    )
    outputs = {}
    if args.out_json:
        evidence_store.export_json(report, args.out_json)
        outputs["json"] = str(Path(args.out_json).expanduser().resolve())
    if args.out_sqlite:
        sq = evidence_store.export_sqlite(report, args.out_sqlite, run_label=args.label or "")
        outputs["sqlite"] = sq
    if args.out_sarif:
        sarif = pipeline.to_sarif(report)
        dest = Path(args.out_sarif).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(sarif, ensure_ascii=False, indent=2), encoding="utf-8")
        outputs["sarif"] = str(dest)
    if args.out_md:
        md = pipeline.to_markdown(report)
        dest = Path(args.out_md).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(md, encoding="utf-8")
        outputs["markdown"] = str(dest)
    if args.diff_with:
        prev = _load_graph_file(args.diff_with)
        outputs["diff"] = evidence_graph.diff(prev, report)

    graph = report.get("evidence_graph") or {}
    summary = {
        "ok": True,
        "summary": report.get("summary") or {},
        "nodes": len(graph.get("nodes") or []),
        "edges": len(graph.get("edges") or []),
        "truncated": bool(graph.get("truncated")),
        "address_space_policy": graph.get("address_space_policy") or {},
        "peripheral_index_summary": graph.get("peripheral_index_summary") or {},
        "outputs": outputs,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    left = _load_graph_file(args.left)
    right = _load_graph_file(args.right)
    result = evidence_graph.diff(left, right)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out_json:
        dest = Path(args.out_json).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    print(text)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    res = evidence_store.update_sqlite_verification(
        args.db,
        args.evidence_id,
        args.status,
        actor=args.actor or "analyst",
        note=args.note or "",
        run_id=args.run_id or "",
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_chipkb(args: argparse.Namespace) -> int:
    if args.reload:
        manifest = chip_kb.reload_kb()
    else:
        manifest = chip_kb.kb_manifest()
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="takeapart.headless", description="TakeApart 无头证据图流水线与资产工具")
    sub = ap.add_subparsers(dest="command", required=True)

    p_pipe = sub.add_parser("pipeline", help="运行四层全链路分析并导出版本化证据图/SQLite/SARIF/Markdown")
    p_pipe.add_argument("--board", default="", help="原理图/PCB/PDF 引脚表路径")
    p_pipe.add_argument("--hwmap", default="", help="设备树 (.dtb/.dts/.dtsi) 或 CMSIS-SVD (.svd) 路径")
    p_pipe.add_argument("--firmware", default="", help="固件镜像或 ELF/裸机二进制路径")
    p_pipe.add_argument("--rootfs", default="", help="解包后的根文件系统目录路径")
    p_pipe.add_argument("--model", action="append", default=[], help="端侧 AI 模型路径（可重复）")
    p_pipe.add_argument("--load-base", default="", help="显式静态加载基址（如 0x08000000）")
    p_pipe.add_argument("--runtime-base", default="", help="运行时基址（如 0x20000000）")
    p_pipe.add_argument("--bus", default="", help="地址空间总线类型（如 cpu-physical）")
    p_pipe.add_argument("--base-source", default="", help="基址来源说明")
    p_pipe.add_argument("--base-status", default="",
                        choices=["", "unverified", "analyst_verified", "refuted", "confirmed_by_runtime"],
                        help="地址空间假设核验状态")
    p_pipe.add_argument("--label", default="", help="本次运行标签（写入 SQLite runs.label）")
    p_pipe.add_argument("--out-json", default="", help="导出版本化证据图 JSON 路径")
    p_pipe.add_argument("--out-sqlite", default="", help="导出 SQLite 证据库路径")
    p_pipe.add_argument("--out-sarif", default="", help="导出 SARIF v2.1.0 路径")
    p_pipe.add_argument("--out-md", default="", help="导出 Markdown 报告路径")
    p_pipe.add_argument("--diff-with", default="", help="与历史 JSON/SQLite 证据图对比")
    p_pipe.set_defaults(func=_cmd_pipeline)

    p_diff = sub.add_parser("diff", help="对比两份 JSON 或 SQLite 证据图")
    p_diff.add_argument("left", help="基线证据图 (.json / .sqlite)")
    p_diff.add_argument("right", help="新版本证据图 (.json / .sqlite)")
    p_diff.add_argument("--out-json", default="", help="写入差异 JSON 路径")
    p_diff.set_defaults(func=_cmd_diff)

    p_ver = sub.add_parser("verify", help="更新 SQLite 证据库中指定节点的核验状态并写入审计日志")
    p_ver.add_argument("db", help="SQLite 证据库路径")
    p_ver.add_argument("--evidence-id", required=True, help="目标节点 evidence_id")
    p_ver.add_argument("--status", required=True,
                       choices=["unverified", "analyst_verified", "refuted", "confirmed_by_runtime"])
    p_ver.add_argument("--actor", default="analyst", help="核验人或工具标识")
    p_ver.add_argument("--note", default="", help="核验说明")
    p_ver.add_argument("--run-id", default="", help="指定 run_id（默认最新一次）")
    p_ver.set_defaults(func=_cmd_verify)

    p_kb = sub.add_parser("chipkb", help="查看已加载的可插拔芯片家族知识库清单")
    p_kb.add_argument("--reload", action="store_true", help="重新扫描知识包目录")
    p_kb.set_defaults(func=_cmd_chipkb)

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
