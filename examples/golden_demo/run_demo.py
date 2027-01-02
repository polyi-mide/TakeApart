"""One-command reproducible 4-layer Golden Loop & Degraded Bare-Metal Demo.

Runs completely offline using TakeApart's public-safe synthetic STM32F103
fixture (KiCad schematic + CMSIS-SVD + Thumb-2 firmware binary) and proves:
  1. Full 4-layer join (Schematic -> SVD -> Thumb-2 CFG/MMIO -> Evidence Graph)
     with unverified confidence capping AND verified promotion.
  2. Bare-metal NO-DTS / NO-SVD degraded join preserving schematic board nets
     (GPIOB -> PB3_DEBUG_EN @ J1.3, USART1 -> UART1_TX/RX).
  3. Address-independent cross-version semantic diff across a 2-byte NOP shift
     (0 false peripheral diffs) vs a real GPIOB->BSRR bit3->bit4 patch.
  4. Tamper-evident SQLite verification audit hash chain + forensic manifest.

Usage:
    python -B examples/golden_demo/run_demo.py
    python -B examples/golden_demo/run_demo.py --out-dir ./demo_out
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import evidence_store, pipeline, version_diff
from tests.smoke_golden_loop import GOLDEN_KICAD_SCH, GOLDEN_SVD, _build_golden_thumb_firmware


def _build_patched_fw() -> bytes:
    """2-byte NOP shift + GPIOB->BSRR bit3 (0x08) -> bit4 (0x10) change."""
    vec = struct.pack("<IIII", 0x20005000, 0x08000013, 0x08000013, 0x08000013)
    code = struct.pack("<HHHHHHHH", 0xBF00, 0x4803, 0x6841, 0x4A03, 0x2310, 0x6113, 0x4770, 0xBF00)
    pool = struct.pack("<II", 0x40013800, 0x40010C00)
    return vec + code + pool


def run_demo(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    sch = out_dir / "golden_board.kicad_sch"
    svd = out_dir / "STM32F103.svd"
    fw_v1 = out_dir / "golden_fw_v1.bin"
    fw_v2 = out_dir / "golden_fw_v2_patched.bin"
    sch.write_text(GOLDEN_KICAD_SCH, encoding="utf-8")
    svd.write_text(GOLDEN_SVD, encoding="utf-8")
    fw_v1.write_bytes(_build_golden_thumb_firmware())
    fw_v2.write_bytes(_build_patched_fw())

    # 1. Full 4-layer join with SVD
    rep_svd = pipeline.run_full_pipeline(
        board_path=str(sch), hwmap_path=str(svd), firmware_path=str(fw_v1),
    )
    # 2. Bare-metal degraded join without SVD or DTS
    rep_bare = pipeline.run_full_pipeline(
        board_path=str(sch), firmware_path=str(fw_v1),
    )
    # 3. Cross-version semantic diff (2-byte NOP shift + PB3 -> PB4 patch)
    rep_v2 = pipeline.run_full_pipeline(
        board_path=str(sch), hwmap_path=str(svd), firmware_path=str(fw_v2),
    )
    diff = version_diff.diff_reports(rep_svd, rep_v2)

    # 4. Export JSON, SQLite, SARIF, Markdown, verify audit chain & forensic manifest
    out_json = out_dir / "evidence_v1.json"
    out_db = out_dir / "evidence_v1.sqlite"
    out_manifest = out_dir / "evidence_v1.manifest.json"
    out_md = out_dir / "report_v1.md"
    out_sarif = out_dir / "report_v1.sarif"
    evidence_store.export_json(rep_svd, out_json)
    sq_info = evidence_store.export_sqlite(rep_svd, out_db, run_label="golden-demo-v1")
    out_md.write_text(pipeline.to_markdown(rep_svd), encoding="utf-8")
    out_sarif.write_text(json.dumps(pipeline.to_sarif(rep_svd), ensure_ascii=False, indent=2), encoding="utf-8")

    loaded = evidence_store.load_sqlite_graph(out_db)
    target_eid = next(
        n["evidence_id"] for n in loaded["evidence_graph"]["nodes"]
        if "USART1->DR" in n["label"]
    )
    evidence_store.update_sqlite_verification(
        out_db, target_eid, "analyst_verified", actor="golden-demo", note="verified against STM32F103 TRM",
    )
    chain_check = evidence_store.verify_audit_chain(out_db)
    manifest = evidence_store.build_forensic_manifest(out_db, out_path=out_manifest)
    manifest_check = evidence_store.verify_forensic_manifest(manifest, out_db)

    by_p_bare = {
        p["peripheral"]: p["board_nets"]
        for p in rep_bare["stages"]["firmware"]["peripheral_index"]["by_peripheral"]
    }
    return {
        "ok": True,
        "out_dir": str(out_dir),
        "svd_loop": {
            "nodes": len(rep_svd["evidence_graph"]["nodes"]),
            "edges": len(rep_svd["evidence_graph"]["edges"]),
            "peripheral_summary": rep_svd["stages"]["firmware"]["peripheral_index"]["summary"],
        },
        "baremetal_no_svd_no_dts": {
            "board_nets_by_peripheral": by_p_bare,
            "catalog_sources": rep_bare["stages"]["firmware"]["peripheral_index"]["summary"].get("catalog_sources"),
        },
        "semantic_diff_v1_to_v2": diff["semantic_summary"],
        "forensic_verification": {
            "run_id": sq_info["run_id"],
            "audit_chain": chain_check,
            "manifest_verified": manifest_check["valid"],
            "manifest_sha256": manifest["manifest_sha256"],
        },
        "artifacts": {
            "json": str(out_json),
            "sqlite": str(out_db),
            "manifest": str(out_manifest),
            "markdown": str(out_md),
            "sarif": str(out_sarif),
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run TakeApart reproducible 4-layer Golden Demo")
    ap.add_argument("--out-dir", default="", help="Directory to write demo artifacts (defaults to temp dir)")
    args = ap.parse_args(argv)
    if args.out_dir:
        summary = run_demo(Path(args.out_dir).expanduser().resolve())
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        with tempfile.TemporaryDirectory(prefix="takeapart_golden_demo_") as td:
            summary = run_demo(Path(td))
            print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
