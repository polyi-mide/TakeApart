"""Static binary analysis, firmware scan/extract, upload drop, export, and filesystem routes."""

from __future__ import annotations

import asyncio
import builtins
import hashlib
import os
import re
import string
import tempfile
import time
from pathlib import Path
from typing import Optional

from fastapi import HTTPException, Request

from .schemas import (
    CommentReq,
    ExportReq,
    FwDeepReq,
    FwDiffReq,
    FwExtractReq,
    FwOffsetReq,
    FwScanReq,
    FwStringsReq,
    OpenReq,
    PatchReq,
    RenameReq,
    SaveReq,
)


def register(app, srv) -> dict:
    """Register ``/api/static/*``, ``/api/fw/*``, ``/api/upload``, ``/api/export``, and ``/api/fs``."""

    @app.post("/api/static/open")
    def static_open(req: OpenReq):
        try:
            target = Path(str(req.path or "").strip().strip('"')).expanduser()
            if not target.is_file():
                raise HTTPException(status_code=404, detail="静态分析文件不存在")
            if target.stat().st_size > srv.MAX_STATIC_OPEN_BYTES:
                raise HTTPException(status_code=413, detail="静态分析文件超过 2 GiB 上限，为避免 Ghidra 挤压系统内存已拒绝")
            with target.open("rb") as fh:
                head = fh.read(128)
            zboot_header = srv.native_core.native_header(head, max_bytes=128)
            if zboot_header.get("zboot"):
                arch = zboot_header.get("arch") or "unknown"
                raise HTTPException(
                    status_code=422,
                    detail=(f"检测到 Linux EFI zImage（{arch}），已避免误按 PE 交给 Ghidra；"
                            "请使用原生分析查看内核入口，当前 Ghidra 不提供该架构的加载器"),
                )
            if (zboot_header.get("format") == "Linux Image"
                    and zboot_header.get("efi_stub") and not req.proc.strip()):
                arch = zboot_header.get("arch") or "unknown"
                raise HTTPException(
                    status_code=422,
                    detail=(f"检测到 Linux EFI zImage（{arch}），已避免误按 PE 交给 Ghidra；"
                            "请使用原生分析查看内核入口，或显式指定处理器（如 ARM64）按裸镜像载入"),
                )
            known_container = (
                head[:4] == b"\x7fELF" or head[:2] == b"MZ"
                or head[:4] in (
                    b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
                    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
                )
                or srv.cfg_core.is_arm64_image(head)
            )
            if not known_container and not req.proc.strip():
                raise HTTPException(status_code=400,
                                    detail="裸固件无法自动识别架构，请选择处理器（基址可留空，默认 0）")
        except HTTPException:
            raise
        except (OSError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail=f"无法读取静态分析文件: {exc}") from exc
        try:
            base = srv._parse_addr(req.base) if req.base.strip() else 0
            entry = srv._parse_addr(req.entry) if req.entry.strip() else 0
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        srv._reset_delta()
        return srv._guard(srv.static.start_open, str(target), req.proc.strip(), base, entry)

    @app.post("/api/static/native-header")
    def static_native_header(req: OpenReq):
        target = srv._require_file(req.path)
        try:
            base = srv._parse_addr(req.base) if req.base.strip() else 0
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            if srv.parse_worker.isolated_enabled() and base == 0:
                result = srv.parse_worker.run_isolated("native_header", {"path": target})
            else:
                result = srv.native_core.native_header_path(target, base=base, max_bytes=64 * 1024)
            result["size"] = min(os.path.getsize(target), 64 * 1024 * 1024 * 1024)
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"无法读取静态分析文件: {exc}") from exc
        result["path"] = target
        return result

    @app.post("/api/static/native-analyze")
    def static_native_analyze(req: OpenReq):
        path = srv._canonical_path(req.path)
        if not path or not os.path.isfile(path):
            raise HTTPException(status_code=404, detail="原生分析文件不存在")
        try:
            size = os.path.getsize(path)
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"无法读取原生分析文件: {exc}") from exc
        if size > srv.MAX_STATIC_OPEN_BYTES:
            raise HTTPException(status_code=413, detail="原生分析目标超过 2 GiB 上限")
        try:
            base = srv._parse_addr(req.base) if str(req.base or "").strip() else 0
            entry = srv._parse_addr(req.entry) if str(req.entry or "").strip() else None
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="基址或入口地址无效") from exc
        try:
            return srv._try_heavy_gate(
                srv._NATIVE_HEAVY_GATE, "原生分析正在进行，请稍候",
                srv.native_core.analyze_path, path, arch=req.proc, base=base, entry=entry,
                max_bytes=srv.MAX_NATIVE_ANALYZE_BYTES, max_functions=512,
            )
        except HTTPException:
            raise
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)[:400]) from exc

    @app.post("/api/static/native-compare")
    def static_native_compare(req: OpenReq):
        path = srv._canonical_path(req.path)
        if not path or not os.path.isfile(path):
            raise HTTPException(status_code=404, detail="原生分析文件不存在")
        meta = srv.static.meta if isinstance(srv.static.meta, dict) else {}
        open_path = srv._canonical_path(meta.get("path")) if meta.get("path") else ""
        if not open_path or os.path.normcase(open_path) != os.path.normcase(path):
            raise HTTPException(status_code=409, detail="请先在静态分析页打开同一文件，再进行交叉一致性比较")
        if srv.static.busy():
            raise HTTPException(status_code=409, detail="静态引擎正在分析，请稍候")
        try:
            base = srv._parse_addr(req.base) if str(req.base or "").strip() else 0
            entry = srv._parse_addr(req.entry) if str(req.entry or "").strip() else None
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="基址或入口地址无效") from exc

        def run_compare():
            native = srv.native_core.analyze_path(
                path, arch=req.proc, base=base, entry=entry,
                max_bytes=srv.MAX_NATIVE_ANALYZE_BYTES, max_functions=512,
            )
            provider = srv._guard(srv.static.call, "functions", {"max": min(srv.MAX_STATIC_FUNCTIONS, 200_000)})
            comparison = srv.native_core.compare_with_provider(native, provider, provider_name="Ghidra")
            native["provider_comparison"] = comparison
            return native

        try:
            return srv._try_heavy_gate(srv._NATIVE_HEAVY_GATE, "原生分析正在进行，请稍候", run_compare)
        except HTTPException:
            raise
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)[:400]) from exc

    @app.post("/api/fw/scan")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
    def fw_scan(req: FwScanReq):
        def _scan(p):
            if srv.parse_worker.isolated_enabled():
                return srv.parse_worker.run_isolated("firmware_scan", {"path": p})
            return srv.scan_firmware(p)
        return srv._file_request(_scan, req.path)

    @app.post("/api/fw/deep")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
    def fw_deep(req: FwDeepReq):
        size = req.size if req.size > 0 else srv.DEFAULT_DEEP
        return srv._file_request(srv.deep_scan_firmware, req.path, req.offset, size, req.max_hits)

    @app.post("/api/fw/extract")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
    def fw_extract(req: FwExtractReq):
        kind = str(req.kind or "").strip().lower()
        if req.key_path and kind not in ("", "ubifs"):
            raise HTTPException(status_code=400, detail="fscrypt 主密钥只适用于 UBIFS 提取")
        source = srv._require_file(req.path)
        key = srv._read_fscrypt_key(req.key_path, source)

        def extract(path, offset, selected_kind, size):
            return srv.extract_firmware(path, offset, selected_kind, size, fscrypt_key=key)

        return srv._file_request(extract, source, req.offset, req.kind, req.size)

    @app.post("/api/fw/uimage")
    def fw_uimage(req: FwOffsetReq):
        return srv._file_request(srv.uimage_info, req.path, req.offset)

    @app.post("/api/fw/dtb")
    def fw_dtb(req: FwOffsetReq):
        return srv._file_request(srv.dtb_text, req.path, req.offset)

    @app.post("/api/fw/strings")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
    def fw_strings(req: FwStringsReq):
        return srv._file_request(srv.firmware_strings, req.path, req.offset, req.size, req.min_len, req.max)

    def _rootfs_directory(value):
        from ..runtime_paths import rootfs_path
        try:
            path = rootfs_path(value).resolve()
            if not path.exists():
                raise HTTPException(404, "目录不存在")
            if not path.is_dir():
                raise HTTPException(400, "请选择已解包的根文件系统目录")
            return str(path)
        except HTTPException:
            raise
        except (ValueError, OSError, RuntimeError) as exc:
            raise HTTPException(400, "无效的根文件系统目录") from exc

    @app.post("/api/fw/health")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
    def fw_health(req: FwScanReq):
        return srv._guard(srv.analyze_rootfs, _rootfs_directory(req.path), req.reveal)

    @app.post("/api/fw/diff")
    @srv._heavy_gate(srv._FIRMWARE_HEAVY_GATE, "已有固件分析任务正在运行，请稍候")
    def fw_diff(req: FwDiffReq):
        return srv._guard(srv.diff_rootfs, _rootfs_directory(req.path_a), _rootfs_directory(req.path_b), req.max_items)

    @app.get("/api/static/status")
    def static_status():
        job = srv.static.job_status()
        return {"job": job, "meta": srv.static.meta}

    @app.get("/api/static/meta")
    def static_meta():
        if not srv.static.meta:
            raise HTTPException(status_code=404, detail="尚未打开文件")
        return srv.static.meta

    def _safe_drop_name(name):
        name = os.path.basename(str(name or "").replace("\\", "/")).strip()
        name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(". ")
        return (name or "drop.bin")[:180]

    def _prune_drops(keep=20, max_older_bytes=512 * 1024 * 1024):
        try:
            now = time.time()
            files = []
            for p in srv.DROP_DIR.iterdir():
                if not p.is_file():
                    continue
                if p.name.endswith(".part"):
                    try:
                        if now - p.stat().st_mtime > 3600:
                            p.unlink()
                    except OSError:
                        pass
                    continue
                files.append(p)
            files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            older_bytes = 0
            for idx, p in enumerate(files):
                if idx == 0:
                    continue
                try:
                    sz = p.stat().st_size
                except OSError:
                    sz = 0
                older_bytes += sz
                if idx >= keep or older_bytes > max_older_bytes:
                    try:
                        p.unlink()
                    except OSError:
                        pass
        except OSError:
            pass

    def _drop_bytes():
        total = 0
        try:
            for p in srv.DROP_DIR.iterdir():
                if p.is_file() and not p.name.endswith(".part"):
                    try:
                        total += int(p.stat().st_size)
                    except OSError:
                        pass
        except OSError:
            pass
        return total

    @app.post("/api/upload")
    async def upload_drop(request: Request, name: str = ""):
        if not name:
            name = request.headers.get("x-file-name", "")
        fname = _safe_drop_name(name)
        content_length = request.headers.get("content-length")
        try:
            declared = int(content_length) if content_length else 0
        except ValueError:
            declared = 0
        if declared > srv.MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="文件超过 16GB 上限")
        srv.DROP_DIR.mkdir(parents=True, exist_ok=True)
        async with srv._UPLOAD_LOCK:
            _prune_drops()
            existing = _drop_bytes()
            active_reserved = sum(
                max(int(v.get("actual", 0)), int(v.get("reservation", 0)))
                for v in srv._UPLOAD_ACTIVE.values()
            )
            if declared and existing + active_reserved + declared > srv.MAX_UPLOAD_TOTAL_BYTES:
                raise HTTPException(status_code=413, detail="上传目录总容量超过限制，请先释放旧文件")
            stamp = time.strftime("%Y%m%d-%H%M%S")
            dest = srv.DROP_DIR / f"{stamp}_{fname}"
            n = 1
            while dest.exists() or dest.with_name(dest.name + ".part").exists():
                dest = srv.DROP_DIR / f"{stamp}-{n}_{fname}"
                n += 1
            part = dest.with_name(dest.name + ".part")
            srv._UPLOAD_ACTIVE[str(part)] = {"actual": 0, "reservation": declared}

        size = 0
        try:
            def _active_reserved_with(current_path, current_size):
                total = 0
                for key, value in srv._UPLOAD_ACTIVE.items():
                    actual = current_size if key == current_path else int(value.get("actual", 0))
                    total += max(actual, int(value.get("reservation", 0)))
                return total

            async def _stream_to_part():
                nonlocal size
                with open(part, "xb") as out:
                    async for chunk in request.stream():
                        if not chunk:
                            continue
                        next_size = size + len(chunk)
                        if next_size > srv.MAX_UPLOAD_BYTES:
                            raise HTTPException(status_code=413, detail="上传文件或目录总容量超过限制")
                        async with srv._UPLOAD_LOCK:
                            existing_now = _drop_bytes()
                            active_now = _active_reserved_with(str(part), next_size)
                            if existing_now + active_now > srv.MAX_UPLOAD_TOTAL_BYTES:
                                raise HTTPException(status_code=413, detail="上传文件或目录总容量超过限制")
                            state = srv._UPLOAD_ACTIVE.get(str(part))
                            if state is None:
                                raise HTTPException(status_code=409, detail="上传状态已失效")
                            state["actual"] = next_size
                        out.write(chunk)
                        size = next_size
                if size == 0:
                    raise HTTPException(status_code=400, detail="收到空文件")

            await asyncio.wait_for(_stream_to_part(), timeout=srv.MAX_UPLOAD_SECONDS)
            async with srv._UPLOAD_LOCK:
                state = srv._UPLOAD_ACTIVE.get(str(part))
                if state is None or int(state.get("actual", 0)) != size:
                    raise HTTPException(status_code=409, detail="上传状态已失效")
                os.replace(part, dest)
                srv._UPLOAD_ACTIVE.pop(str(part), None)
                _prune_drops()
        except asyncio.CancelledError:
            async with srv._UPLOAD_LOCK:
                srv._UPLOAD_ACTIVE.pop(str(part), None)
            try:
                part.unlink()
            except OSError:
                pass
            raise
        except asyncio.TimeoutError:
            async with srv._UPLOAD_LOCK:
                srv._UPLOAD_ACTIVE.pop(str(part), None)
            try:
                part.unlink()
            except OSError:
                pass
            raise HTTPException(status_code=408, detail="上传超时")
        except HTTPException:
            async with srv._UPLOAD_LOCK:
                srv._UPLOAD_ACTIVE.pop(str(part), None)
            try:
                part.unlink()
            except OSError:
                pass
            raise
        except Exception as e:
            async with srv._UPLOAD_LOCK:
                srv._UPLOAD_ACTIVE.pop(str(part), None)
            try:
                part.unlink()
            except OSError:
                pass
            raise HTTPException(status_code=500, detail=f"写入失败: {e}")
        hint = ""
        try:
            pr = srv.modelfmt.probe(str(dest))
            if pr.get("model"):
                hint = pr.get("format", "")
        except Exception:
            pass
        return {"path": str(dest), "name": fname, "size": size, "hint": hint}

    @app.post("/api/static/close")
    def static_close():
        try:
            srv.static.cancel_and_close(timeout=1.5)
        except Exception:
            srv.static.force_kill()
        finally:
            try:
                srv.dbg_decomp.shutdown()
            except Exception:
                pass
            srv.agent.forget_static()
            srv._clear_pipeline_cache()
            srv._reset_delta()
            srv.lifecycle.trim_process_memory()
        return {"closed": True}

    @app.get("/api/static/mmio")
    def static_mmio(family: str = ""):
        if not srv.static.meta:
            raise HTTPException(status_code=400, detail="尚未打开静态分析目标")
        with srv._hwmap_lock:
            hdata = srv._hwmap_state["data"]
        board_pins = srv._collect_board_pins(hdata)
        res = srv._guard(srv.static.call, "mmio", {"family": family, "board_pins": board_pins})
        if isinstance(res, dict):
            res["hwmap_open"] = bool(hdata)
            res["hwmap_title"] = (hdata.get("title") or hdata.get("name") or "") if hdata else ""
        return res

    @app.post("/api/static/save")
    def static_save(req: SaveReq):
        if not srv.static.meta:
            raise HTTPException(status_code=404, detail="尚未打开文件")
        if srv.static.busy():
            raise HTTPException(status_code=409, detail="静态引擎正在分析，请稍候")
        return srv._guard(srv.static.save_db, srv._static_save_path(req.path))

    @app.get("/api/static/functions")
    def static_functions(max: int = 60000):
        cap = builtins.max(1, builtins.min(int(max), srv.MAX_STATIC_FUNCTIONS))
        return srv._guard(srv.static.call, "functions", {"max": cap})

    @app.get("/api/static/disasm")
    def static_disasm(ea: int, max: int = 3000):
        cap = builtins.max(16, builtins.min(int(max), 12000))
        return srv._guard(srv.static.call, "disasm", {"ea": srv._static_ea(ea), "max": cap})

    @app.get("/api/static/cfg")
    def static_cfg(ea: int, max_bytes: int = 65536):
        if not srv.static.meta:
            raise HTTPException(status_code=400, detail="尚未打开文件")
        requested_ea = srv.reverse_core.parse_address(ea)
        if requested_ea is None:
            raise HTTPException(status_code=400, detail="入口地址无效")
        cap = builtins.max(16, builtins.min(int(max_bytes), srv.MAX_STATIC_CFG_BYTES))
        dis = srv._guard(srv.static.call, "disasm", {"ea": ea, "max": 256})
        if dis is None:
            dis = {}
        if not isinstance(dis, dict):
            raise HTTPException(status_code=502, detail="静态引擎返回了无效反汇编响应")
        start = srv.reverse_core.parse_address(dis.get("start"))
        if start is None:
            start = srv.reverse_core.parse_address(ea)
        if start is None:
            raise HTTPException(status_code=400, detail="入口地址无效")
        blob = srv._guard(srv.static.call, "hex", {"ea": start, "size": cap})
        if blob is None:
            blob = {}
        if not isinstance(blob, dict):
            raise HTTPException(status_code=502, detail="静态引擎返回了无效字节响应")
        raw_hex_value = blob.get("hex")
        if not isinstance(raw_hex_value, str) or not raw_hex_value.strip():
            raise HTTPException(status_code=502, detail="静态引擎未返回字节窗口")
        raw_hex = raw_hex_value.strip()
        if len(raw_hex) % 2 or len(raw_hex) > cap * 2:
            raise HTTPException(status_code=502, detail="静态引擎返回了无效字节窗口")
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise HTTPException(status_code=502, detail="静态引擎返回了非法字节窗口") from exc
        meta = srv.static.meta if isinstance(srv.static.meta, dict) else {}
        proc = str(meta.get("proc") or "").strip()
        proc_low = proc.lower()
        try:
            bits = int(meta.get("bits") or 0)
        except (TypeError, ValueError, OverflowError):
            bits = 0
        if proc_low in {"metapc", "x86", "x86-64", "x64", "amd64"}:
            arch = "x86-64" if bits >= 64 or proc_low in {"x86-64", "x64", "amd64"} else "x86"
        elif ("aarch64" in proc_low or "arm64" in proc_low
              or ("arm" in proc_low and (bits >= 64 or ":64:" in proc_low))):
            arch = "arm64"
        elif proc_low.startswith("arm") or "cortex" in proc_low:
            thumb = dis.get("thumb")
            if thumb is None:
                thumb = (start & 1 or "thumb" in proc_low or "v7-m" in proc_low
                         or (srv.reverse_core.parse_address(meta.get("entry")) or 0) & 1)
            arch = "thumb" if thumb else "arm"
        elif proc_low.startswith("superh") and meta.get("endian") in ("big", "little"):
            arch = "sh2eb" if meta["endian"] == "big" else "sh"
        elif proc_low.startswith("mips"):
            arch = ("mips64" if bits == 64 else "mips") + (
                "el" if proc_low in ("mipsl", "mipsel", "mips64el") or meta.get("endian") == "little" else ""
            )
        elif proc_low.startswith(("ppc", "powerpc")):
            arch = ("ppc64" if bits == 64 else "ppc") + ("le" if meta.get("endian") == "little" else "")
        elif "riscv" in proc_low or proc_low.startswith("rv"):
            arch = "riscv64" if bits >= 64 or "64" in proc_low else "riscv32"
        else:
            arch = proc or ("x86-64" if bits >= 64 else "x86")
        source_identity = ""
        try:
            identity = srv.pipeline._source_identity(meta.get("path") or "")
            if isinstance(identity, dict) and identity.get("digest"):
                source_identity = (
                    f"sha256:{identity['digest']}"
                    f":complete={bool(identity.get('complete'))}"
                    f":size={int(identity.get('size') or 0)}"
                )
        except Exception:
            source_identity = ""
        if not source_identity:
            source_identity = (
                "cfg-window-sha256:" + hashlib.sha256(raw).hexdigest()
                + f":start=0x{start:x}:size={len(raw)}:partial"
            )
        graph = srv.cfg_core.analyze_bytes(
            raw, arch=arch, base=start, entry=start,
            source=source_identity, max_bytes=cap,
            max_instructions=12000, max_blocks=4000, max_edges=12000,
        )
        graph["evidence_source"] = source_identity
        graph["function"] = {
            "ea": start,
            "name": str(dis.get("name") or "")[:256],
            "end": srv.reverse_core.parse_address(dis.get("end")),
        }
        graph["provider"] = {"name": "Ghidra bytes", "decoder": "TakeApart cfg_core"}
        return graph

    @app.get("/api/static/lookup")
    def static_lookup(name: str):
        return srv._guard(srv.static.call, "lookup", {"name": name})

    @app.get("/api/static/decompile")
    def static_decompile(ea: int):
        return srv._guard(srv.static.call, "decompile", {"ea": srv._static_ea(ea)})

    @app.get("/api/static/pseudo")
    def static_pseudo(ea: int, max: int = 1200, any: int = 0):
        cap = builtins.max(16, builtins.min(int(max), 12000))
        return srv._guard(srv.static.call, "pseudo", {"ea": srv._static_ea(ea), "max": cap, "any": bool(any)})

    @app.get("/api/static/xrefs")
    def static_xrefs(ea: int, dir: str = "to"):
        if str(dir or "").lower() not in ("to", "from"):
            raise HTTPException(status_code=400, detail="dir 只能是 to 或 from")
        return srv._guard(srv.static.call, "xrefs", {"ea": srv._static_ea(ea), "dir": dir})

    @app.get("/api/static/strings")
    def static_strings(min_len: int = 4, max: int = 20000):
        cap = builtins.max(1, builtins.min(int(max), srv.MAX_STATIC_STRINGS))
        min_cap = builtins.max(1, builtins.min(int(min_len), 256))
        return srv._guard(srv.static.call, "strings", {"min_len": min_cap, "max": cap})

    @app.get("/api/static/imports")
    def static_imports():
        return srv._guard(srv.static.call, "imports", {"max": srv.MAX_STATIC_IMPORTS})

    @app.get("/api/static/entries")
    def static_entries():
        return srv._guard(srv.static.call, "entries", {"max": srv.MAX_STATIC_ENTRIES})

    @app.get("/api/static/segments")
    def static_segments():
        return srv._guard(srv.static.call, "segments", {"max": srv.MAX_STATIC_SEGMENTS})

    @app.get("/api/static/hex")
    def static_hex(ea: int, size: int = 512):
        cap = builtins.max(1, builtins.min(int(size), srv.MAX_STATIC_CFG_BYTES))
        return srv._guard(srv.static.call, "hex", {"ea": srv._static_ea(ea), "size": cap})

    @app.get("/api/static/search")
    def static_search(pattern: str, max: int = 200):
        if len(pattern or "") > 8 * 1024 or any(ord(ch) < 32 and ch not in "\t\r\n" for ch in (pattern or "")):
            raise HTTPException(status_code=413, detail="搜索模式过长或包含控制字符")
        return srv._guard(srv.static.call, "search", {"pattern": pattern, "max": max})

    @app.post("/api/static/rename")
    def static_rename(req: RenameReq):
        if len(req.name or "") > 256 or any(ord(ch) < 32 for ch in (req.name or "")):
            raise HTTPException(status_code=413, detail="符号名过长或包含控制字符")
        return srv._guard(srv.static.call, "rename", {"ea": srv._static_ea(req.ea), "name": req.name})

    @app.post("/api/static/comment")
    def static_comment(req: CommentReq):
        if len(req.text or "") > 8192 or any(ord(ch) < 9 for ch in (req.text or "")):
            raise HTTPException(status_code=413, detail="注释过长或包含控制字符")
        return srv._guard(srv.static.call, "comment", {"ea": srv._static_ea(req.ea), "text": req.text})

    @app.get("/api/static/names")
    def static_names(max: int = 60000, filter: str = ""):
        cap = builtins.max(1, builtins.min(int(max), srv.MAX_STATIC_FUNCTIONS))
        if len(filter or "") > 256:
            raise HTTPException(status_code=413, detail="名称过滤条件过长")
        return srv._guard(srv.static.call, "names", {"max": cap, "filter": filter})

    @app.get("/api/static/rel")
    def static_rel(ea: int):
        return srv._guard(srv.static.call, "func_rel", {"ea": srv._static_ea(ea)})

    @app.get("/api/static/reverse")
    def static_reverse(ea: Optional[int] = None, depth: int = 3,
                       max_nodes: int = 80, max_edges: int = 240):
        if not srv.static.meta:
            raise HTTPException(status_code=400, detail="尚未打开文件")
        node_cap = max(1, min(int(max_nodes or 80), 500))
        edge_cap = max(1, min(int(max_edges or 240), 2000))
        depth_cap = max(0, min(int(depth or 3), 8))
        function_cap = min(srv.MAX_STATIC_FUNCTIONS, max(64, node_cap * 8))
        function_reply = srv._guard(srv.static.call, "functions", {"max": function_cap})
        if not isinstance(function_reply, dict):
            raise HTTPException(status_code=502, detail="静态引擎返回了无效函数列表")
        functions = function_reply.get("functions") or []
        if not isinstance(functions, list):
            raise HTTPException(status_code=502, detail="静态引擎返回了无效函数列表")
        functions = functions[:function_cap]
        by_ea = {}
        for row in functions:
            try:
                addr = srv.reverse_core.parse_address(row.get("ea")) if isinstance(row, dict) else None
            except Exception:
                addr = None
            if addr is not None:
                by_ea[addr] = row
        root = srv.reverse_core.parse_address(ea) if ea is not None else None
        if ea is not None and root is None:
            raise HTTPException(status_code=400, detail="根函数地址无效")
        if root is None:
            root = srv.reverse_core.parse_address((srv.static.meta or {}).get("entry"))
        if root not in by_ea and root is not None:
            for row in functions:
                start = srv.reverse_core.parse_address(row.get("ea")) if isinstance(row, dict) else None
                end = srv.reverse_core.parse_address(row.get("end")) if isinstance(row, dict) else None
                if start is not None and (end is None or start <= root < end):
                    root = start
                    break
        if root is None and functions:
            root = srv.reverse_core.parse_address(functions[0].get("ea"))
        if root is None:
            return srv.reverse_core.build_function_dossiers([], [], source=(srv.static.meta or {}).get("path") or "")

        queue = [(root, 0)]
        visited = set()
        relations = []
        truncated = False
        deadline = time.monotonic() + 15.0
        while queue and len(visited) < node_cap and time.monotonic() < deadline:
            current, level = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            try:
                rel = srv._guard(srv.static.call, "func_rel", {"ea": current})
            except Exception:
                continue
            if not isinstance(rel, dict):
                continue
            relations.append(rel)
            if level >= depth_cap:
                continue
            callees = rel.get("callees") or []
            if not isinstance(callees, (list, tuple)):
                continue
            for item in callees[:64]:
                endpoint = item.get("ea") if isinstance(item, dict) else item
                addr = srv.reverse_core.parse_address(endpoint)
                if addr is not None and addr not in visited:
                    queue.append((addr, level + 1))
            if len(visited) >= node_cap or time.monotonic() >= deadline:
                truncated = bool(queue)
        graph = srv.reverse_core.build_function_dossiers(
            functions, relations, source=(srv.static.meta or {}).get("path") or "",
            max_functions=function_cap, max_edges=edge_cap)
        graph["query"] = {
            "root_ea": f"0x{root:x}", "depth": depth_cap,
            "relations_queried": len(relations),
            "truncated": bool(truncated or graph.get("truncated")),
        }
        return graph

    @app.post("/api/static/patch")
    def static_patch(req: PatchReq):
        if not srv.static.meta:
            raise HTTPException(status_code=404, detail="尚未打开文件")
        if srv.static.busy():
            raise HTTPException(status_code=409, detail="静态引擎正在分析，请稍候")
        clean = re.sub(r"[^0-9a-fA-F]", "", req.bytes or "")
        if len(clean) == 0 or len(clean) % 2 or len(clean) // 2 > srv.MAX_STATIC_PATCH_BYTES:
            raise HTTPException(status_code=413, detail="补丁必须是偶数长度十六进制，且不超过 1 MiB")
        return srv._guard(srv.static.call, "patch", {"ea": srv._static_ea(req.ea), "bytes": clean, "file": req.file})

    @app.post("/api/static/export_c")
    def static_export_c(max: int = 2000):
        engine = srv.static
        target = engine.meta
        if not target:
            raise HTTPException(status_code=404, detail="尚未打开文件")
        if engine.busy():
            raise HTTPException(status_code=409, detail="静态分析正在进行，请稍候")
        source_path = str(target.get("path") or "program")

        def check_target():
            if (srv.static is not engine or engine.meta is not target or engine.busy()
                    or str(target.get("path") or "program") != source_path):
                raise HTTPException(409, "静态目标已变化，已取消导出")

        cap = builtins.max(1, builtins.min(int(max), srv.MAX_STATIC_FUNCTIONS))
        data = srv._guard(engine.call, "decompile_all", {"max": cap})
        check_target()
        if not isinstance(data, dict):
            raise HTTPException(status_code=502, detail="静态引擎返回了无效反编译导出")
        raw_items = data.get("items")
        if not isinstance(raw_items, list):
            raise HTTPException(status_code=502, detail="静态引擎返回了无效反编译函数列表")
        items = [row for row in raw_items[:cap] if isinstance(row, dict)]
        try:
            export_skipped = builtins.max(0, builtins.min(int(data.get("skipped", 0)), srv.MAX_STATIC_FUNCTIONS))
        except (TypeError, ValueError, OverflowError):
            export_skipped = 0
        export_truncated = bool(data.get("truncated")) or len(items) < len(raw_items)
        stem = re.sub(r"[^0-9A-Za-z_.-]", "_", Path(source_path).stem).strip("._") or "program"
        outdir = srv.DATA / "exports"
        outdir.mkdir(parents=True, exist_ok=True)
        out = outdir / f"{stem}_decompiled.c"
        generated = time.strftime("%Y-%m-%d %H:%M:%S")
        blocks = []
        export_fallback = 0

        def header():
            return (
                "// TakeApart 反编译导出（Ghidra 反编译器；失败函数用启发式伪 C 兜底）\n"
                f"// 源文件: {source_path}\n"
                f"// 架构: {data.get('proc') or '未知'} / {data.get('bits') or '?'} 位\n"
                f"// 函数: 导出 {len(blocks)} 个；反编译失败回落伪 C {export_fallback} 个；"
                f"跳过库/跳板函数 {export_skipped} 个"
                + ("；已达上限，其余未导出" if export_truncated else "")
                + f"\n// 生成: {generated}\n\n"
            ).encode("utf-8", "replace")

        body_size = 0
        for it in items:
            tag = "Ghidra" if it.get("source") == "decompiler" else "启发式伪C"
            try:
                ea = int(it.get("ea") or 0)
            except (TypeError, ValueError, OverflowError):
                ea = 0
            name = str(it.get("name") or "subroutine")[:256]
            text = str(it.get("text") or "")[:256 * 1024]
            block = (
                "// ============================================================\n"
                f"// 0x{ea:X}  {name}  [{tag}]\n"
                "// ============================================================\n"
                f"{text}\n"
            )
            encoded = (("\n" if blocks else "") + block).encode("utf-8", "replace")
            if body_size + len(encoded) > srv.MAX_EXPORT_TEXT_BYTES:
                export_truncated = True
                break
            blocks.append(encoded)
            export_fallback += it.get("source") != "decompiler"
            body_size += len(encoded)

        head = header()
        while len(head) + body_size > srv.MAX_EXPORT_TEXT_BYTES:
            if not blocks:
                raise HTTPException(413, "反编译导出超过 16 MiB 上限")
            body_size -= len(blocks.pop())
            export_fallback -= items[len(blocks)].get("source") != "decompiler"
            export_truncated = True
            head = header()
        fd, temp_name = tempfile.mkstemp(prefix=out.name + ".", suffix=".part", dir=str(outdir))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(head)
                fh.writelines(blocks)
                fh.flush()
                os.fsync(fh.fileno())
            transition = getattr(engine, "_transition", None)
            if transition is not None and not transition.acquire(False):
                raise HTTPException(409, "静态目标正在切换，已取消导出")
            try:
                check_target()
                os.replace(temp_name, out)
            finally:
                if transition is not None:
                    transition.release()
        except Exception:
            try:
                os.remove(temp_name)
            except OSError:
                pass
            raise
        return {
            "path": str(out), "size": len(head) + body_size, "count": len(blocks),
            "fallback": export_fallback, "skipped": export_skipped,
            "truncated": export_truncated, "decompiler": bool(data.get("decompiler")),
        }

    @app.post("/api/export")
    def export_text(req: ExportReq):
        name = re.sub(r"[^0-9A-Za-z_.-]", "_", os.path.basename(req.name or "")).strip("._") or "export"
        if not req.text:
            raise HTTPException(status_code=400, detail="导出内容为空")
        if len(req.text.encode("utf-8", "replace")) > srv.MAX_EXPORT_TEXT_BYTES:
            raise HTTPException(status_code=413, detail="导出内容超过 16 MiB 上限")
        outdir = srv.DATA / "exports"
        outdir.mkdir(parents=True, exist_ok=True)
        out = outdir / name
        fd, temp_name = tempfile.mkstemp(prefix=out.name + ".", suffix=".part", dir=str(outdir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(req.text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temp_name, out)
        except Exception:
            try:
                os.remove(temp_name)
            except OSError:
                pass
            raise
        return {"path": str(out), "size": out.stat().st_size}

    @app.get("/api/fs")
    def fs_list(path: str = ""):
        if not path.strip():
            drives = [f"{c}:\\" for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]
            return {"path": "", "parent": "", "drives": drives, "dirs": [], "files": []}
        try:
            p = Path(path).expanduser()
        except (OSError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="目录路径无效") from exc
        if p.is_file():
            p = p.parent
        if not p.exists() or not p.is_dir():
            raise HTTPException(status_code=404, detail=f"目录不存在: {p}")
        dirs, files = [], []
        try:
            entries = []
            with os.scandir(p) as it:
                for entry in it:
                    entries.append(entry)
                    if len(entries) >= 1200:
                        break
        except PermissionError:
            raise HTTPException(status_code=403, detail="没有访问权限")
        entries.sort(key=lambda x: (x.is_file(follow_symlinks=False), x.name.lower()))
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    dirs.append({"name": entry.name, "path": str(entry.path)})
                else:
                    st = entry.stat(follow_symlinks=False)
                    files.append({"name": entry.name, "path": str(entry.path), "size": st.st_size})
            except OSError:
                continue
            if len(dirs) + len(files) > 1200:
                break
        parent = str(p.parent) if p.parent != p else ""
        return {"path": str(p), "parent": parent, "drives": [], "dirs": dirs, "files": files}

    return {
        "_rootfs_directory": _rootfs_directory,
        "_safe_drop_name": _safe_drop_name,
        "_prune_drops": _prune_drops,
        "_drop_bytes": _drop_bytes,
        "static_open": static_open,
        "static_native_header": static_native_header,
        "static_native_analyze": static_native_analyze,
        "static_native_compare": static_native_compare,
        "fw_scan": fw_scan,
        "fw_deep": fw_deep,
        "fw_extract": fw_extract,
        "fw_uimage": fw_uimage,
        "fw_dtb": fw_dtb,
        "fw_strings": fw_strings,
        "fw_health": fw_health,
        "fw_diff": fw_diff,
        "static_status": static_status,
        "static_meta": static_meta,
        "upload_drop": upload_drop,
        "static_close": static_close,
        "static_mmio": static_mmio,
        "static_save": static_save,
        "static_functions": static_functions,
        "static_disasm": static_disasm,
        "static_cfg": static_cfg,
        "static_lookup": static_lookup,
        "static_decompile": static_decompile,
        "static_pseudo": static_pseudo,
        "static_xrefs": static_xrefs,
        "static_strings": static_strings,
        "static_imports": static_imports,
        "static_entries": static_entries,
        "static_segments": static_segments,
        "static_hex": static_hex,
        "static_search": static_search,
        "static_rename": static_rename,
        "static_comment": static_comment,
        "static_names": static_names,
        "static_rel": static_rel,
        "static_reverse": static_reverse,
        "static_patch": static_patch,
        "static_export_c": static_export_c,
        "export_text": export_text,
        "fs_list": fs_list,
    }
