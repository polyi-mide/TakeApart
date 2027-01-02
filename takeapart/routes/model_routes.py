"""Model analysis, editing, self-test, and bounded local runner routes."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional

from fastapi import Header, HTTPException

from .schemas import (
    ModelEditReq,
    ModelOpenReq,
    ModelPatchReq,
    ModelRunReq,
    ModelSelfTestReq,
    ModelTestCfgReq,
)

_MODEL_TEST_DEFAULTS = {
    "enabled": False, "command": "", "threads": 4,
    "ctx": 512, "max_tokens": 64, "timeout": 120,
}

# The model test is a one-shot local CLI operation.  Server-style runners can
# open a listener and Ollama may pull a missing model from the network, which
# contradicts the offline/local-only contract of this application.
_SAFE_MODEL_RUNNERS = {"llama-cli.exe", "main.exe", "llama-cli", "main"}
_RUNNER_MAX_ARGS = 64
_RUNNER_MAX_ARG_CHARS = 4096
_RUNNER_MAX_OUTPUT = 200 * 1024
_RUNNER_DENY_OPTIONS = (
    "--server", "--host", "--port", "--listen", "--endpoint", "--proxy",
    "--plugin", "--grammar-file", "--lora", "--lora-init-with-cpu",
    "--adapter", "--model-url", "--prompt-file", "--download", "--http",
    "--socket", "--rpc", "--api-key", "--auth", "--cert", "--key",
    "--hf-repo", "--hf-file", "--mmproj", "--image", "--audio",
    "--control-vector", "--vocab", "--chat-template-file", "--lookup",
)


def register(app, srv) -> dict:
    """Register ``/api/model/*`` routes and return handlers for module re-export."""

    def _model_cache_put(sid, path, key, data):
        slot = (sid, path)
        srv._model_cache.pop(slot, None)
        while len(srv._model_cache) >= 4:
            srv._model_cache.pop(next(iter(srv._model_cache)), None)
        srv._model_cache[slot] = (key, data)

    def _current_model_path() -> str:
        sid = srv.session_state.current_session_id()
        try:
            for (slot_sid, p) in reversed(list(srv._model_cache.keys())):
                if slot_sid == sid:
                    return str(p)
            for (_slot_sid, p) in reversed(list(srv._model_cache.keys())):
                return str(p)
        except Exception:
            pass
        mdata = getattr(srv.agent, "_model_data", None)
        if isinstance(mdata, dict) and mdata.get("path"):
            return str(mdata["path"])
        return ""

    @app.post("/api/model/open")
    @srv._heavy_gate(srv._MODEL_HEAVY_GATE, "已有模型分析任务正在运行，请稍候")
    def model_open(req: ModelOpenReq):
        p = srv._require_file(req.path)
        st = os.stat(p)
        if st.st_size > srv.MAX_MODEL_OPEN_BYTES:
            raise HTTPException(status_code=413, detail="模型文件超过 2 GiB 分析上限")
        sid = srv.session_state.current_session_id()
        key = srv.session_state.scoped_cache_key(p, session_id=sid)
        with srv._popup_scoped_task(req.popup_task, "model_open", workspace="model", target_path=p) as cancel:
            hit = srv._model_cache.get((sid, p))
            if hit and hit[0] == key:
                data = hit[1]
            else:
                try:
                    if srv.parse_worker.isolated_enabled():
                        data = srv.parse_worker.run_isolated("model_analyze", {"path": p})
                    else:
                        data = srv.modelfmt.analyze(p, cancel=cancel)
                except InterruptedError:
                    raise
                except Exception as e:
                    raise HTTPException(status_code=400, detail=f"模型解析失败: {e}")
                if cancel is not None and cancel.is_set():
                    raise InterruptedError("小窗任务已取消")
                _model_cache_put(sid, p, key, data)
            if not req.popup_task or getattr(srv.agent, "_model_data", None) is None:
                srv.agent._model_data = data
            return data

    def _model_close_impl():
        had = bool(srv._model_cache or getattr(srv.agent, "_model_data", None))
        srv._model_cache.clear()
        srv.agent.forget_model()
        srv._clear_pipeline_cache()
        if had:
            srv.lifecycle.trim_process_memory()
        return {"closed": True}

    @app.post("/api/model/close")
    def model_close():
        srv._model_runner_stop()
        deadline = time.monotonic() + srv._MODEL_CLOSE_GATE_WAIT
        while not srv._MODEL_HEAVY_GATE.acquire(blocking=False):
            if time.monotonic() >= deadline:
                raise HTTPException(status_code=429, detail="已有模型任务正在运行，请稍候")
            time.sleep(0.02)
        try:
            return srv._guard(srv._model_close_impl)
        finally:
            srv._MODEL_HEAVY_GATE.release()

    @app.post("/api/model/stop")
    def model_stop():
        return srv._model_runner_stop()

    @app.get("/api/model/probe")
    @srv._heavy_gate(srv._MODEL_HEAVY_GATE, "已有模型分析任务正在运行，请稍候")
    def model_probe(path: str = ""):
        p = srv._require_file(path)
        try:
            if srv.parse_worker.isolated_enabled():
                return srv.parse_worker.run_isolated("model_probe", {"path": p})
            return srv.modelfmt.probe(p)
        except FileNotFoundError as exc:
            raise HTTPException(404, "文件不存在") from exc
        except (OSError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc

    def _resolve_popup_task_param(popup_task, header_task):
        if isinstance(popup_task, str) and popup_task.strip():
            return popup_task.strip()
        if isinstance(header_task, str) and header_task.strip():
            return header_task.strip()
        return None

    @app.get("/api/model/hex")
    def model_hex(path: str = "", offset: int = 0, size: int = 512,
                  popup_task: Optional[str] = None,
                  x_takeapart_popup_task: Optional[str] = Header(None)):
        p = srv._require_file(path)
        if not 0 <= offset <= 0x7fffffffffffffff:
            raise HTTPException(400, "偏移超出范围")
        pt = _resolve_popup_task_param(popup_task, x_takeapart_popup_task)
        with srv._popup_scoped_task(pt, "model_hex", workspace="model", target_path=p, require_owner=False) as cancel:
            try:
                return srv.modelfmt.read_hex(p, offset, size, cancel=cancel)
            except InterruptedError:
                raise
            except FileNotFoundError as exc:
                raise HTTPException(404, "文件不存在") from exc
            except (OSError, ValueError) as exc:
                raise HTTPException(400, str(exc)) from exc

    @app.get("/api/model/strings")
    @srv._heavy_gate(srv._MODEL_HEAVY_GATE, "已有模型分析任务正在运行，请稍候")
    def model_strings(path: str = "", max_bytes: int = 8 * 1024 * 1024, limit: int = 3000,
                      popup_task: Optional[str] = None,
                      x_takeapart_popup_task: Optional[str] = Header(None)):
        p = srv._require_file(path)
        pt = _resolve_popup_task_param(popup_task, x_takeapart_popup_task)
        with srv._popup_scoped_task(pt, "model_strings", workspace="model", target_path=p, require_owner=False) as cancel:
            try:
                return srv.modelfmt.extract_strings(p, max_bytes, limit, cancel=cancel)
            except InterruptedError:
                raise
            except FileNotFoundError as exc:
                raise HTTPException(404, "文件不存在") from exc
            except (OSError, ValueError) as exc:
                raise HTTPException(400, str(exc)) from exc

    def _model_out_path(src, out_path):
        out = (out_path or "").strip().strip('"')
        if not out:
            raise HTTPException(status_code=400, detail="缺少输出路径")
        if len(out) > 4096 or any(ord(ch) < 32 for ch in out):
            raise HTTPException(status_code=400, detail="输出路径无效")
        if os.path.normcase(os.path.abspath(out)) == os.path.normcase(os.path.abspath(src)):
            raise HTTPException(status_code=400, detail="输出路径不能与原文件相同（原文件必须保留）")
        src_real = os.path.realpath(src)
        out_real = os.path.realpath(out)
        src_parent = os.path.dirname(src_real)
        allowed = [src_parent, str((srv.DATA / "models").resolve())]

        def _under(root):
            try:
                return os.path.commonpath([out_real, root]) == root
            except ValueError:
                return False

        if not any(_under(root) for root in allowed):
            raise HTTPException(status_code=400, detail="模型输出路径必须位于原文件目录或应用数据目录 models 内")
        if os.path.lexists(out):
            raise HTTPException(status_code=409, detail="输出文件已存在，请换一个新文件名，避免覆盖原文件")
        parent = os.path.dirname(out_real)
        if parent and not os.path.isdir(parent):
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError as e:
                raise HTTPException(status_code=400, detail=f"无法创建输出目录: {e}")
        return out

    def _model_edit_maps(req):
        fields = ("meta", "meta_delete", "tensor_rename", "tensor_delete")
        if any(len(getattr(req, name) or []) > srv.MAX_MODEL_EDIT_ITEMS for name in fields):
            raise HTTPException(status_code=413, detail=f"模型编辑条目超过 {srv.MAX_MODEL_EDIT_ITEMS} 项上限")
        total = 0
        for name in fields:
            for item in getattr(req, name) or []:
                try:
                    total += len(json.dumps(item, ensure_ascii=False))
                except (TypeError, ValueError):
                    raise HTTPException(status_code=400, detail="模型编辑项包含不可序列化数据")
                if total > srv.MAX_MODEL_EDIT_TEXT_BYTES:
                    raise HTTPException(status_code=413, detail="模型编辑文本总量超过 2 MiB 上限")
        meta = {}
        for item in req.meta or []:
            if not isinstance(item, dict) or "key" not in item:
                raise HTTPException(status_code=400, detail="元数据编辑项格式异常")
            meta[str(item["key"])] = item.get("value")
        meta_delete = [str(k) for k in (req.meta_delete or [])]
        rename = {}
        for item in req.tensor_rename or []:
            if not isinstance(item, dict) or not item.get("old") or not item.get("new"):
                raise HTTPException(status_code=400, detail="张量改名项格式异常")
            rename[str(item["old"])] = str(item["new"])
        tensor_delete = [str(n) for n in (req.tensor_delete or [])]
        return meta, meta_delete, rename, tensor_delete

    @app.post("/api/model/edit")
    @srv._heavy_gate(srv._MODEL_HEAVY_GATE, "已有模型编辑任务正在运行，请稍候")
    def model_edit(req: ModelEditReq):
        src = srv._require_file(req.path)
        if os.path.getsize(src) > srv.MAX_MODEL_OPEN_BYTES:
            raise HTTPException(status_code=413, detail="模型文件超过 2 GiB 编辑上限")
        out = _model_out_path(src, req.out_path)
        meta, meta_delete, rename, tensor_delete = _model_edit_maps(req)
        with srv._popup_scoped_task(req.popup_task, "model_edit", workspace="model", target_path=src) as cancel:
            fmt = srv.modelfmt.probe(src).get("format", "")
            if cancel is not None and cancel.is_set():
                raise InterruptedError("小窗任务已取消")
            try:
                if fmt == "gguf":
                    stats = srv.modelfmt.rewrite_gguf(src, out, meta, meta_delete, rename, tensor_delete)
                elif fmt == "safetensors":
                    stats = srv.modelfmt.rewrite_safetensors(src, out, meta, meta_delete, rename, tensor_delete)
                else:
                    raise HTTPException(status_code=400,
                                        detail="该格式暂不支持结构化编辑（可用字节补丁另存）")
                if cancel is not None and cancel.is_set():
                    raise InterruptedError("小窗任务已取消")
            except HTTPException:
                raise
            except InterruptedError:
                try:
                    os.remove(out)
                except OSError:
                    pass
                raise
            except Exception as e:
                try:
                    os.remove(out)
                except OSError:
                    pass
                raise HTTPException(status_code=400, detail=f"编辑失败: {e}")
            srv._model_cache.clear()
            if not req.popup_task:
                srv.agent.forget_model()
            report = srv.modelfmt.selftest(out, src, cancel=cancel)
            return {"ok": True, "out_path": out, "stats": stats, "selftest": report}

    @app.post("/api/model/patch")
    @srv._heavy_gate(srv._MODEL_HEAVY_GATE, "已有模型编辑任务正在运行，请稍候")
    def model_patch(req: ModelPatchReq):
        if len(req.patches or []) > srv.MAX_MODEL_PATCHES:
            raise HTTPException(status_code=413, detail=f"补丁条目超过 {srv.MAX_MODEL_PATCHES} 项上限")
        total_hex = 0
        for item in req.patches or []:
            if not isinstance(item, dict):
                raise HTTPException(status_code=400, detail="补丁项格式异常")
            raw_hex = str(item.get("hex") or "")
            if len(raw_hex) > srv.MAX_MODEL_PATCH_BYTES * 2 + 64:
                raise HTTPException(status_code=413, detail="单条补丁超过 16 MiB 上限")
            total_hex += len(re.sub(r"\s+", "", raw_hex.removeprefix("0x")))
            if total_hex > srv.MAX_MODEL_PATCH_BYTES * 2:
                raise HTTPException(status_code=413, detail="补丁总字节数超过 16 MiB 上限")
        src = srv._require_file(req.path)
        if os.path.getsize(src) > srv.MAX_MODEL_OPEN_BYTES:
            raise HTTPException(status_code=413, detail="模型文件超过 2 GiB 编辑上限")
        out = _model_out_path(src, req.out_path)
        with srv._popup_scoped_task(req.popup_task, "model_patch", workspace="model", target_path=src) as cancel:
            if cancel is not None and cancel.is_set():
                raise InterruptedError("小窗任务已取消")
            try:
                stats = srv.modelfmt.byte_patch(src, out, req.patches)
                if cancel is not None and cancel.is_set():
                    raise InterruptedError("小窗任务已取消")
            except InterruptedError:
                try:
                    os.remove(out)
                except OSError:
                    pass
                raise
            except Exception as e:
                try:
                    os.remove(out)
                except OSError:
                    pass
                raise HTTPException(status_code=400, detail=f"补丁失败: {e}")
            srv._model_cache.clear()
            if not req.popup_task:
                srv.agent.forget_model()
            report = srv.modelfmt.selftest(out, src, cancel=cancel)
            return {"ok": True, "out_path": out, "stats": stats, "selftest": report}

    @app.post("/api/model/selftest")
    @srv._heavy_gate(srv._MODEL_HEAVY_GATE, "已有模型自检任务正在运行，请稍候")
    def model_selftest(req: ModelSelfTestReq):
        src = srv._require_file(req.path)
        ref = (req.ref or "").strip()
        if ref:
            ref = srv._require_file(ref)
        with srv._popup_scoped_task(req.popup_task, "model_selftest", workspace="model", target_path=src, require_owner=False) as cancel:
            try:
                return srv.modelfmt.selftest(src, ref or None, cancel=cancel)
            except InterruptedError:
                raise
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"自检失败: {e}")

    def _bounded_model_test_int(value, default, minimum, maximum):
        if type(value) is not int:
            return int(default)
        return max(int(minimum), min(int(value), int(maximum)))

    def _load_model_test():
        cfg = dict(_MODEL_TEST_DEFAULTS)
        try:
            raw = json.loads(srv.MODEL_TEST_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                enabled = raw.get("enabled")
                if type(enabled) is bool:
                    cfg["enabled"] = enabled
                command = raw.get("command")
                if isinstance(command, str):
                    cfg["command"] = command.strip()[:4000]
                cfg["threads"] = _bounded_model_test_int(raw.get("threads"), 4, 1, 64)
                cfg["ctx"] = _bounded_model_test_int(raw.get("ctx"), 512, 64, 131072)
                cfg["max_tokens"] = _bounded_model_test_int(raw.get("max_tokens"), 64, 1, 4096)
                cfg["timeout"] = _bounded_model_test_int(raw.get("timeout"), 120, 5, 600)
        except Exception:
            pass
        return cfg

    def _save_model_test(cfg):
        srv.MODEL_TEST_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = srv.MODEL_TEST_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, srv.MODEL_TEST_PATH)

    def _detect_runners():
        found = {}
        for name, exe in (("llama_cli", "llama-cli"), ("llama_server", "llama-server"),
                          ("main", "main"), ("ollama", "ollama")):
            p = shutil.which(exe) or shutil.which(exe + ".exe")
            if p and os.path.isfile(p):
                found[name] = p
        bases = [srv.BASE / "vendor" / "llama.cpp" / "bin"]
        env_bin = os.environ.get("LLAMA_CPP_BIN", "").strip()
        if env_bin:
            bases.append(Path(srv._resolve_rel(env_bin)))
        for base in bases:
            if not base.is_dir():
                continue
            for exe in ("llama-cli.exe", "llama-server.exe", "main.exe"):
                p = base / exe
                if p.is_file():
                    key = exe.split(".")[0].replace("-", "_")
                    found.setdefault(key, str(p))
        return found

    def _split_cmd(cmd):
        tokens, cur, in_quote, has = [], [], False, False
        i = 0
        while i < len(cmd):
            ch = cmd[i]
            if ch == '"':
                if in_quote and i + 1 < len(cmd) and cmd[i + 1] == '"':
                    cur.append('"')
                    i += 2
                    continue
                in_quote = not in_quote
                has = True
            elif ch in " \t" and not in_quote:
                if cur or has:
                    tokens.append("".join(cur))
                    cur, has = [], False
            else:
                cur.append(ch)
            i += 1
        if in_quote:
            raise HTTPException(status_code=400, detail="运行器命令引号不闭合")
        if cur or has:
            tokens.append("".join(cur))
        return tokens

    def _expand_runner(cfg, model, prompt, inp):
        template = (cfg.get("command") or "").strip()
        if not template:
            raise HTTPException(status_code=400, detail="未配置运行器命令")
        if "{model}" not in template:
            raise HTTPException(status_code=400, detail="运行器命令缺少 {model} 占位符")
        tokens = _split_cmd(template)
        repl = {
            "{model}": model, "{prompt}": prompt or "", "{input}": inp or "",
            "{max_tokens}": str(cfg.get("max_tokens", 64)),
            "{ctx}": str(cfg.get("ctx", 512)),
            "{threads}": str(cfg.get("threads", 4)),
        }
        argv = []
        for t in tokens:
            for k, v in repl.items():
                t = t.replace(k, v)
            argv.append(t)
        if os.name == "nt" and argv and "/" in argv[0]:
            argv[0] = argv[0].replace("/", "\\")
        return argv

    def _runner_executable(argv):
        if not argv:
            raise HTTPException(status_code=400, detail="运行器命令为空")
        raw = str(argv[0] or "").strip()
        resolved = shutil.which(raw) if not os.path.dirname(raw) else raw
        if not resolved or not os.path.isfile(resolved):
            raise HTTPException(status_code=400, detail=f"找不到运行器: {raw}")
        path = Path(resolved).resolve()
        if path.name.lower() not in _SAFE_MODEL_RUNNERS:
            raise HTTPException(status_code=403,
                                detail="只允许本地一次性 llama.cpp CLI 运行器，已拒绝服务型、联网型或任意脚本")
        vendor_root = (srv.BASE / "vendor" / "llama.cpp" / "bin").resolve()
        detected = {Path(x).resolve() for x in srv._detect_runners().values() if x}
        if path not in detected and not (path == vendor_root / path.name):
            raise HTTPException(status_code=403, detail="运行器不在已探测的可信路径中")
        return str(path)

    def _validate_runner_argv(argv):
        if len(argv) > _RUNNER_MAX_ARGS:
            raise HTTPException(status_code=400, detail="运行器参数过多")
        runner_name = os.path.basename(str(argv[0] or "")).lower() if argv else ""
        if runner_name not in _SAFE_MODEL_RUNNERS:
            raise HTTPException(status_code=403,
                                detail="只允许本地一次性 llama.cpp CLI 运行器")
        if runner_name in ("ollama.exe", "ollama"):
            if len(argv) < 2 or str(argv[1]).strip().lower() != "run":
                raise HTTPException(status_code=403,
                                    detail="Ollama 试跑只允许 run 子命令，已拒绝下载或服务管理操作")
        for arg in argv:
            value = str(arg or "")
            if len(value) > _RUNNER_MAX_ARG_CHARS:
                raise HTTPException(status_code=400, detail="运行器单个参数过长")
            low = value.strip().lower()
            if low.startswith(_RUNNER_DENY_OPTIONS):
                raise HTTPException(status_code=403,
                                    detail="运行器参数包含网络、插件或外部加载选项，已拒绝")

    def _runner_public_argv(argv):
        out = []
        for i, value in enumerate(argv):
            value = str(value or "")
            if i == 0:
                out.append(os.path.basename(value))
            elif value.startswith("-"):
                out.append(value.split("=", 1)[0][:160])
            else:
                out.append("<arg>")
        return out

    def _runner_input_path(src, inp):
        if not inp:
            return ""
        try:
            p = Path(inp).expanduser().resolve()
        except (OSError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="输入文件路径无效") from exc
        if not p.is_file():
            raise HTTPException(status_code=404, detail=f"输入文件不存在: {inp}")
        try:
            src_root = Path(src).expanduser().resolve().parent
        except (OSError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="模型路径无效") from exc
        data_root = srv.DATA.resolve()
        try:
            p.relative_to(src_root)
            return str(p)
        except ValueError:
            try:
                p.relative_to(data_root)
                return str(p)
            except ValueError:
                raise HTTPException(status_code=403,
                                    detail="试跑输入必须与模型同目录或位于应用数据目录下")

    @app.get("/api/model/runtimes")
    def model_runtimes():
        return {"cfg": _load_model_test(), "detected": _detect_runners()}

    @app.post("/api/model/testcfg")
    def model_testcfg(req: ModelTestCfgReq):
        cfg = {
            "enabled": bool(req.enabled),
            "command": (req.command or "").strip()[:4000],
            "threads": max(1, min(int(req.threads or 4), 64)),
            "ctx": max(64, min(int(req.ctx or 512), 131072)),
            "max_tokens": max(1, min(int(req.max_tokens or 64), 4096)),
            "timeout": max(5, min(int(req.timeout or 120), 600)),
        }
        try:
            _save_model_test(cfg)
        except OSError as e:
            raise HTTPException(status_code=500, detail=f"保存试跑配置失败: {e}")
        return cfg

    def _model_run_impl(req: ModelRunReq, *, token=None, cancel=None):
        srv._model_runner_cancelled(cancel)
        src = srv._require_file(req.path)
        try:
            probe_info = srv.modelfmt.probe(src)
        except Exception:
            probe_info = {}
        probed_fmt = str((probe_info or {}).get("format") or "").lower()
        if probed_fmt in ("pickle", "torch_zip"):
            raise HTTPException(
                status_code=403,
                detail="已拒绝运行 Pickle / PyTorch 检查点：反序列化可执行任意代码，仅允许静态字节码审计，请优先使用 SafeTensors 或 GGUF",
            )
        if probed_fmt and probed_fmt not in ("gguf", "ggml", "unknown"):
            raise HTTPException(
                status_code=403,
                detail=f"当前一次性本地试跑仅允许 GGUF/GGML 模型，已拒绝 {probed_fmt} 格式（不可信载荷请走静态审计）",
            )
        cfg = srv._load_model_test()
        if not cfg.get("enabled"):
            raise HTTPException(status_code=409, detail="试跑功能未启用（默认关闭，请在模型分析 → 试跑中打开）")
        prompt = (req.prompt or "")[:20000]
        inp = _runner_input_path(src, (req.input or "").strip().strip('"'))
        src = str(Path(src).expanduser().resolve())
        argv = srv._expand_runner(cfg, src, prompt, inp)
        exe = srv._runner_executable(argv)
        argv[0] = exe
        srv._validate_runner_argv(argv)
        run_timeout = max(5, min(int(cfg.get("timeout", 120) or 120), 600))
        t0 = time.monotonic()
        creation = (0x08000000 | 0x00000200) if os.name == "nt" else 0
        safe_env = {}
        for key in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA"):
            if os.environ.get(key):
                safe_env[key] = os.environ[key]
        safe_env["PATH"] = str(Path(exe).parent)
        srv._model_runner_cancelled(cancel)
        try:
            with tempfile.TemporaryDirectory(prefix="takeapart_runner_", dir=str(srv.DATA)) as run_dir:
                proc = subprocess.Popen(
                    argv, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    cwd=run_dir, env=safe_env,
                    creationflags=creation,
                    start_new_session=(os.name != "nt"),
                )
                if not srv._model_runner_set_process(token, proc):
                    srv.lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
                    raise HTTPException(status_code=409, detail="模型试跑已取消")
                srv.lifecycle.track(proc)
                output = bytearray()
                output_truncated = [False]

                def drain_output():
                    try:
                        while proc.stdout is not None:
                            chunk = proc.stdout.read(64 * 1024)
                            if not chunk:
                                break
                            room = _RUNNER_MAX_OUTPUT - len(output)
                            if room > 0:
                                output.extend(chunk[:room])
                            if len(chunk) > max(0, room):
                                output_truncated[0] = True
                    except (OSError, ValueError):
                        pass

                reader = threading.Thread(target=drain_output, name="model-runner-output", daemon=True)
                reader.start()
                try:
                    try:
                        proc.wait(timeout=run_timeout)
                    except subprocess.TimeoutExpired:
                        srv.lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
                        raise HTTPException(status_code=504,
                                            detail=f"运行超时（{run_timeout}s），已终止运行器")
                finally:
                    try:
                        reader.join(timeout=2.0)
                    finally:
                        if proc.stdout is not None:
                            try:
                                proc.stdout.close()
                            except OSError:
                                pass
                        try:
                            still_alive = proc.poll() is None
                        except Exception:
                            still_alive = False
                        if still_alive:
                            srv.lifecycle.track(proc)
                        else:
                            srv.lifecycle.untrack(proc)
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"运行器启动失败: {e}")
        text = bytes(output).decode("utf-8", "replace")
        if output_truncated[0]:
            text += "\n…[运行器输出已截断]"
        return {
            "ok": proc.returncode == 0, "code": proc.returncode,
            "elapsed": round(time.monotonic() - t0, 2),
            "runner": os.path.basename(argv[0]),
            "argv": _runner_public_argv(argv),
            "output": text,
        }

    @app.post("/api/model/run")
    @srv._heavy_gate(srv._MODEL_HEAVY_GATE, "已有模型任务正在运行，请稍候")
    def model_run(req: ModelRunReq):
        if not srv._MODEL_RUN_LOCK.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="已有模型试跑任务正在运行，请稍候")
        try:
            token, cancel, _ = srv._model_runner_begin(req.popup_task)
            try:
                return srv._model_run_impl(req, token=token, cancel=cancel)
            finally:
                srv._model_runner_finish(token)
        finally:
            srv._MODEL_RUN_LOCK.release()

    return {
        "_model_cache_put": _model_cache_put,
        "_current_model_path": _current_model_path,
        "_model_close_impl": _model_close_impl,
        "_resolve_popup_task_param": _resolve_popup_task_param,
        "_model_out_path": _model_out_path,
        "_model_edit_maps": _model_edit_maps,
        "_bounded_model_test_int": _bounded_model_test_int,
        "_load_model_test": _load_model_test,
        "_save_model_test": _save_model_test,
        "_detect_runners": _detect_runners,
        "_split_cmd": _split_cmd,
        "_expand_runner": _expand_runner,
        "_runner_executable": _runner_executable,
        "_validate_runner_argv": _validate_runner_argv,
        "_runner_public_argv": _runner_public_argv,
        "_runner_input_path": _runner_input_path,
        "_model_run_impl": _model_run_impl,
        "model_open": model_open,
        "model_close": model_close,
        "model_stop": model_stop,
        "model_probe": model_probe,
        "model_hex": model_hex,
        "model_strings": model_strings,
        "model_edit": model_edit,
        "model_patch": model_patch,
        "model_selftest": model_selftest,
        "model_runtimes": model_runtimes,
        "model_testcfg": model_testcfg,
        "model_run": model_run,
    }
