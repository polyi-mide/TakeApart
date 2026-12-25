"""本地小模型（llama.cpp + Qwen2.5-0.5B-Instruct）的下载、启动与推理。

整个模型与运行时都留在本机：样例、反编译结果不会离开这台机器。
首次使用由界面或 scripts/fetch-llm.ps1 下载到 vendor/llm（模型约 0.5GB），
之后完全离线可用。0.5B 只适合简单问答与短片段解释，复杂分析仍建议用云端 API。

对外只暴露 LocalLLM：status / prepare / ensure / chat / stop / shutdown。
"""

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from urllib import error as urlerror
from urllib import request as urlrequest

from . import lifecycle

MODEL_NAME = "qwen2.5-0.5b-instruct-q4_k_m.gguf"
MODEL_LABEL = "Qwen2.5-0.5B-Instruct Q4_K_M"
MODEL_SIZE_HINT = "约 0.5GB"
MODEL_MAGIC = b"GGUF"
# 官方仓库（Qwen/Qwen2.5-0.5B-Instruct-GGUF）记录的文件大小与 SHA-256，下载后据此校验
MODEL_SIZE = 491400032
MODEL_SHA256 = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
UA = "TakeApart/1.0 (+local-llm)"

MODEL_URLS = [
    "https://modelscope.cn/models/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/master/" + MODEL_NAME,
    "https://hf-mirror.com/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/" + MODEL_NAME,
    "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/" + MODEL_NAME,
]

SERVER_ZIP_API = "https://api.github.com/repos/ggml-org/llama.cpp/releases/latest"
GH_MIRRORS = ("https://ghproxy.net/", "https://gh-proxy.com/")


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def _log_tail(path, limit=1200):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - limit))
            data = f.read(limit)
    except OSError:
        return ""
    return data.decode("utf-8", "replace").strip()


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class LocalLLM:
    def __init__(self, base_dir, data_dir=None):
        self.base_dir = Path(base_dir)
        self.data_dir = Path(data_dir or (self.base_dir / "data"))
        self.llm_dir = self.base_dir / "vendor" / "llm"
        self.server_exe = self.llm_dir / "llama-server.exe"
        self.model_path = self.llm_dir / "models" / MODEL_NAME
        self.log_path = self.data_dir / "logs" / "llm.log"
        self.lock = threading.RLock()
        self._proc = None
        self._port = 0
        self._prep = {}
        self._last_error = ""
        self._server_digest = ""
        self._shutting_down = False

    # ---------------- 状态 ----------------
    def _has_files(self):
        return self.server_exe.is_file() and self.model_path.is_file()

    def _alive(self):
        p = self._proc
        return bool(p is not None and p.poll() is None)

    def status(self):
        with self.lock:
            prep = dict(self._prep or {})
            running = self._alive()
            port = self._port if running else 0
            err = self._last_error
        ready = self._has_files()
        if running:
            label = f"{MODEL_LABEL} · 本地运行中"
        elif ready:
            label = f"{MODEL_LABEL} · 本地已下载"
        else:
            label = "本地模型未下载"
        if ready:
            hint = ""
        elif prep.get("running"):
            hint = "正在下载本地模型…"
        else:
            hint = "点“下载并启动”获取 llama.cpp 运行时与 0.5B 模型（" + MODEL_SIZE_HINT + "，仅首次）"
        return {
            "provider": "local",
            "ready": ready,
            "running": running,
            "port": port,
            "base_url": f"http://127.0.0.1:{port}/v1" if running else "",
            "model": MODEL_LABEL,
            "size": MODEL_SIZE_HINT,
            "label": label,
            "hint": hint,
            "error": err,
            "download": {
                "active": bool(prep.get("running")),
                "phase": prep.get("phase") or "",
                "progress": int(prep.get("progress") or 0),
                "detail": prep.get("detail") or "",
            },
        }

    def _set_prep(self, **kw):
        with self.lock:
            cur = dict(self._prep or {})
            cur.update(kw)
            self._prep = cur

    # ---------------- 下载 ----------------
    def prepare(self):
        with self.lock:
            if self._prep.get("running"):
                return self.status()
            self._last_error = ""
            self._prep = {"running": True, "phase": "check", "progress": 0,
                          "detail": "检查本地文件…"}
            threading.Thread(target=self._prepare_job, name="llm-prepare",
                             daemon=True).start()
        return self.status()

    def _prepare_job(self):
        try:
            if not self.server_exe.is_file():
                self._set_prep(phase="server", progress=2, detail="下载 llama.cpp 运行时…")
                self._install_server()
            if not self._valid_model():
                self._set_prep(phase="model", progress=10, detail="下载模型（" + MODEL_SIZE_HINT + "）…")
                self._install_model()
            self._ensure_licenses()
            self._set_prep(phase="start", progress=96, detail="启动本地模型…")
            self.ensure()
            self._set_prep(running=False, phase="done", progress=100, detail="本地模型已就绪")
        except Exception as e:
            self._last_error = str(e)
            self._set_prep(running=False, error=str(e), detail=f"准备失败：{e}")

    def _download(self, urls, dest, label, on_progress=None):
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_name(dest.name + ".part")
        last = None
        for url in urls:
            if not url:
                continue
            try:
                req = urlrequest.Request(url, headers={"User-Agent": UA})
                with urlrequest.urlopen(req, timeout=60) as resp:
                    total = int(resp.headers.get("Content-Length") or 0)
                    done = 0
                    last_tick = 0
                    with open(part, "wb") as f:
                        while True:
                            chunk = resp.read(1 << 20)
                            if not chunk:
                                break
                            f.write(chunk)
                            done += len(chunk)
                            if on_progress and (done - last_tick >= (4 << 20) or done == total):
                                last_tick = done
                                on_progress(done, total)
                    if on_progress:
                        on_progress(done, total or done)
                if done < (256 << 10):
                    raise RuntimeError(f"下载内容过小（{done} 字节），可能不是有效文件")
                part.replace(dest)
                return dest
            except Exception as e:
                last = e
                try:
                    part.unlink()
                except OSError:
                    pass
        raise RuntimeError(f"{label}下载失败：{last}")

    def _server_zip_urls(self):
        self._server_digest = ""
        env = os.environ.get("TAKEAPART_LLM_SERVER_ZIP", "").strip()
        if env:
            return [env]
        urls = self._server_zip_urls_api()
        if not urls:
            urls = self._server_zip_urls_nightly()
        if not urls:
            raise RuntimeError(
                "未找到 llama.cpp 的 Windows CPU 包；可手动下载 win-cpu-x64.zip 并解压到 vendor/llm")
        return urls

    def _server_zip_urls_api(self):
        req = urlrequest.Request(SERVER_ZIP_API, headers={
            "User-Agent": UA, "Accept": "application/vnd.github+json"})
        try:
            with urlrequest.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            return []
        urls = []
        for asset in data.get("assets") or []:
            name = str(asset.get("name") or "")
            if "win-cpu-x64" not in name or not name.lower().endswith(".zip"):
                continue
            url = str(asset.get("browser_download_url") or "")
            if url:
                urls.append(url)
                urls.extend(m + url for m in GH_MIRRORS)
                # 发布页记录的摘要，下载后据此校验（经镜像站下载的文件同样要过）
                self._server_digest = str(asset.get("digest") or "")
        return urls

    def _server_zip_urls_nightly(self):
        # 新版 llama.cpp 把二进制放在 nightly 构建里，latest release 只放一个
        # nightly-tag.txt（内容形如 b12977）；API 被限流时走这条路径。
        try:
            req = urlrequest.Request("https://github.com/ggml-org/llama.cpp/releases/latest",
                                     headers={"User-Agent": UA})
            with urlrequest.urlopen(req, timeout=20) as resp:
                tag = resp.geturl().rstrip("/").rsplit("/", 1)[-1]
            url = (f"https://github.com/ggml-org/llama.cpp/releases/download/{tag}/"
                   "nightly-tag.txt")
            with urlrequest.urlopen(urlrequest.Request(url, headers={"User-Agent": UA}),
                                    timeout=20) as resp:
                build = resp.read().decode("utf-8", "replace").strip()
        except Exception:
            return []
        if not build.startswith("b"):
            return []
        name = f"llama-{build}-bin-win-cpu-x64.zip"
        base = f"https://github.com/ggml-org/llama.cpp/releases/download/{build}/{name}"
        self._server_digest = self._asset_digest(build, name)
        return [base] + [m + base for m in GH_MIRRORS]

    def _asset_digest(self, tag, name):
        """GitHub 发布页记录的文件摘要（sha256:…）；拿不到时返回空串。"""
        try:
            req = urlrequest.Request(
                f"https://api.github.com/repos/ggml-org/llama.cpp/releases/tags/{tag}",
                headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
            with urlrequest.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            return ""
        for asset in data.get("assets") or []:
            if asset.get("name") == name:
                return str(asset.get("digest") or "")
        return ""

    def _install_server(self):
        urls = self._server_zip_urls()
        cache = self.data_dir / "cache"
        zip_path = cache / "llama-server.zip"

        def prog(done, total):
            pct = int(done * 8 / total) if total else 3
            self._set_prep(progress=max(2, min(9, pct)),
                           detail=f"下载 llama.cpp 运行时 {done >> 20} MB…")

        self._download(urls, zip_path, "llama.cpp 运行时", prog)
        if self._server_digest:
            self._set_prep(progress=9, detail="校验 llama.cpp 运行时…")
            if "sha256:" + _sha256(zip_path) != self._server_digest.lower():
                zip_path.unlink(missing_ok=True)
                raise RuntimeError(
                    "llama.cpp 运行时校验失败（SHA-256 与 GitHub 发布页不一致），已删除，请重试")
        self._set_prep(progress=9, detail="解压 llama.cpp 运行时…")
        self.llm_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zip_path) as z:
            names = z.namelist()
            hit = next((n for n in names if n.lower().endswith("llama-server.exe")), None)
            if not hit:
                raise RuntimeError("运行时压缩包里没有 llama-server.exe")
            prefix = hit[:hit.rfind("/") + 1]
            for n in names:
                if n.endswith("/"):
                    continue
                if prefix and not n.startswith(prefix):
                    continue
                rel = n[len(prefix):]
                if not rel or rel.startswith(".."):
                    continue
                base = rel.rsplit("/", 1)[-1].lower()
                # 只保留 llama-server 及其运行期依赖，避免把 cli/bench/quantize 等工具一起塞进来
                keep = (base == "llama-server.exe" or base.startswith("license")
                        or (base.endswith(".dll")
                            and not (base.endswith("-impl.dll")
                                     and base != "llama-server-impl.dll")))
                if not keep:
                    continue
                out = self.llm_dir / rel
                out.parent.mkdir(parents=True, exist_ok=True)
                with z.open(n) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        try:
            zip_path.unlink()
        except OSError:
            pass
        if not self.server_exe.is_file():
            raise RuntimeError("llama-server.exe 解压失败")

    def _valid_model(self):
        # 只认官方那一个文件：大小 + 魔数 + SHA-256
        try:
            if self.model_path.stat().st_size != MODEL_SIZE:
                return False
            with open(self.model_path, "rb") as f:
                if f.read(4) != MODEL_MAGIC:
                    return False
        except OSError:
            return False
        return _sha256(self.model_path) == MODEL_SHA256

    def _install_model(self):
        env = os.environ.get("TAKEAPART_LLM_MODEL", "").strip()
        urls = [env] if env else list(MODEL_URLS)

        def prog(done, total):
            if total:
                pct = 10 + int(done * 84 / total)
                detail = f"下载模型 {done >> 20} MB / {total >> 20} MB（{MODEL_LABEL}）"
            else:
                pct = 10 + min(80, done >> 23)
                detail = f"下载模型 {done >> 20} MB…"
            self._set_prep(progress=max(10, min(94, pct)), detail=detail)

        self._download(urls, self.model_path, "本地模型", prog)
        if not self._valid_model():
            try:
                self.model_path.unlink()
            except OSError:
                pass
            raise RuntimeError("模型文件校验失败（大小或 SHA-256 与官方文件不一致），已删除，请重试")
        self._set_prep(progress=95, detail="模型下载完成")

    def _ensure_licenses(self):
        """把 llama.cpp 与 Qwen 的许可证随模型一起落到 vendor/llm。"""
        try:
            models = self.model_path.parent
            models.mkdir(parents=True, exist_ok=True)
            pairs = [
                (self.base_dir / "LICENSES" / "llama.cpp-LICENSE.txt",
                 self.llm_dir / "LICENSE-llama.cpp"),
                (self.base_dir / "LICENSES" / "Apache-2.0.txt",
                 models / "LICENSE-Qwen2.5.txt"),
            ]
            for src, dst in pairs:
                if src.is_file() and not dst.is_file():
                    shutil.copyfile(src, dst)
            notice = models / "NOTICE.md"
            if not notice.is_file():
                notice.write_text(
                    "本地模型许可证说明\n\n"
                    "- 模型：Qwen2.5-0.5B-Instruct（GGUF Q4_K_M），阿里云通义千问团队，Apache-2.0。\n"
                    "  来源：https://modelscope.cn/models/Qwen/Qwen2.5-0.5B-Instruct-GGUF\n"
                    "- 运行时：llama.cpp（MIT，ggml authors）。\n"
                    "许可证全文分别见同目录 LICENSE-Qwen2.5.txt 与上一级 LICENSE-llama.cpp。\n",
                    encoding="utf-8")
        except OSError:
            pass

    # ---------------- 启动 / 推理 ----------------
    def ensure(self, timeout=120):
        with self.lock:
            if self._shutting_down:
                raise RuntimeError("程序正在退出，跳过启动本地模型")
            if self._alive():
                return self.status()
        if not self._has_files():
            raise RuntimeError("本地模型未下载：请到“分析助手 → 大脑设置 → 本地模型”点“下载并启动”")
        if not self._valid_model():
            raise RuntimeError("本地模型文件校验失败（非官方文件或已损坏）：请删除 vendor\\llm\\models 后重新下载")
        port = _free_port()
        threads = max(2, min(6, (os.cpu_count() or 4) // 2 or 2))
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if self.log_path.exists() and self.log_path.stat().st_size > 8 * 1024 * 1024:
                self.log_path.unlink()
        except OSError:
            pass
        cmd = [str(self.server_exe), "-m", str(self.model_path),
               "--host", "127.0.0.1", "--port", str(port),
               "-c", "4096", "-t", str(threads), "-b", "512", "--no-warmup"]
        with self.lock:
            if self._shutting_down:
                raise RuntimeError("程序正在退出，跳过启动本地模型")
            logf = open(self.log_path, "ab")
            try:
                proc = subprocess.Popen(
                    cmd, cwd=str(self.llm_dir), stdin=subprocess.DEVNULL,
                    stdout=logf, stderr=subprocess.STDOUT,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            finally:
                logf.close()
            self._proc = proc
            self._port = port
            self._last_error = ""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                self._last_error = "llama-server 启动失败：" + (_log_tail(self.log_path) or "无日志")
                with self.lock:
                    self._proc = None
                    self._port = 0
                raise RuntimeError(self._last_error)
            try:
                with urlrequest.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                    if r.status == 200:
                        return self.status()
            except Exception:
                pass
            time.sleep(0.4)
        self.stop()
        raise RuntimeError(f"本地模型启动超时（{timeout} 秒），详见 {self.log_path}")

    def chat(self, messages, temperature=0.2, max_tokens=512, timeout=300):
        self.ensure()
        with self.lock:
            port = self._port
        body = {"model": "local", "messages": messages, "stream": False,
                "temperature": float(temperature), "max_tokens": int(max_tokens)}
        req = urlrequest.Request(
            f"http://127.0.0.1:{port}/v1/chat/completions",
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer local"})
        try:
            with urlrequest.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except urlerror.HTTPError as e:
            raise RuntimeError(f"本地模型推理失败 HTTP {e.code}")
        except Exception as e:
            raise RuntimeError(f"本地模型推理失败：{e}")
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("本地模型返回为空")
        return str((choices[0].get("message") or {}).get("content") or "").strip()

    def stop(self):
        with self.lock:
            proc = self._proc
            self._proc = None
            self._port = 0
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                pass
            if proc.poll() is None:
                lifecycle.kill_tree(proc, timeout=3.0, wait=1.0)
        return self.status()

    def shutdown(self):
        self._shutting_down = True
        try:
            self.stop()
        except Exception:
            pass


def main(argv=None):
    ap = argparse.ArgumentParser(description="下载并启动 TakeApart 本地小模型（llama.cpp + Qwen2.5-0.5B）")
    ap.add_argument("--status", action="store_true", help="查看状态")
    ap.add_argument("--prepare", action="store_true", help="下载（如缺失）并启动")
    ap.add_argument("--stop", action="store_true", help="停止本地模型进程")
    ap.add_argument("--root", default="", help="TakeApart 根目录（默认按脚本位置推断）")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    llm = LocalLLM(root)
    if args.prepare:
        llm.prepare()
        last = -1
        while True:
            st = llm.status()
            dl = st["download"]
            if dl["progress"] != last:
                last = dl["progress"]
                print(f"[{last:3d}%] {dl['detail']}")
            if not dl["active"]:
                break
            time.sleep(1.0)
        st = llm.status()
        if st["error"]:
            print("失败：" + st["error"])
            return 1
    if args.stop:
        llm.stop()
    st = llm.status()
    print(json.dumps({k: st[k] for k in ("ready", "running", "port", "label", "error")},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
