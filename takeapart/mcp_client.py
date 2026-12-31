"""极简 MCP stdio 客户端。

不依赖任何第三方 MCP SDK：按 JSON-RPC 2.0 在子进程 stdin/stdout 上
逐行收发，支持 initialize / tools/list / tools/call，用于接入 REA 之类
的外部分析工具。配置保存在 TakeApart 应用数据目录的 mcp.json，可随时增删服务。
"""

import json
import math
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

from . import lifecycle

PROTOCOL_VERSION = "2024-11-05"
MAX_TEXT = 60000
MAX_RPC_LINE_BYTES = 8 * 1024 * 1024
MAX_MCP_TOOLS = 2000
MAX_TOOL_SCHEMA_BYTES = 512 * 1024
MAX_CONTENT_ITEMS = 256
MAX_CONTENT_BYTES = 8 * 1024 * 1024
MAX_MCP_START_SECONDS = 120.0
MAX_MCP_RPC_SECONDS = 600.0
# A single MCP provider is an external process with one stdin/stdout pipe.
# Keep only a small number of tool calls in flight so a token holder cannot
# park an arbitrary number of API worker threads on a slow provider.
MAX_MCP_CONCURRENT_CALLS = 4
_MCP_INHERITED_ENV = frozenset({
    "PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR", "TEMP", "TMP",
    "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "PROGRAMDATA",
    "PYTHONIOENCODING", "NO_COLOR", "LANG", "LC_ALL",
})


ROOT_TOKEN = "${ROOT}"


def _expand(value, base_dir):
    """把配置里的 ${ROOT} 与相对路径解析成当前程序目录下的绝对路径。"""
    text = str(value or "").strip()
    if not text:
        return ""
    text = text.replace(ROOT_TOKEN, str(base_dir))
    text = os.path.expanduser(text)
    if not os.path.isabs(text):
        text = str(Path(base_dir) / text)
    return os.path.normpath(text)


def _relativize(value, base_dir):
    """写回配置时尽量存相对路径，保证整个目录可搬移。"""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return Path(os.path.normpath(text)).relative_to(Path(base_dir)).as_posix()
    except ValueError:
        return text


def _display_path(value, base_dir):
    """Expose a useful relative marker without returning host directory layout."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        rel = os.path.relpath(text, str(base_dir))
        if rel == ".":
            return "<project>"
        if not rel.startswith(".."):
            return rel.replace("\\", "/")
    except (TypeError, ValueError, OSError):
        pass
    return os.path.basename(os.path.normpath(text))


class McpError(RuntimeError):
    pass


class McpServer:
    def __init__(self, cfg, timeout=180):
        self.cfg = dict(cfg or {})
        self.name = str(self.cfg.get("name") or "mcp")
        self.command = str(self.cfg.get("command") or "")
        self.args = [str(a) for a in (self.cfg.get("args") or [])]
        self.cwd = str(self.cfg.get("cwd") or "")
        self.note = str(self.cfg.get("note") or "")
        self.requires = [str(x) for x in (self.cfg.get("requires") or [])]
        self.read_only_allowlist = frozenset(
            str(x).strip() for x in (self.cfg.get("read_only_tools") or []) if str(x).strip()
        )
        try:
            requested_timeout = float(self.cfg.get("timeout") or timeout)
        except (TypeError, ValueError):
            requested_timeout = float(timeout)
        if not math.isfinite(requested_timeout):
            requested_timeout = float(timeout)
        self.timeout = max(1.0, min(MAX_MCP_RPC_SECONDS, requested_timeout))
        # 启动包含 initialize 和分页 tools/list。单个 RPC 的 timeout 不能
        # 叠加成数分钟，否则挂起的 MCP 子进程会长期占满 API 线程池。
        # 配置可以缩短这个窗口，但不能把安全上限放大。
        try:
            requested_start = float(self.cfg.get("startup_timeout") or MAX_MCP_START_SECONDS)
        except (TypeError, ValueError):
            requested_start = MAX_MCP_START_SECONDS
        self.startup_timeout = max(1.0, min(MAX_MCP_START_SECONDS, requested_start))
        self.env = dict(self.cfg.get("env") or {})
        self.base_dir = Path(self.cfg.get("_base_dir") or Path(__file__).resolve().parent.parent)
        self.enabled = True
        self.proc = None
        self.status = "stopped"
        self.error = ""
        self.hint = ""
        self.tools = []
        self._stderr = []
        self._pending = {}
        self._id = 0
        self._lock = threading.RLock()
        self._reader = None
        self._err_reader = None
        self._provider_env = None
        self._shutting_down = False
        self._call_gate = threading.BoundedSemaphore(MAX_MCP_CONCURRENT_CALLS)

    # ---------------- lifecycle ----------------
    def availability(self):
        if not self.command:
            return False, "未配置启动命令"
        cmd = shutil.which(self.command)
        if not cmd:
            return False, "找不到命令：%s" % self.command
        if self.cwd and not os.path.isdir(self.cwd):
            return False, "工作目录不存在：%s" % _display_path(self.cwd, self.base_dir)
        if self.requires:
            if not self.cwd:
                return False, "缺少工作目录配置"
            missing = [rel for rel in self.requires
                       if not os.path.exists(os.path.join(self.cwd, rel))]
            if missing:
                return False, ("%s 尚未构建：缺少 %s。可先在 %s 里执行 "
                               "npm install && npm run build，或改用在线 npx 方案。"
                               % (self.name, "、".join(missing), _display_path(self.cwd, self.base_dir)))
        return True, ""

    def _argv(self):
        cmd = shutil.which(self.command) or self.command
        argv = [cmd] + self.args
        if os.name == "nt" and cmd.lower().endswith((".cmd", ".bat")):
            argv = ["cmd", "/d", "/s", "/c", subprocess.list2cmdline(argv)]
        return argv

    def _provider_env_for_rea(self):
        """REA 默认找不到本机分析引擎；把项目自带的 Ghidra/JDK 指给它。

        只在服务名以 rea 开头时生效，且不覆盖用户已显式设置的变量。
        Windows 下 REA 的 Ghidra 后端目前是 P0（只读），需要发布包自带的
        native 控件；源码检出缺少 native/windows/build 时不强制指定 provider，
        但路径仍然准备好，换成分发包后可直接生效。
        """
        if self._provider_env is not None:
            return self._provider_env
        env = {}
        if self.name.lower().startswith("rea"):
            ghidra = self.base_dir / "vendor" / "ghidra"
            jdk = self.base_dir / "vendor" / "jdk"
            if ghidra.is_dir() and jdk.is_dir():
                root = self.base_dir
                try:
                    # 中文安装路径下 JVM/Ghidra 需要 ASCII 联接；复用静态分析同一套逻辑
                    from .static_engine import ascii_root
                    root = ascii_root()
                except Exception:
                    root = self.base_dir
                env["GHIDRA_INSTALL_DIR"] = str(root / "vendor" / "ghidra")
                env["JAVA_HOME"] = str(root / "vendor" / "jdk")
                manifest = Path(self.cwd) / "native" / "windows" / "build" / "manifest.json" if self.cwd else None
                if manifest and manifest.is_file():
                    env["REA_ANALYSIS_PROVIDER"] = "ghidra"
        self._provider_env = env
        return env

    def _effective_env(self):
        # Do not hand third-party MCP providers the desktop process' token,
        # cloud credentials or proxy settings.  A configured service may still
        # receive an explicit env entry below, while inherited state is a small
        # launcher set sufficient for Python/Node binaries.
        env = {key: value for key, value in os.environ.items()
               if key.upper() in _MCP_INHERITED_ENV}
        # 用户显式设置的环境变量优先于自动探测
        for key, value in self._provider_env_for_rea().items():
            env.setdefault(key, str(value))
        for key, value in self.env.items():
            if value is not None:
                env[str(key)] = str(value)
        return env

    def start(self):
        with self._lock:
            if self._shutting_down:
                raise McpError("程序正在退出，跳过启动 MCP 服务")
            if self.proc and self.status in ("starting", "ready"):
                return self.payload()
            if self.proc:
                self._kill_locked()
            ok, hint = self.availability()
            if not ok:
                self.status = "error"
                self.error = hint
                raise McpError(hint)
            self.status = "starting"
            self.error = ""
            env = self._effective_env()
            env.setdefault("PYTHONIOENCODING", "utf-8")
            env.setdefault("NO_COLOR", "1")
            try:
                self.proc = subprocess.Popen(
                    self._argv(),
                    cwd=self.cwd or None,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    creationflags=(0x08000000 if os.name == "nt" else 0),
                    start_new_session=(os.name != "nt"),
                )
            except Exception as e:
                self.status = "error"
                self.error = "%s 启动失败：%s" % (self.name, e)
                raise McpError(self.error)
            lifecycle.track(self.proc)
            if self._shutting_down:
                self._kill_locked()
                self.status = "stopped"
                raise McpError("程序正在退出，已终止 MCP 服务")
            self._reader = threading.Thread(target=self._read_stdout, daemon=True)
            self._err_reader = threading.Thread(target=self._read_stderr, daemon=True)
            self._reader.start()
            self._err_reader.start()
        deadline = time.monotonic() + self.startup_timeout
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError("MCP 初始化总超时")
            init = self.request("initialize", {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "TakeApart", "version": "1.0"},
            }, timeout=min(self.timeout, remaining))
            self._notify("notifications/initialized", {})
            self.tools = self._list_tools(deadline=deadline)
            with self._lock:
                self.status = "ready"
            return self.payload()
        except Exception as e:
            self.stop()
            with self._lock:
                self.status = "error"
                self.error = "MCP 初始化失败：%s" % e
            raise McpError(self.error)

    def stop(self, permanent=False):
        if permanent:
            self._shutting_down = True
        self._fail_pending("MCP 已停止")
        with self._lock:
            if permanent:
                self._shutting_down = True
            self._kill_locked()
            self.status = "stopped"
            self.tools = []
            self._fail_pending("MCP 已停止")
        return self.payload()

    def _kill_locked(self):
        p = self.proc
        self.proc = None
        if not p:
            return
        # npx 会派生 node 子进程，必须整棵进程树结束，避免残留 MCP 服务；同时关闭标准流句柄释放管道
        lifecycle.kill_tree(p, timeout=4.0, wait=2.0)
        self._sync_proc_tracking(p)
        for pipe in (p.stdin, p.stdout, p.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except Exception:
                    pass

    @staticmethod
    def _sync_proc_tracking(proc):
        """Keep a provider registered when a kill attempt could not end it."""
        try:
            if proc.poll() is None:
                lifecycle.track(proc)
            else:
                lifecycle.untrack(proc)
        except Exception:
            lifecycle.track(proc)

    def _fail_pending(self, msg):
        for ev, box in list(self._pending.values()):
            box["error"] = msg
            ev.set()
        self._pending.clear()

    def _read_stdout(self):
        p = self.proc
        if not p or not p.stdout:
            return
        pending = bytearray()

        def handle(raw):
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                return
            try:
                msg = json.loads(line)
            except Exception:
                self._stderr.append("非 JSON 输出: " + line[:300])
                self._stderr = self._stderr[-80:]
                return
            if not isinstance(msg, dict):
                return
            if "id" in msg and ("result" in msg or "error" in msg):
                item = self._pending.pop(str(msg.get("id")), None)
                if item:
                    ev, box = item
                    box["msg"] = msg
                    ev.set()
        try:
            while True:
                chunk = p.stdout.read1(64 * 1024)
                if not chunk:
                    break
                pending.extend(chunk)
                if len(pending) > MAX_RPC_LINE_BYTES and b"\n" not in pending:
                    self.error = "MCP 响应单行超过 8 MiB，已终止服务"
                    lifecycle.kill_tree(p, timeout=2.0, wait=0.5)
                    break
                while b"\n" in pending:
                    raw, _, rest = pending.partition(b"\n")
                    pending = bytearray(rest)
                    if len(raw) > MAX_RPC_LINE_BYTES:
                        self.error = "MCP 响应单行超过 8 MiB，已终止服务"
                        lifecycle.kill_tree(p, timeout=2.0, wait=0.5)
                        pending.clear()
                        return
                    handle(raw)
                # notifications/progress are intentionally ignored
        finally:
            self._sync_proc_tracking(p)
            self._fail_pending("MCP 进程已退出")
            with self._lock:
                if self.proc is p:
                    self.proc = None
                    if self.status in ("starting", "ready"):
                        self.status = "error"
                        self.error = "MCP 进程已退出" + self.stderr_tail()

    def _read_stderr(self):
        p = self.proc
        if not p or not p.stderr:
            return
        pending = bytearray()
        while True:
            chunk = p.stderr.read1(64 * 1024)
            if not chunk:
                break
            pending.extend(chunk)
            while b"\n" in pending:
                raw, _, rest = pending.partition(b"\n")
                pending = bytearray(rest)
                line = raw.decode("utf-8", "replace").rstrip()[:500]
                if line:
                    self._stderr.append(line)
                    if len(self._stderr) > 80:
                        self._stderr = self._stderr[-80:]
            if len(pending) > MAX_RPC_LINE_BYTES:
                self._stderr.append("MCP stderr 单行超过 8 MiB，已截断")
                pending.clear()
                self._stderr = self._stderr[-80:]
        if pending:
            line = pending.decode("utf-8", "replace").rstrip()[:500]
            if line:
                self._stderr.append(line)
                self._stderr = self._stderr[-80:]

    def stderr_tail(self):
        return ("; " + " | ".join(self._stderr[-4:])) if self._stderr else ""

    # ---------------- JSON-RPC ----------------
    def _write(self, obj):
        p = self.proc
        if not p or not p.stdin:
            raise McpError("MCP 进程未运行")
        data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        if len(data) > MAX_RPC_LINE_BYTES:
            raise McpError("MCP 请求单行超过 8 MiB 上限")
        try:
            p.stdin.write(data)
            p.stdin.flush()
        except Exception as e:
            raise McpError("MCP 写入失败：%s" % e)

    def _notify(self, method, params):
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def request(self, method, params, timeout=None):
        with self._lock:
            if not self.proc:
                raise McpError("MCP 进程未运行")
            self._id += 1
            mid = self._id
            ev = threading.Event()
            box = {}
            self._pending[str(mid)] = (ev, box)
            try:
                self._write({"jsonrpc": "2.0", "id": mid, "method": method,
                             "params": params or {}})
            except Exception:
                self._pending.pop(str(mid), None)
                raise
        try:
            wait_timeout = float(timeout if timeout is not None else self.timeout)
        except (TypeError, ValueError):
            wait_timeout = self.timeout
        if not math.isfinite(wait_timeout):
            wait_timeout = self.timeout
        wait_timeout = max(0.1, min(MAX_MCP_RPC_SECONDS, wait_timeout))
        if not ev.wait(wait_timeout):
            with self._lock:
                self._pending.pop(str(mid), None)
            raise McpError("MCP 请求超时：%s（%.0fs）" % (method, wait_timeout))
        if "error" in box:
            raise McpError(box["error"])
        msg = box.get("msg") or {}
        if "error" in msg:
            err = msg.get("error") or {}
            raise McpError(str(err.get("message") or err))
        return msg.get("result")

    def _list_tools(self, deadline=None):
        out = []
        cursor = None
        for _ in range(10):
            request_timeout = self.timeout
            if deadline is not None:
                request_timeout = min(request_timeout, deadline - time.monotonic())
                if request_timeout <= 0:
                    raise McpError("MCP tools/list 初始化总超时")
            params = {"cursor": cursor} if cursor else {}
            res = self.request("tools/list", params, timeout=request_timeout) or {}
            tools = res.get("tools") or []
            for t in tools:
                if not isinstance(t, dict):
                    continue
                if len(out) >= MAX_MCP_TOOLS:
                    break
                ann = t.get("annotations") or {}
                schema = t.get("inputSchema") or {}
                try:
                    if len(json.dumps(schema, ensure_ascii=False)) > MAX_TOOL_SCHEMA_BYTES:
                        schema = {"_truncated": True,
                                  "description": "工具参数 schema 超过本地上限，未缓存"}
                except Exception:
                    schema = {"_truncated": True}
                name = str(t.get("name") or "")
                hinted_read_only = bool(ann.get("readOnlyHint"))
                trusted_read_only = bool(hinted_read_only and name in self.read_only_allowlist)
                out.append({
                    "name": name,
                    "description": (t.get("description") or "")[:500],
                    # readOnlyHint 只是 MCP 服务提供方的声明，不能作为安全门禁。
                    # 只有本地配置的精确工具名才可以免审批。
                    "read_only": hinted_read_only,
                    "trusted_read_only": trusted_read_only,
                    "requires_approval": not trusted_read_only,
                    "destructive": bool(ann.get("destructiveHint")),
                    "input_schema": schema,
                })
            cursor = res.get("nextCursor")
            if not cursor:
                break
        return out

    def call(self, tool, args, timeout=None):
        if not self._call_gate.acquire(blocking=False):
            raise McpError("MCP 服务并发调用已达上限，请稍候")
        try:
            res = self.request("tools/call", {"name": tool, "arguments": args or {}},
                               timeout=timeout or self.timeout)
            return self._trim(res)
        finally:
            self._call_gate.release()

    def _trim(self, res):
        if not isinstance(res, dict):
            return res
        content = res.get("content")
        if isinstance(content, list):
            total = 0
            encoded_total = 0
            items = []
            for item in content[:MAX_CONTENT_ITEMS]:
                try:
                    item_bytes = len(json.dumps(item, ensure_ascii=False).encode("utf-8"))
                except Exception:
                    item_bytes = MAX_CONTENT_BYTES
                if encoded_total + item_bytes > MAX_CONTENT_BYTES:
                    items.append({"type": "text", "text": "\n…[MCP 内容总量已截断]"})
                    break
                encoded_total += item_bytes
                if isinstance(item, dict) and item.get("type") == "text":
                    text = str(item.get("text") or "")
                    if total + len(text) > MAX_TEXT:
                        text = text[:max(0, MAX_TEXT - total)] + "\n…[截断]"
                    total += len(text)
                    items.append({"type": "text", "text": text})
                else:
                    items.append(item)
                if total >= MAX_TEXT:
                    break
            if len(content) > MAX_CONTENT_ITEMS and len(items) < MAX_CONTENT_ITEMS:
                items.append({"type": "text", "text": "\n…[MCP 内容条目已截断]"})
            res["content"] = items
        return res

    # ---------------- info ----------------
    def tool_info(self, tool):
        for t in self.tools:
            if t.get("name") == tool:
                return t
        return None

    def payload(self):
        # The UI needs to explain which provider is selected, but it does not
        # need the user's absolute checkout path or an environment dump.  A
        # basename/relative marker keeps diagnostics useful without leaking
        # local directory layout through the HTTP API.
        cwd = _display_path(self.cwd, self.base_dir)
        command = _display_path(self.command, self.base_dir) if os.path.isabs(self.command) else self.command
        env = {}
        provider_env = self._provider_env_for_rea()
        for key in ("REA_ANALYSIS_PROVIDER", "GHIDRA_INSTALL_DIR", "JAVA_HOME"):
            if key not in provider_env:
                continue
            value = provider_env.get(key)
            if key.endswith("_DIR") or key == "JAVA_HOME":
                value = _display_path(value, self.base_dir)
            env[key] = str(value)
        return {
            "name": self.name,
            "status": self.status,
            "enabled": bool(getattr(self, "enabled", True)),
            "error": self.error,
            "note": self.note,
            "command": command,
            "args": self.args,
            "cwd": cwd,
            "startup_timeout": self.startup_timeout,
            "tools": self.tools,
            "tool_count": len(self.tools),
            "read_only_count": sum(1 for t in self.tools if t.get("read_only")),
            "trusted_read_only_count": sum(1 for t in self.tools if t.get("trusted_read_only")),
            "read_only_allowlist": sorted(self.read_only_allowlist),
            "provider_env": env,
            "stderr": self._stderr[-8:],
        }


class McpManager:
    def __init__(self, data_dir, base_dir=None):
        self.data_dir = Path(data_dir)
        self.base_dir = Path(base_dir) if base_dir else self.data_dir.parent
        self.config_path = self.data_dir / "mcp.json"
        self.servers = {}
        self._lock = threading.RLock()
        self._shutting_down = False
        self.load()

    def _bundled_node(self):
        exe = self.base_dir / "vendor" / "node" / "node.exe"
        return str(exe) if exe.is_file() else ""

    def _default_config(self):
        # 只用相对路径/可移动目录：整个 TakeApart 目录搬走后仍然有效
        return {
            "servers": [
                {
                    "name": "rea",
                    # Optional external provider.  It must be started from the
                    # MCP card after the user has reviewed its command and
                    # license, rather than launching an adjacent checkout at
                    # desktop startup.
                    "enabled": False,
                    "command": "node",
                    "args": ["scripts/rea.mjs", "mcp"],
                    "cwd": "../rea",
                    "requires": ["dist/mcp/main.js", "node_modules"],
                    "timeout": 600,
                    "note": "REA 7.0（MIT，可选，工具数量随版本变化）；需由用户在 MCP 卡片显式启动。自动复用 vendor/ghidra 与 vendor/jdk。",
                },
                {
                    "name": "rea-npx",
                    "enabled": False,
                    "command": "npx",
                    "args": ["-y", "rea-agents@7.0.0", "mcp"],
                    "cwd": "",
                    "requires": [],
                    "timeout": 600,
                    "note": "REA 发布包（含 Windows native 控件；首次启动需联网）。本地源码缺少 native/windows/build 时优先用它。",
                },
            ]
        }

    def _normalize(self, cfg):
        out = dict(cfg)
        base = self.base_dir
        node = self._bundled_node()
        cmd = str(out.get("command") or "").strip()
        if node and os.path.basename(cmd).lower() in ("node", "node.exe"):
            out["command"] = node
        elif cmd and (os.path.isabs(cmd) or "/" in cmd or "\\" in cmd):
            # 只有明确的路径才解析；单纯命令名（npx/python）交给 PATH
            out["command"] = _expand(cmd, base)
        out["cwd"] = _expand(out.get("cwd") or "", base) if out.get("cwd") else ""
        env = out.get("env")
        if isinstance(env, dict):
            clean = {}
            for key, value in env.items():
                text = str(value)
                if ROOT_TOKEN in text or "/" in text or "\\" in text:
                    text = _expand(text, base)
                clean[str(key)] = text
            out["env"] = clean
        out["_base_dir"] = str(base)
        return out

    def save_config(self, servers):
        """把服务列表写入配置，路径尽量相对化，便于整包搬移。"""
        items = []
        for cfg in servers:
            if not isinstance(cfg, dict):
                continue
            item = dict(cfg)
            item.pop("_base_dir", None)
            item["command"] = _relativize(item.get("command"), self.base_dir)
            item["cwd"] = _relativize(item.get("cwd"), self.base_dir)
            env = item.get("env")
            if isinstance(env, dict):
                item["env"] = {str(k): _relativize(v, self.base_dir) if isinstance(v, str) else v
                               for k, v in env.items()}
            items.append(item)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({"servers": items}, ensure_ascii=False, indent=2),
            encoding="utf-8")

    def load(self):
        with self._lock:
            self.stop_all()
            if not self.config_path.is_file():
                self.data_dir.mkdir(parents=True, exist_ok=True)
                self.save_config(self._default_config()["servers"])
            try:
                raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            except Exception:
                raw = self._default_config()
            servers = raw.get("servers") if isinstance(raw, dict) else None
            if not isinstance(servers, list):
                servers = self._default_config()["servers"]
            self.servers = {}
            for cfg in servers:
                if not isinstance(cfg, dict) or not cfg.get("name"):
                    continue
                srv = McpServer(self._normalize(cfg))
                # Starting a configured external process requires an explicit
                # opt-in.  Older configs without the field must not silently
                # launch a sibling checkout during desktop startup.
                srv.enabled = cfg.get("enabled") is True
                self.servers[srv.name] = srv

    def reload(self):
        self.load()
        return self.status()

    def status(self):
        out = []
        for name, srv in self.servers.items():
            ok, hint = srv.availability()
            p = srv.payload()
            p["available"] = ok
            p["hint"] = hint
            out.append(p)
        return {"servers": out, "config": _display_path(self.config_path, self.base_dir)}

    def get(self, name):
        srv = self.servers.get(name)
        if not srv:
            raise McpError("没有这个 MCP 服务：%s" % name)
        return srv

    def start(self, name):
        if self._shutting_down:
            raise McpError("程序正在退出")
        return self.get(name).start()

    def stop(self, name):
        return self.get(name).stop()

    def call(self, name, tool, args, timeout=None):
        return self.get(name).call(tool, args, timeout=timeout)

    def tool_info(self, name, tool):
        return self.get(name).tool_info(tool)

    def stop_all(self, permanent=False):
        if permanent:
            self._shutting_down = True
        # 各服务并行结束，避免某个卡死的服务拖住整轮退出
        def one(srv):
            try:
                srv.stop(permanent=permanent)
            except Exception:
                pass
        threads = []
        for srv in list(self.servers.values()):
            if permanent:
                srv._shutting_down = True
            t = threading.Thread(target=one, args=(srv,), name="mcp-stop", daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=6.0)
