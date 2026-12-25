"""极简 MCP stdio 客户端。

不依赖任何第三方 MCP SDK：按 JSON-RPC 2.0 在子进程 stdin/stdout 上
逐行收发，支持 initialize / tools/list / tools/call，用于接入 REA 之类
的外部分析工具。配置保存在 data/mcp.json，可随时增删服务。
"""

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

from . import lifecycle

PROTOCOL_VERSION = "2024-11-05"
MAX_TEXT = 60000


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
        self.timeout = float(self.cfg.get("timeout") or timeout)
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

    # ---------------- lifecycle ----------------
    def availability(self):
        if not self.command:
            return False, "未配置启动命令"
        cmd = shutil.which(self.command)
        if not cmd:
            return False, "找不到命令：%s" % self.command
        if self.cwd and not os.path.isdir(self.cwd):
            return False, "工作目录不存在：%s" % self.cwd
        if self.requires:
            if not self.cwd:
                return False, "缺少工作目录配置"
            missing = [rel for rel in self.requires
                       if not os.path.exists(os.path.join(self.cwd, rel))]
            if missing:
                return False, ("%s 尚未构建：缺少 %s。可先在 %s 里执行 "
                               "npm install && npm run build，或改用在线 npx 方案。"
                               % (self.name, "、".join(missing), self.cwd))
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
        env = os.environ.copy()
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
                )
            except Exception as e:
                self.status = "error"
                self.error = "%s 启动失败：%s" % (self.name, e)
                raise McpError(self.error)
            if self._shutting_down:
                self._kill_locked()
                self.status = "stopped"
                raise McpError("程序正在退出，已终止 MCP 服务")
            self._reader = threading.Thread(target=self._read_stdout, daemon=True)
            self._err_reader = threading.Thread(target=self._read_stderr, daemon=True)
            self._reader.start()
            self._err_reader.start()
        try:
            init = self.request("initialize", {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "TakeApart", "version": "1.0"},
            }, timeout=min(600.0, max(120.0, self.timeout)))
            self._notify("notifications/initialized", {})
            self.tools = self._list_tools()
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
        for pipe in (p.stdin, p.stdout, p.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except Exception:
                    pass

    def _fail_pending(self, msg):
        for ev, box in list(self._pending.values()):
            box["error"] = msg
            ev.set()
        self._pending.clear()

    def _read_stdout(self):
        p = self.proc
        if not p or not p.stdout:
            return
        try:
            for raw in p.stdout:
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    self._stderr.append("非 JSON 输出: " + line[:300])
                    self._stderr = self._stderr[-80:]
                    continue
                if not isinstance(msg, dict):
                    continue
                if "id" in msg and ("result" in msg or "error" in msg):
                    item = self._pending.pop(str(msg.get("id")), None)
                    if item:
                        ev, box = item
                        box["msg"] = msg
                        ev.set()
                # notifications/notifications/progress 直接忽略
        finally:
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
        for raw in p.stderr:
            line = raw.decode("utf-8", "replace").rstrip()
            if line:
                self._stderr.append(line[:500])
                if len(self._stderr) > 80:
                    self._stderr = self._stderr[-80:]

    def stderr_tail(self):
        return ("; " + " | ".join(self._stderr[-4:])) if self._stderr else ""

    # ---------------- JSON-RPC ----------------
    def _write(self, obj):
        p = self.proc
        if not p or not p.stdin:
            raise McpError("MCP 进程未运行")
        data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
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
        if not ev.wait(timeout or self.timeout):
            with self._lock:
                self._pending.pop(str(mid), None)
            raise McpError("MCP 请求超时：%s（%.0fs）" % (method, timeout or self.timeout))
        if "error" in box:
            raise McpError(box["error"])
        msg = box.get("msg") or {}
        if "error" in msg:
            err = msg.get("error") or {}
            raise McpError(str(err.get("message") or err))
        return msg.get("result")

    def _list_tools(self):
        out = []
        cursor = None
        for _ in range(10):
            params = {"cursor": cursor} if cursor else {}
            res = self.request("tools/list", params) or {}
            tools = res.get("tools") or []
            for t in tools:
                if not isinstance(t, dict):
                    continue
                ann = t.get("annotations") or {}
                out.append({
                    "name": t.get("name") or "",
                    "description": (t.get("description") or "")[:500],
                    "read_only": bool(ann.get("readOnlyHint")),
                    "destructive": bool(ann.get("destructiveHint")),
                    "input_schema": t.get("inputSchema") or {},
                })
            cursor = res.get("nextCursor")
            if not cursor:
                break
        return out

    def call(self, tool, args, timeout=None):
        res = self.request("tools/call", {"name": tool, "arguments": args or {}},
                           timeout=timeout or self.timeout)
        return self._trim(res)

    def _trim(self, res):
        if not isinstance(res, dict):
            return res
        content = res.get("content")
        if isinstance(content, list):
            total = 0
            items = []
            for item in content:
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
            res["content"] = items
        return res

    # ---------------- info ----------------
    def tool_info(self, tool):
        for t in self.tools:
            if t.get("name") == tool:
                return t
        return None

    def payload(self):
        return {
            "name": self.name,
            "status": self.status,
            "enabled": bool(getattr(self, "enabled", True)),
            "error": self.error,
            "note": self.note,
            "command": self.command,
            "args": self.args,
            "cwd": self.cwd,
            "tools": self.tools,
            "tool_count": len(self.tools),
            "read_only_count": sum(1 for t in self.tools if t.get("read_only")),
            "provider_env": self._provider_env_for_rea(),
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
                    "enabled": True,
                    "command": "node",
                    "args": ["scripts/rea.mjs", "mcp"],
                    "cwd": "../rea",
                    "requires": ["dist/mcp/main.js", "node_modules"],
                    "timeout": 600,
                    "note": "REA 7.0（MIT，284 个 MCP 工具，可选）；自动复用 vendor/ghidra 与 vendor/jdk。源码检出缺少 Windows native 控件时，Ghidra 后端不可用，离线 inspect_* 工具仍可用。",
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
                srv.enabled = cfg.get("enabled") is not False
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
        return {"servers": out, "config": str(self.config_path)}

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
