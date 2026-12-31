"""固件解包目录体检：ELF 加固汇总、硬编码凭据、账户口令、启动脚本、组件版本与 CVE 提示。

纯 Python、只读、离线；启发式规则给出线索，不替代专业漏洞扫描。
"""

import json
import math
import os
import re
import struct
import time

from pathlib import Path

_AI_MODEL_SUFFIX = {
    ".rknn": "Rockchip RKNN 模型",
    ".tflite": "TensorFlow Lite 模型",
    ".onnx": "ONNX 计算图模型",
    ".gguf": "GGUF 大语言模型",
    ".ggml": "GGML 模型",
    ".safetensors": "Safetensors 权重",
    ".ncnn": "ncnn 端侧模型",
    ".pdmodel": "Paddle 模型",
}

MAX_FILES = 8000
# Metadata is an auxiliary index, so keep its JSON parse peak small even when
# the rootfs itself is large or the file was supplied by an untrusted sample.
MAX_META_BYTES = 8 * 1024 * 1024
MAX_ELF_LIST = 400
MAX_FINDINGS = 120
MAX_CREDS = 30
ELF_READ = 8 * 1024 * 1024
TEXT_READ = 1024 * 1024
MAX_HEALTH_SECONDS = 30.0

_MACHINE = {
    3: "x86", 6: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM",
    62: "x86_64", 183: "AArch64", 243: "RISC-V",
}
_ETYPE = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
_SCRIPT_SUFFIX = {
    ".sh", ".conf", ".cfg", ".ini", ".json", ".xml", ".lua", ".py", ".txt",
    ".env", ".rc", ".yaml", ".yml",
}
_TEXT_NAMES = {"inittab", "fstab", "passwd", "shadow", "group", "profile", "rcs", "rc.local"}
_NO_LOGIN_SHELLS = {"", "/bin/false", "/sbin/nologin", "/usr/sbin/nologin", "/bin/sync",
                    "/sbin/shutdown", "/sbin/halt", "/usr/sbin/nologin"}

_RE_BUSYBOX = re.compile(rb"BusyBox v(\d+\.\d+(?:\.\d+)?)")
_RE_OPENSSL = re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)")
_RE_OPENSSH = re.compile(rb"OpenSSH[_: -]?(\d+\.\d+(?:p\d+)?)")
_RE_CRED = re.compile(
    r"(?i)\b(passwd|password|pass|pwd|secret|api[_-]?key|access[_-]?key|token)"
    r"\s*[:=]\s*[\"']?([A-Za-z0-9!@#$%^&*()_+\-.]{6,64})[\"']?"
)
_RE_PRIVKEY = b"PRIVATE KEY-----"
_RE_TELNETD = re.compile(r"\btelnetd\b")
_RE_FTPD = re.compile(r"\bftpd\b")
_RE_SH_SHELL = re.compile(r"-l\s*/bin/sh\b")

_LEVEL_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_LEVEL_LABEL = {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
_BUSYBOX_APPLETS = {"telnetd", "ftpd", "tftpd", "httpd", "nc",
                    "sh", "ash", "login", "su", "passwd"}


def _elf_info(data):
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    cls = data[4]
    if cls not in (1, 2) or len(data) < 6:
        return None
    end = "<" if data[5] == 1 else ">"
    is64 = cls == 2
    try:
        if is64:
            if len(data) < 64:
                return None
            e_type, e_machine, _ver, _entry, e_phoff = struct.unpack_from(end + "HHIQQ", data, 16)
            e_phentsize, e_phnum = struct.unpack_from(end + "HH", data, 54)
        else:
            if len(data) < 52:
                return None
            e_type, e_machine, _ver, _entry, e_phoff = struct.unpack_from(end + "HHIII", data, 16)
            e_phentsize, e_phnum = struct.unpack_from(end + "HH", data, 42)
    except struct.error:
        return None
    nx = None
    relro = "none"
    bind_now = False
    dyn_off = dyn_size = 0
    for i in range(min(e_phnum, 96)):
        off = e_phoff + i * e_phentsize
        try:
            if is64:
                if off + 56 > len(data):
                    break
                p_type, p_flags, p_offset, _v, _p, p_filesz, _m, _a = struct.unpack_from(
                    end + "IIQQQQQQ", data, off)
            else:
                if off + 32 > len(data):
                    break
                p_type, p_offset, _v, _p, p_filesz, _m, p_flags, _a = struct.unpack_from(
                    end + "IIIIIIII", data, off)
        except struct.error:
            break
        if p_type == 0x6474E551:  # PT_GNU_STACK
            nx = not bool(p_flags & 1)
        elif p_type == 0x6474E552:  # PT_GNU_RELRO
            relro = "partial"
        elif p_type == 2:  # PT_DYNAMIC
            dyn_off, dyn_size = p_offset, p_filesz
    if relro != "none" and dyn_size:
        ent = 16 if is64 else 8
        fmt = end + ("qQ" if is64 else "iI")
        pos = dyn_off
        limit = min(dyn_off + dyn_size, len(data))
        while pos + ent <= limit:
            try:
                tag, val = struct.unpack_from(fmt, data, pos)
            except struct.error:
                break
            pos += ent
            if tag == 0:
                break
            if tag == 24 or (tag == 30 and val & 8) or (tag == 0x6FFFFFFB and val & 1):
                bind_now = True
    if relro != "none" and bind_now:
        relro = "full"
    arch = _MACHINE.get(e_machine, f"machine {e_machine}")
    bits = "64" if is64 else "32"
    return {
        "arch": f"{arch} {bits}-bit {'LE' if end == '<' else 'BE'}",
        "type": _ETYPE.get(e_type, str(e_type)),
        "pie": e_type == 3,
        "nx": nx,
        "canary": b"__stack_chk_fail" in data,
        "relro": relro,
    }


def _ver_tuple(v):
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return (0,)


def _busybox_hints(v):
    t = _ver_tuple(v)
    if t < (1, 34, 0):
        return [("medium", f"组件版本提示：BusyBox {v} 较旧",
                 "1.34.0 之前公开披露过一批 awk/ash/hush 等问题，如 CVE-2021-42374、CVE-2021-42376、"
                 "CVE-2021-42378、CVE-2021-42386 等；请核对该构建是否已回移补丁")]
    if t < (1, 35, 0):
        return [("medium", f"组件版本提示：BusyBox {v}",
                 "1.35.0 之前有 CVE-2022-28391（ash 处理环境变量）、CVE-2022-30065（awk use-after-free）"
                 "等修复，建议核对是否已回移")]
    return [("info", f"组件版本：BusyBox {v}", "未命中内置的旧版本提示规则；仍建议对照公告核对具体构建与 applet")]


def _openssl_hints(v):
    if v.startswith("1.0."):
        return [("high", f"组件版本提示：OpenSSL {v}",
                 "1.0.x 早已停止维护，存在心脏出血 CVE-2014-0160、CVE-2016-2107 等大量已知漏洞")]
    if v.startswith("1.1.0"):
        return [("medium", f"组件版本提示：OpenSSL {v}", "1.1.0 已于 2019-09 停止支持")]
    if v.startswith("1.1.1"):
        letter = v[-1] if v[-1].isalpha() else ""
        if letter and letter < "n":
            return [("high", f"组件版本提示：OpenSSL {v}",
                     "低于 1.1.1n：CVE-2022-0778（BN_mod_sqrt 无限循环）等在该版本修复，"
                     "另有 CVE-2021-3711/3712（1.1.1l 修复）；若为发行版回移补丁可忽略")]
        if letter and letter < "w":
            return [("medium", f"组件版本提示：OpenSSL {v}",
                     "1.1.1 系列已于 2023-09 结束支持（最终版 1.1.1w）；低于 w 缺少 CVE-2022-4450、"
                     "CVE-2023-0215/0284/0465 等后续修复")]
        return [("medium", f"组件版本提示：OpenSSL {v}",
                 "1.1.1w 为 1.1.1 系列最终版，该系列已 EOL，建议升级到 3.x")]
    if v.startswith("3."):
        return [("info", f"组件版本：OpenSSL {v}", "3.x 系列，请按具体小版本对照 OpenSSL 安全公告")]
    return []


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_CRED_NOISE_WORDS = {
    "none", "null", "true", "false", "yes", "no", "enable", "enabled", "disable",
    "disabled", "default", "optional", "required", "string", "number", "integer",
    "boolean", "object", "passwd", "password", "secret", "token", "apikey",
    "api_key", "access_key", "unknown", "undefined", "localhost",
}


def _cred_skip(val):
    vl = val.lower()
    if vl in _CRED_NOISE_WORDS:
        return True
    if vl.startswith(("$", "%", "{", "<", "http", "/", ".")):
        return True
    if any(x in vl for x in ("xxxx", "****", "your_", "your-", "placeholder", "example", "$(", "${")):
        return True
    if set(vl) <= set("*") or len(set(vl)) <= 1:
        return True
    # 形如 password_file / secret_key_path / token_length 的代码标识符，熵偏低且带下划线纯小写字母
    if re.fullmatch(r"[a-z]+(?:_[a-z]+)+", val) and _shannon_entropy(val) < 3.4:
        return True
    return False


def _mask_secret(val):
    """默认打码：只留首尾少量字符便于辨认，其余用 * 代替。"""
    s = str(val or "")
    n = len(s)
    if n <= 4:
        return "*" * n
    if n <= 8:
        return s[0] + "*" * (n - 2) + s[-1]
    return s[:2] + "*" * 6 + s[-2:]


def _scan_text_creds(text, rel, limit=200000):
    out = []
    for m in _RE_CRED.finditer(text[:limit]):
        key, val = m.group(1), m.group(2)
        if len(val) < 6 or _cred_skip(val):
            continue
        out.append((key, val))
    return out


def analyze_rootfs(root: str, reveal: bool = False):
    """体检解包目录。硬编码凭据默认打码（避免明文进入云端模型上下文）；
    reveal=True 时才返回明文，界面与 Agent 调用该模式都需要用户显式操作/确认。"""
    from .runtime_paths import rootfs_path
    p = rootfs_path(root)
    if not p.exists():
        raise RuntimeError(f"目录不存在: {p}")
    if not p.is_dir():
        raise RuntimeError("固件体检需要解包后的目录：请先对 tar/zip/cpio 等点“提取”，或直接填入根文件系统目录")

    findings = []
    seen_find = set()

    def add(level, title, path="", detail=""):
        key = (level, title, path)
        if key in seen_find or len(findings) >= MAX_FINDINGS:
            return
        seen_find.add(key)
        findings.append({"level": level, "title": title, "path": path, "detail": detail})

    elfs = []
    ai_models = []
    versions = {"busybox": set(), "openssl": set(), "openssh": set()}
    startup = []
    login_users = []
    uid0 = []
    empty_pw = []
    hash_types = {}
    seen_cred_vals = set()
    cred_count = 0
    total_files = 0
    total_bytes = 0
    truncated = False
    limit_hit = False
    deadline = time.monotonic() + MAX_HEALTH_SECONDS

    # 解包器写入的权限/链接元数据；老版本只写 _symlinks.json，做兼容回退
    meta = {}
    meta_files = {}
    meta_links = {}
    try:
        meta_path = p / "_takeapart_meta.json"
        if meta_path.is_file() and meta_path.stat().st_size <= MAX_META_BYTES:
            with meta_path.open("rb") as mf:
                meta = json.loads(mf.read(MAX_META_BYTES + 1).decode("utf-8", "replace"))
            meta_files = meta.get("files") or {}
            meta_links = meta.get("symlinks") or {}
    except Exception:
        meta = {}
        meta_files = {}
        meta_links = {}
    if not meta_links:
        try:
            old_path = p / "_symlinks.json"
            if old_path.stat().st_size > MAX_META_BYTES:
                raise ValueError("symlink metadata too large")
            old_links = json.loads(old_path.read_text(encoding="utf-8"))
            if isinstance(old_links, dict):
                meta_links = {str(k): {"target": str(v)} for k, v in old_links.items()}
        except Exception:
            pass

    for dirpath, dirnames, filenames in os.walk(p, topdown=True, followlinks=False,
                                                onerror=lambda e: None):
        if limit_hit or time.monotonic() >= deadline:
            truncated = True
            limit_hit = True
            break
        dirnames[:] = sorted(d for d in dirnames if d not in ("proc", "sys"))
        for fn in sorted(filenames):
            if time.monotonic() >= deadline:
                truncated = True
                limit_hit = True
                dirnames.clear()
                break
            if fn in ("_takeapart_meta.json", "_symlinks.json"):
                continue
            if total_files >= MAX_FILES:
                truncated = True
                limit_hit = True
                dirnames.clear()  # 不再下探子目录；外层的 limit_hit 结束整个 os.walk
                break
            full = Path(dirpath) / fn
            try:
                if full.is_symlink() or not full.is_file():
                    continue
                size = full.stat().st_size
            except OSError:
                continue
            rel = full.relative_to(p).as_posix()
            low = rel.lower()
            name_low = fn.lower()
            suffix = full.suffix.lower()
            parts = low.split("/")
            in_etc = "etc" in parts[:-1]
            text_like = (in_etc or suffix in _SCRIPT_SUFFIX or name_low in _TEXT_NAMES
                         or name_low.startswith("rc") or name_low in ("init", "linuxrc"))
            total_files += 1
            total_bytes += size

            if suffix in _AI_MODEL_SUFFIX and len(ai_models) < 32:
                ai_models.append({
                    "path": rel,
                    "full_path": str(full),
                    "format": suffix.lstrip("."),
                    "label": _AI_MODEL_SUFFIX[suffix],
                    "size": size,
                })
                add("info", f"发现端侧 AI 模型文件（{_AI_MODEL_SUFFIX[suffix]}）: {rel}", rel,
                    f"大小 {size / 1024:.1f} KB；可在模型分析小窗检视输入/输出张量、元数据与关联推理算子")

            try:
                with full.open("rb") as f:
                    head = f.read(4)
                    if head == b"\x7fELF":
                        data = head + f.read(ELF_READ - 4)
                    elif size <= TEXT_READ:
                        data = head + f.read(TEXT_READ - 4)
                    else:
                        data = None
            except OSError:
                continue
            if time.monotonic() >= deadline:
                truncated = True
                limit_hit = True
                break

            if data and data[:4] == b"\x7fELF":
                info = _elf_info(data)
                if info:
                    info["path"] = rel
                    if len(elfs) < MAX_ELF_LIST:
                        elfs.append(info)
                    else:
                        truncated = True
                for m in _RE_BUSYBOX.finditer(data):
                    versions["busybox"].add(m.group(1).decode("ascii", "ignore"))
                for m in _RE_OPENSSL.finditer(data):
                    versions["openssl"].add(m.group(1).decode("ascii", "ignore"))
                for m in _RE_OPENSSH.finditer(data):
                    versions["openssh"].add(m.group(1).decode("ascii", "ignore"))

            if data is None:
                continue
            if _RE_PRIVKEY in data:
                if b"BEGIN " in data:
                    add("high", f"疑似私钥文件或内嵌私钥: {rel}", rel,
                        "包含 -----BEGIN ... PRIVATE KEY-----，提取出的私钥可作为攻击入口")
                continue

            text = None
            if name_low in ("shadow", "passwd") and in_etc:
                text = data.decode("utf-8", "replace")
            elif text_like and data[:4] != b"\x7fELF" and not low.endswith((".pem", ".crt", ".key")):
                text = data.decode("utf-8", "replace")
            if data[:4] != b"\x7fELF":
                for m in _RE_BUSYBOX.finditer(data):
                    versions["busybox"].add(m.group(1).decode("ascii", "ignore"))
                for m in _RE_OPENSSL.finditer(data):
                    versions["openssl"].add(m.group(1).decode("ascii", "ignore"))
                for m in _RE_OPENSSH.finditer(data):
                    versions["openssh"].add(m.group(1).decode("ascii", "ignore"))

            if name_low == "shadow" and in_etc and text is not None:
                for line in text.splitlines():
                    seg = line.split(":")
                    if len(seg) < 2:
                        continue
                    user, h = seg[0].strip(), seg[1].strip()
                    if not user or user.startswith("#"):
                        continue
                    if h == "":
                        empty_pw.append(user)
                        add("high", f"/etc/shadow：账户 {user} 口令为空", rel,
                            "空口令账户可直接登录，应立即设置口令或锁定")
                    elif h.startswith("$1$"):
                        hash_types["MD5 ($1$)"] = hash_types.get("MD5 ($1$)", 0) + 1
                        add("medium", f"/etc/shadow：账户 {user} 使用弱哈希 MD5-crypt", rel,
                            "MD5-crypt 易被离线爆破，建议改用 sha512/yescrypt")
                    elif h.startswith("$5$"):
                        hash_types["SHA-256 ($5$)"] = hash_types.get("SHA-256 ($5$)", 0) + 1
                    elif h.startswith("$6$"):
                        hash_types["SHA-512 ($6$)"] = hash_types.get("SHA-512 ($6$)", 0) + 1
                    elif h.startswith("$y$"):
                        hash_types["yescrypt ($y$)"] = hash_types.get("yescrypt ($y$)", 0) + 1
                    elif h.startswith("$2"):
                        hash_types["bcrypt ($2$)"] = hash_types.get("bcrypt ($2$)", 0) + 1
                    elif h in ("!", "*", "!!", "!*", "x", "!!!"):
                        hash_types["锁定/无口令"] = hash_types.get("锁定/无口令", 0) + 1
                    else:
                        hash_types["旧式 DES/未知"] = hash_types.get("旧式 DES/未知", 0) + 1
                        add("medium", f"/etc/shadow：账户 {user} 使用旧式 DES 哈希或未知格式", rel,
                            "DES-crypt 仅 56 位且截断 8 字符，极易被爆破")

            if name_low == "passwd" and in_etc and text is not None and low.endswith("etc/passwd"):
                for line in text.splitlines():
                    seg = line.split(":")
                    if len(seg) < 7:
                        continue
                    user, uid, shell = seg[0].strip(), seg[2].strip(), seg[6].strip()
                    if uid == "0" and user != "root":
                        uid0.append(user)
                        add("high", f"/etc/passwd：非 root 账户 {user} 的 UID 为 0", rel,
                            "该账户等同 root 权限")
                    if user and shell not in _NO_LOGIN_SHELLS:
                        login_users.append(f"{user}({shell})")

            is_startup = (
                name_low in ("inittab", "rc.local", "rcs", "rc.sysinit", "linuxrc")
                or (in_etc and ("init.d" in parts[:-1] or "rc.d" in parts[:-1]
                                or name_low.startswith("rc")))
            )
            if text is not None and is_startup:
                if len(startup) < 80 and rel not in startup:
                    startup.append(rel)
                if _RE_TELNETD.search(text):
                    add("medium", f"启动脚本启用 telnetd（明文协议）: {rel}", rel,
                        "Telnet 明文传输口令，易被嗅探；应改用 SSH 或关闭")
                if _RE_FTPD.search(text):
                    add("medium", f"启动脚本启用 ftpd: {rel}", rel,
                        "FTP 为明文协议，凭据与数据可被嗅探")
                if _RE_SH_SHELL.search(text):
                    add("high", f"启动脚本以 /bin/sh 直接接管登录（免密 shell）: {rel}", rel,
                        "发现 -l /bin/sh，通常意味着无需口令即可获得 shell")

            if (text is not None and text_like and data[:4] != b"\x7fELF"
                    and name_low not in ("shadow", "passwd", "group")
                    and not low.endswith((".pem", ".crt", ".key"))):
                for key, val in _scan_text_creds(text, rel):
                    if val in seen_cred_vals or cred_count >= MAX_CREDS:
                        continue
                    seen_cred_vals.add(val)
                    cred_count += 1
                    shown = val[:72] if reveal else _mask_secret(val[:72])
                    add("high" if key.lower() in ("passwd", "password", "pass", "pwd", "secret",
                                                  "api_key", "apikey", "access_key", "token") else "medium",
                        f"疑似硬编码凭据：{key}（{rel}）", rel, f"{key} = {shown}")

    # 权限位：SUID/SGID 来自解包元数据（Windows 文件系统本身不保留 Unix mode）
    suid = []
    sgid = []
    for rel, info in sorted(meta_files.items()):
        if time.monotonic() >= deadline:
            truncated = True
            break
        if not isinstance(info, dict):
            continue
        mode = info.get("mode")
        if not isinstance(mode, int):
            continue
        rel = str(rel).lstrip("/").replace("\\", "/")
        uid = info.get("uid")
        gid = info.get("gid")
        if mode & 0o4000:
            suid.append(rel)
            add("high" if uid == 0 else "medium", f"发现 SUID 文件: {rel}", rel,
                "mode=0o%o uid=%s gid=%s；SUID 程序可让普通用户以文件属主权限执行"
                % (mode, uid, gid))
        if mode & 0o2000:
            sgid.append(rel)
            add("medium", f"发现 SGID 文件: {rel}", rel,
                "mode=0o%o uid=%s gid=%s；SGID 程序会以文件所属组权限执行"
                % (mode, uid, gid))

    # 符号链接：BusyBox 常用 applet 链接（telnetd/ftpd 等）是体检线索
    busybox_links = []
    for rel, info in sorted(meta_links.items()):
        if time.monotonic() >= deadline:
            truncated = True
            break
        target = info.get("target") if isinstance(info, dict) else info
        target = str(target or "")
        rel = str(rel).lstrip("/").replace("\\", "/")
        name = os.path.basename(rel).lower()
        base = os.path.basename(target.rstrip("/")) if target else ""
        if not name or base.lower() != "busybox":
            continue
        if name not in _BUSYBOX_APPLETS:
            continue
        if len(busybox_links) < 200:
            busybox_links.append(f"{rel} -> {target}")
        if name in ("telnetd", "ftpd", "tftpd"):
            add("medium", f"BusyBox 小程序通过符号链接暴露: {rel} -> {target}", rel,
                "该 applet 可能提供明文登录或文件传输服务；请确认是否由启动脚本启用")
        elif name in ("sh", "ash"):
            add("info", f"BusyBox shell 通过符号链接提供: {rel} -> {target}", rel,
                "确认该 shell 是否允许口令登录或免密控制台")
    if busybox_links:
        add("info", f"BusyBox 符号链接: {len(busybox_links)} 个", "",
            "、".join(busybox_links[:20]) + (" …" if len(busybox_links) > 20 else ""))

    for v in sorted(versions["busybox"]):
        for level, title, detail in _busybox_hints(v):
            add(level, title, "", detail)
    for v in sorted(versions["openssl"]):
        for level, title, detail in _openssl_hints(v):
            add(level, title, "", detail)
    if not versions["busybox"]:
        add("info", "未识别到 BusyBox 版本", "", "未在文件中匹配到 “BusyBox vX.Y.Z” 字符串")
    if not versions["openssl"]:
        add("info", "未识别到 OpenSSL 版本", "", "未在文件中匹配到 “OpenSSL X.Y.Z” 字符串")

    findings.sort(key=lambda f: _LEVEL_ORDER.get(f["level"], 9))
    elf_summary = {
        "count": len(elfs),
        "no_canary": sum(1 for e in elfs if not e["canary"]),
        "no_nx": sum(1 for e in elfs if e["nx"] is False),
        "nx_unknown": sum(1 for e in elfs if e["nx"] is None),
        "no_pie": sum(1 for e in elfs if not e["pie"]),
        "relro_full": sum(1 for e in elfs if e["relro"] == "full"),
        "relro_partial": sum(1 for e in elfs if e["relro"] == "partial"),
        "relro_none": sum(1 for e in elfs if e["relro"] == "none"),
    }
    summary = {k: sum(1 for f in findings if f["level"] == k)
               for k in ("high", "medium", "low", "info")}
    result = {
        "root": str(p),
        "files": total_files,
        "bytes": total_bytes,
        "truncated": truncated,
        "reveal": bool(reveal),
        "credentials": cred_count,
        "credentials_masked": bool(cred_count and not reveal),
        "findings": findings,
        "summary": summary,
        "versions": {k: sorted(v) for k, v in versions.items()},
        "elfs": elfs,
        "elf_summary": elf_summary,
        "ai_models": ai_models,
        "permissions": {
            "suid": suid[:200],
            "sgid": sgid[:200],
            "busybox_links": busybox_links[:200],
        },
        "accounts": {
            "login_users": login_users,
            "uid0_non_root": uid0,
            "empty_password": empty_pw,
            "hash_types": hash_types,
        },
        "startup_scripts": startup,
    }
    result["text"] = format_report(result)
    return result


def format_report(r):
    lines = [
        "固件解包体检报告（启发式，仅供排查线索，不等同于完整漏洞扫描）",
        f"根目录: {r['root']}",
        f"扫描: {r['files']} 个文件 / {r['bytes'] / 1048576:.1f} MB" + ("（已截断）" if r.get("truncated") else ""),
        "结论: 高危 {} · 中危 {} · 低危 {} · 提示 {}".format(
            r["summary"]["high"], r["summary"]["medium"], r["summary"]["low"], r["summary"]["info"]),
    ]
    if r.get("credentials_masked"):
        lines.append(f"脱敏: 硬编码凭据值已打码（共 {r.get('credentials', 0)} 处）；需要明文时在界面点“展开明文”")
    lines += [
        "",
        "== 发现 ==",
    ]
    if not r["findings"]:
        lines.append("  （无）")
    for f in r["findings"]:
        lines.append(f"[{_LEVEL_LABEL.get(f['level'], f['level'])}] {f['title']}")
        if f.get("path"):
            lines.append(f"    位置: {f['path']}")
        if f.get("detail"):
            lines.append(f"    说明: {f['detail']}")
    v = r["versions"]
    lines += [
        "",
        "== 组件版本 ==",
        "  BusyBox: " + (", ".join(v["busybox"]) or "未识别"),
        "  OpenSSL: " + (", ".join(v["openssl"]) or "未识别"),
        "  OpenSSH: " + (", ".join(v["openssh"]) or "未识别"),
        "",
        "== ELF 加固汇总 == 共 {} 个".format(r["elf_summary"]["count"]),
    ]
    es = r["elf_summary"]
    lines.append(
        "  无 canary: {}    无 NX: {}（未声明 {}）    No PIE(ET_EXEC): {}    RELRO full/partial/none: {}/{}/{}".format(
            es["no_canary"], es["no_nx"], es["nx_unknown"], es["no_pie"],
            es["relro_full"], es["relro_partial"], es["relro_none"]))
    if r["elfs"]:
        lines.append("  {:<40} {:<16} {:<5} {:<4} {:<4} {:<5} {}".format(
            "路径", "架构", "类型", "PIE", "NX", "Canary", "RELRO"))
        for e in r["elfs"][:80]:
            nx = "?" if e["nx"] is None else ("yes" if e["nx"] else "NO")
            lines.append("  {:<40} {:<16} {:<5} {:<4} {:<4} {:<5} {}".format(
                e["path"][-40:], e["arch"], e["type"],
                "yes" if e["pie"] else "NO", nx, "yes" if e["canary"] else "NO", e["relro"]))
        if len(r["elfs"]) > 80:
            lines.append(f"  … 其余 {len(r['elfs']) - 80} 个省略（完整列表见接口 JSON 的 elfs 字段）")
    acc = r["accounts"]
    lines += [
        "",
        "== 账户 ==",
        "  可登录账户: " + (", ".join(acc["login_users"]) or "未识别（无 /etc/passwd）"),
        "  UID 0 非 root: " + (", ".join(acc["uid0_non_root"]) or "无"),
        "  空口令: " + (", ".join(acc["empty_password"]) or "无"),
        "  哈希类型: " + (", ".join(f"{k}×{n}" for k, n in acc["hash_types"].items()) or "未识别（无 /etc/shadow）"),
    ]
    perm = r.get("permissions") or {}
    lines += [
        "",
        "== 权限与链接 ==",
        "  SUID: " + (", ".join(perm.get("suid") or []) or "无"),
        "  SGID: " + (", ".join(perm.get("sgid") or []) or "无"),
        "  BusyBox 链接: " + (", ".join((perm.get("busybox_links") or [])[:20]) or "未发现"
                              ) + (" …" if len(perm.get("busybox_links") or []) > 20 else ""),
        "",
        "== 启动脚本 ==",
    ]
    if r.get("ai_models"):
        lines += ["", "== 端侧 AI 模型文件 =="]
        for m in r["ai_models"]:
            lines.append(f"  {m['path']} ({m['label']}, {m['size'] / 1024:.1f} KB)")
    if r["startup_scripts"]:
        lines += ["  " + s for s in r["startup_scripts"]]
    else:
        lines.append("  （未发现）")
    return "\n".join(lines)
