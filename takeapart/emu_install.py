"""一键安装 gdb-multiarch 到 vendor/gdb/multiarch（只写项目目录，不改系统环境）。

从 MSYS2 官方仓库（自动切换镜像）下载固定版本的 mingw-w64-x86_64-gdb-multiarch 与
其运行时 DLL，校验 SHA-256 后只解出 gdb-multiarch.exe / gdbserver-multiarch.exe 与所需 DLL。

解压 tar.zst：
1) 已有 zstandard 模块时直接解压；
2) 否则用 Windows 自带 tar.exe（Windows 11 / 新版 Windows 10 的 bsdtar 支持 zstd）；
3) 仍失败时下载固定版本的 zstandard wheel（PyPI）解到缓存目录后调用其中的 .pyd。

界面：动态调试 → 固件模拟 →「安装 gdb-multiarch」；
命令行：vendor\\python\\python.exe -m takeapart.emu_install [--force] [--status]。
"""

import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL_DIR = ROOT / "vendor" / "gdb" / "multiarch"
CACHE_DIR = Path(os.environ.get("TAKEAPART_DOWNLOAD_CACHE") or
                 (Path(tempfile.gettempdir()) / "takeapart-downloads"))
MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024
MAX_DOWNLOAD_SECONDS = 300

# MSYS2 镜像：国内镜像优先，失败自动换下一个
MIRRORS = (
    "https://mirrors.tuna.tsinghua.edu.cn/msys2/mingw/mingw64/",
    "https://mirrors.ustc.edu.cn/msys2/mingw/mingw64/",
    "https://repo.msys2.org/mingw/mingw64/",
    "https://mirror.msys2.org/mingw/mingw64/",
)

# 解压 tar.zst 的兜底：zstandard wheel（仅 cp312 win_amd64，与 vendor/python 3.12.10 对应）
ZSTD_WHEEL = {
    "filename": "zstandard-0.26.0-cp312-cp312-win_amd64.whl",
    "url": ("https://files.pythonhosted.org/packages/64/ad/"
            "2984cd6fcb24fedfe84e6180c775b4021d4dc3fec2b046aeb648211ee09d/"
            "zstandard-0.26.0-cp312-cp312-win_amd64.whl"),
    "sha256": "9e8bab3f46895deceff6f1476d06023c691ba4915d3b40f593a93af30621212a",
}

# 固定版本与 SHA-256（来自 MSYS2 mingw64 仓库的 desc 元数据）
# 每个包只解出 files 列出的成员到 vendor/gdb/multiarch（扁平存放）。
PACKAGES = (
    {"name": "gdb-multiarch",
     "filename": "mingw-w64-x86_64-gdb-multiarch-18.1-4-any.pkg.tar.zst",
     "sha256": "d6419b894dedc98233cd887bf5f18e60e614ac63c4ef1e9dc96a20b3df7b2971", "size": 7171227,
     "files": ["mingw64/bin/gdb-multiarch.exe", "mingw64/bin/gdbserver-multiarch.exe"]},
    {"name": "expat",
     "filename": "mingw-w64-x86_64-expat-2.11.0-1-any.pkg.tar.zst",
     "sha256": "247987b33ccef023e5c0800b1f46238c4529adb7f7d9012b74ea08c3de08103c", "size": 206324,
     "files": ["mingw64/bin/libexpat-1.dll"]},
    {"name": "libgcc",
     "filename": "mingw-w64-x86_64-libgcc-16.2.0-7-any.pkg.tar.zst",
     "sha256": "6d1311b397ba33be542fd46bae3de60338bfd967e95e221847f01269e98983b8", "size": 77087,
     "files": ["mingw64/bin/libgcc_s_seh-1.dll"]},
    {"name": "gmp",
     "filename": "mingw-w64-x86_64-gmp-6.3.0-3-any.pkg.tar.zst",
     "sha256": "5a179a5338dedb2cf75bb231fdafea22b3305699cfa041baccb75a7247370665", "size": 703249,
     "files": ["mingw64/bin/libgmp-10.dll"]},
    {"name": "libiconv",
     "filename": "mingw-w64-x86_64-libiconv-1.19.1-1-any.pkg.tar.zst",
     "sha256": "50e915aa36fdbe6c84acc8954e939275609ba051cdb4eeeff3884453c28efde0", "size": 742982,
     "files": ["mingw64/bin/libiconv-2.dll"]},
    {"name": "gettext-runtime",
     "filename": "mingw-w64-x86_64-gettext-runtime-1.0-1-any.pkg.tar.zst",
     "sha256": "be68d7f260633284b910c588c6d82ee304a81c8817a686d2cd9df83f872c27af", "size": 427276,
     "files": ["mingw64/bin/libintl-8.dll"]},
    {"name": "xz",
     "filename": "mingw-w64-x86_64-xz-5.8.5-1-any.pkg.tar.zst",
     "sha256": "b91ecf5279a4840452ecf9c7cf4975bade19d778b0af2e64e64e6adcd2846e08", "size": 534701,
     "files": ["mingw64/bin/liblzma-5.dll"]},
    {"name": "mpfr",
     "filename": "mingw-w64-x86_64-mpfr-4.2.2-4-any.pkg.tar.zst",
     "sha256": "53a417dde8892ab5df955a924d3e90ed8945b0103bd7ca672b0bef6b900ce78c", "size": 658409,
     "files": ["mingw64/bin/libmpfr-6.dll"]},
    {"name": "ncurses",
     "filename": "mingw-w64-x86_64-ncurses-6.6-5-any.pkg.tar.zst",
     "sha256": "e5fe94f481b71cf2cdb9220470480954c619ede961c89fc9d2108d992f40e1d6", "size": 1603333,
     "files": ["mingw64/bin/libncursesw6.dll"]},
    {"name": "python",
     "filename": "mingw-w64-x86_64-python-3.14.11-1-any.pkg.tar.zst",
     "sha256": "a20d14dda58dae95a50a4860b76d6127a78b1fdfef4c4208a2e23db8dda7c570", "size": 35814532,
     "files": ["mingw64/bin/libpython3.14.dll"]},
    {"name": "readline",
     "filename": "mingw-w64-x86_64-readline-8.3.006-1-any.pkg.tar.zst",
     "sha256": "a35ab89d8e3cab98d003c26d01f4f69d2918fb17147d813f246943c437138e58", "size": 615651,
     "files": ["mingw64/bin/libreadline8.dll"]},
    {"name": "libstdc++",
     "filename": "mingw-w64-x86_64-libstdc++-16.2.0-7-any.pkg.tar.zst",
     "sha256": "578db695632bdb5bafd716958c4caa62560f3de2633680b258ae6f684201276d", "size": 797354,
     "files": ["mingw64/bin/libstdc++-6.dll"]},
    {"name": "termcap",
     "filename": "mingw-w64-x86_64-termcap-1.3.1-8-any.pkg.tar.zst",
     "sha256": "205ece965d693274f200ff6c15bca8d29a093860951aeb4dbb9660817c255cc0", "size": 19271,
     "files": ["mingw64/bin/libtermcap-0.dll"]},
    {"name": "libwinpthread",
     "filename": "mingw-w64-x86_64-libwinpthread-14.0.0.r777.g38da246f8-2-any.pkg.tar.zst",
     "sha256": "d91352e827624a80a91a11bc164453156ff51ef5628098c33ddb4d5316134d07", "size": 39344,
     "files": ["mingw64/bin/libwinpthread-1.dll"]},
    {"name": "xxhash",
     "filename": "mingw-w64-x86_64-xxhash-0.8.4-1-any.pkg.tar.zst",
     "sha256": "ebedfe755c51f6485f8bc607071486e25dc35553ac6e596e06dc519a5b20a7d6", "size": 154612,
     "files": ["mingw64/bin/libxxhash.dll"]},
    {"name": "zlib",
     "filename": "mingw-w64-x86_64-zlib-1.4-3-any.pkg.tar.zst",
     "sha256": "5b9d8501886814d21a621635c28855737218c21dac97701a71b66e4ae8cd5e7e", "size": 925000,
     "files": ["mingw64/bin/libz-1.dll"]},
    {"name": "zstd",
     "filename": "mingw-w64-x86_64-zstd-1.6.0-1-any.pkg.tar.zst",
     "sha256": "a923bc374cafd840cc05d7a35cafe84b3a8623469afe47c847ebc77509f82d7d", "size": 565400,
     "files": ["mingw64/bin/libzstd.dll"]},
)

_lock = threading.Lock()
_state = {"running": False, "done": False, "error": "", "message": "", "path": ""}
_log_cb = None


def installed_path():
    p = INSTALL_DIR / "gdb-multiarch.exe"
    return str(p) if p.is_file() else ""


def status():
    with _lock:
        st = dict(_state)
    p = installed_path()
    if p:
        st["done"] = True
        st["path"] = p
    return st


def _set(**kw):
    with _lock:
        _state.update(kw)
    cb = _log_cb
    msg = kw.get("message")
    if cb and msg:
        try:
            cb(msg)
        except Exception:
            pass


def _download(url, dest, expected_sha, on_progress=None, timeout=120, expected_size=0):
    """流式下载并校验 SHA-256，大小和总时限后原子替换。"""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, part = tempfile.mkstemp(prefix=dest.name + ".", suffix=".part", dir=str(dest.parent))
    os.close(fd)
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": "TakeApart/emu-install"})
    part_path = Path(part)
    max_bytes = MAX_DOWNLOAD_BYTES
    if expected_size:
        max_bytes = min(max_bytes, int(expected_size) + 1024 * 1024)
    deadline = time.monotonic() + MAX_DOWNLOAD_SECONDS
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r, part_path.open("wb") as f:
            total = int(r.headers.get("Content-Length") or 0)
            if total > max_bytes:
                raise RuntimeError("下载响应超过本地大小上限")
            got = 0
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("下载超过总时限")
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                got += len(chunk)
                if got > max_bytes:
                    raise RuntimeError("下载内容超过本地大小上限")
                f.write(chunk)
                h.update(chunk)
                if on_progress:
                    on_progress(got, total or expected_size)
        if expected_size and got != int(expected_size):
            raise RuntimeError("下载大小不匹配：%d/%d" % (got, int(expected_size)))
        if expected_sha and h.hexdigest().lower() != expected_sha.lower():
            raise RuntimeError("SHA-256 不匹配：%s" % dest.name)
        os.replace(part_path, dest)
    except Exception:
        try:
            part_path.unlink()
        except OSError:
            pass
        raise


def _file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _fetch_pkg(pkg, index, total, force=False):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    dest = CACHE_DIR / pkg["filename"]
    sha = pkg["sha256"].lower()
    if dest.is_file() and not force:
        try:
            if _file_sha256(dest) == sha:
                return dest
        except OSError:
            pass
    last_err = ""
    last_msg = [0.0]

    def progress(got, size):
        now = time.time()
        if now - last_msg[0] < 0.4 and got != size:
            return
        last_msg[0] = now
        if size:
            _set(message="下载 %d/%d：%s（%.1f/%.1f MB）" % (
                index, total, pkg["name"], got / 1048576.0, size / 1048576.0))
        else:
            _set(message="下载 %d/%d：%s（%.1f MB）" % (
                index, total, pkg["name"], got / 1048576.0))

    for _attempt in range(2):
        for mirror in MIRRORS:
            try:
                _download(mirror + pkg["filename"], dest, sha, on_progress=progress,
                          expected_size=int(pkg.get("size") or 0))
                return dest
            except Exception as e:
                last_err = "%s（%s）" % (mirror, e)
    raise RuntimeError("下载失败：%s；最后错误：%s" % (pkg["filename"], last_err))


def _extract_with_zstd(pkg_path, wanted, dest, zstd):
    wanted_set = {w.lstrip("./") for w in wanted}
    got = set()
    with open(pkg_path, "rb") as fh:
        with zstd.ZstdDecompressor().stream_reader(fh) as reader:
            with tarfile.open(fileobj=reader, mode="r|") as tf:
                for m in tf:
                    name = m.name.lstrip("./")
                    if name in wanted_set and m.isfile():
                        src = tf.extractfile(m)
                        if src is None:
                            continue
                        with open(dest / os.path.basename(name), "wb") as out:
                            shutil.copyfileobj(src, out)
                        got.add(name)
    return got


def _extract_with_tar_exe(pkg_path, wanted, dest):
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot") or "C:\\Windows"
    tar = shutil.which("tar") or str(Path(windir) / "System32" / "tar.exe")
    if not Path(tar).is_file():
        raise RuntimeError("系统没有可用的 tar.exe")
    tmp = dest.parent / (".x-" + dest.name + "-" + pkg_path.stem[:12])
    if tmp.exists():
        shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    try:
        r = subprocess.run([tar, "-xf", str(pkg_path), "-C", str(tmp)] + list(wanted),
                           capture_output=True, text=True, timeout=180,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout or "tar 解压失败").strip()[:200])
        got = set()
        for w in wanted:
            src = tmp / w
            if src.is_file():
                shutil.copy2(src, dest / os.path.basename(w))
                got.add(w)
        return got
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _load_zstandard(progress):
    """导入 zstandard；没有则下载固定版本的 wheel 解到缓存目录再导入。"""
    try:
        import zstandard  # noqa: F401
        return zstandard
    except Exception:
        pass
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    whl = CACHE_DIR / ZSTD_WHEEL["filename"]
    if not whl.is_file() or _file_sha256(whl) != ZSTD_WHEEL["sha256"]:
        progress("下载解压组件 zstandard wheel…")
        _download(ZSTD_WHEEL["url"], whl, ZSTD_WHEEL["sha256"])
    target = CACHE_DIR / "zstandard-wheel"
    if not (target / "zstandard" / "__init__.py").is_file():
        tmp = CACHE_DIR / ("zstandard-wheel-tmp-%d" % os.getpid())
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(whl) as z:
            for name in z.namelist():
                if not name.startswith("zstandard/") or name.endswith("/"):
                    continue
                rel = name[len("zstandard/"):]
                if not rel or ".." in rel or ":" in rel or rel.startswith(("/", "\\")):
                    continue
                out = tmp / "zstandard" / rel
                out.parent.mkdir(parents=True, exist_ok=True)
                with z.open(name) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        os.replace(tmp, target)
    if str(target) not in sys.path:
        sys.path.insert(0, str(target))
    import zstandard  # noqa: F401
    return zstandard


def _extract_members(pkg_path, wanted, dest, progress):
    """从 tar.zst 中只解出 wanted 列出的成员到 dest（扁平存放）。

    优先：已装 zstandard → Windows 自带 tar.exe（Win11 支持 zstd）→ 下载 zstandard wheel 兜底。
    """
    first = ""
    try:
        import zstandard  # noqa: F401
    except Exception:
        zstandard = None
    if zstandard is not None:
        try:
            return _extract_with_zstd(pkg_path, wanted, dest, zstandard)
        except Exception as e:
            first = str(e)
    try:
        return _extract_with_tar_exe(pkg_path, wanted, dest)
    except Exception as e2:
        second = str(e2)
        if first:
            second = first + "；" + second
    try:
        zstd = _load_zstandard(progress)
        return _extract_with_zstd(pkg_path, wanted, dest, zstd)
    except Exception as e3:
        raise RuntimeError("解压 %s 失败：%s；%s" % (pkg_path.name, second, e3))


def _run_install(force=False):
    staging = None
    try:
        total_mb = sum(int(p.get("size") or 0) for p in PACKAGES) / 1048576.0
        _set(message="准备下载（%d 个包，约 %.0f MB）" % (len(PACKAGES), total_mb))
        parent = INSTALL_DIR.parent
        parent.mkdir(parents=True, exist_ok=True)
        staging = parent / (".multiarch-tmp-%d" % os.getpid())
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True, exist_ok=True)
        total = len(PACKAGES)
        for i, pkg in enumerate(PACKAGES, 1):
            _set(message="下载 %d/%d：%s" % (i, total, pkg["name"]))
            path = _fetch_pkg(pkg, i, total, force=force)
            _set(message="解压 %d/%d：%s" % (i, total, pkg["name"]))
            got = _extract_members(path, pkg["files"], staging, _set_msg)
            missing = [f for f in pkg["files"] if f not in got]
            if missing:
                raise RuntimeError("包内缺少文件：%s" % "、".join(missing))
        exe = staging / "gdb-multiarch.exe"
        if not exe.is_file():
            raise RuntimeError("解压后缺少 gdb-multiarch.exe")
        _set(message="验证 gdb-multiarch…")
        r = subprocess.run([str(exe), "--version"], cwd=str(staging),
                           capture_output=True, text=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = ((r.stdout or "") + (r.stderr or "")).lower()
        if r.returncode != 0 or "gdb" not in out:
            detail = ((r.stderr or r.stdout or "").strip().splitlines() or [""])[-1][:160]
            raise RuntimeError("gdb-multiarch 自检失败（rc=%s）%s" % (r.returncode, detail))
        _set(message="安装到 vendor/gdb/multiarch …")
        if INSTALL_DIR.exists():
            shutil.rmtree(INSTALL_DIR)
        os.replace(staging, INSTALL_DIR)
        staging = None
        with _lock:
            _state.update(running=False, done=True, error="", message="已安装",
                          path=str(INSTALL_DIR / "gdb-multiarch.exe"))
    except Exception as e:
        with _lock:
            _state.update(running=False, done=False, error=str(e), message="")
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)


def _set_msg(msg):
    _set(message=msg)


def start_install(force=False):
    """后台启动安装（幂等：正在安装时返回当前状态，已安装直接返回）。"""
    with _lock:
        if _state.get("running"):
            return dict(_state)
        p = installed_path()
        if p and not force:
            _state.update(running=False, done=True, error="", message="已安装", path=p)
            return dict(_state)
        _state.update(running=True, done=False, error="", message="准备下载…", path="")
    t = threading.Thread(target=_run_install, args=(force,), name="emu-install", daemon=True)
    t.start()
    with _lock:
        return dict(_state)


def main(argv=None):
    global _log_cb
    args = list(sys.argv[1:] if argv is None else argv)
    if "--status" in args:
        st = status()
        print("gdb-multiarch:", st.get("path") or "未安装")
        return 0
    force = "--force" in args
    last = [""]

    def log(msg):
        if msg != last[0]:
            last[0] = msg
            print("[emu] " + msg, flush=True)

    _log_cb = log
    _run_install(force=force)
    st = status()
    if st.get("error"):
        print("[emu] 失败：" + st["error"], flush=True)
        return 1
    print("[emu] 已安装：" + (st.get("path") or ""), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
