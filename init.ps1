# TakeApart 首次初始化脚本：普通 Windows 10/11 x64（无需预装 Python / Node / GDB / Ghidra / JDK / gcc，也无需安装 conda）
# 自动把运行环境准备到项目内 vendor\。下载全部来自官方源并校验 SHA-256；可重复执行，已就绪的组件会跳过。
#
# 隔离说明：只写入本项目 vendor\（以及 data\ 下的状态文件）与临时下载缓存；不调用系统 Python / pip，不修改 PATH、注册表或系统环境变量。
#           嵌入式 Python 以隔离模式运行，等价于一个项目私有的 conda 环境，但不需要安装 conda。
#
# 用法（双击 init.bat 等价；正常使用直接双击 start.bat 或 TakeApart.exe，缺环境时会自动调用本脚本）：
#   powershell -ExecutionPolicy Bypass -File .\init.ps1
#   .\init.ps1 -SkipGhidra          # 先跳过 Ghidra/JDK（约 600MB），之后可再跑 scripts\fetch-ghidra.ps1
#   .\init.ps1 -WithLlm -WithRea    # 顺带准备本地小模型（约 0.5GB）与 REA（需要 git + npm）
#   .\init.ps1 -Force               # 重新下载并安装所有组件
# 说明：Ghidra/JDK/PyGhidra 复用 scripts\fetch-ghidra.ps1（版本与校验值写死在该脚本里）。
[CmdletBinding()]
param(
    [switch]$Force,          # 重新下载并安装所有组件
    [switch]$SkipGhidra,     # 跳过 Ghidra/JDK/PyGhidra
    [switch]$SkipGdb,        # 跳过 GDB 与 GDB Python 标准库
    [switch]$SkipNode,       # 跳过 Node.js
    [switch]$SkipLauncher,   # 不编译 TakeApart.exe 启动器
    [switch]$WithLlm,        # 顺带下载本地小模型（约 0.5GB）
    [switch]$WithRea,        # 顺带拉取并编译 REA（需要 git + npm）
    [string]$CacheDir = ""   # 下载缓存目录（默认 %TEMP%\takeapart-downloads）
)

$ErrorActionPreference = "Stop"
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
$ProgressPreference = "SilentlyContinue"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
$WinDir = $env:WINDIR
if (-not $WinDir) { $WinDir = $env:SystemRoot }
if (-not $CacheDir) { $CacheDir = Join-Path $env:TEMP "takeapart-downloads" }
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null
$script:GhidraFailed = $false

# ---------------- 固定版本与 SHA-256（与实测 vendor 一致） ----------------
$PyVersion = "3.12.10"
$PyUrl = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip"
$PySha256 = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
$PipUrl = "https://bootstrap.pypa.io/get-pip.py"

$NodeVersion = "24.22.1"
$NodeUrl = "https://nodejs.org/dist/v24.22.1/node-v24.22.1-win-x64.zip"
$NodeSha256 = "d2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5"

$GdbZipName = "winlibs-x86_64-posix-seh-gcc-16.1.0-mingw-w64ucrt-14.0.0-r2.zip"
$GdbUrl = "https://github.com/brechtsanders/winlibs_mingw/releases/download/16.1.0posix-14.0.0-ucrt-r2/" + $GdbZipName
$GdbSha256 = "78eff1e2e804b6a6320c713f084b8f820c662104a24cea6a3bfcab82032bdd60"
$GdbFiles = @(
    "gdb.exe", "gdbserver.exe",
    "libexpat-1.dll", "libgcc_s_seh-1.dll", "libgmp-10.dll", "libiconv-2.dll", "liblzma-5.dll",
    "libmman.dll", "libmpfr-6.dll", "libncursesw6.dll", "libpython3.9.dll", "libsource-highlight-4.dll",
    "libstdc++-6.dll", "libwinpthread-1.dll", "libz.dll", "libzstd.dll", "xxhash.dll"
)

$Py39Url = "https://www.python.org/ftp/python/3.9.7/python-3.9.7-embed-amd64.zip"
$Py39Sha256 = "fa5484e6141cfa055b412bc229806a0129424da11a683ecc586697ec8e340e1d"

# 纯 Python 的 sdist（如 proxy_tools）需要 setuptools 构建；嵌入式 Python 的 ._pth 会忽略 PYTHONPATH，
# 因此先装 setuptools 再用 --no-build-isolation，避免 pip 隔离构建环境不可见
$SetuptoolsVersion = "84.2.1"

# ---------------- 工具函数 ----------------
function Say([string]$msg) { Write-Host ("[init] " + $msg) }
function Warn([string]$msg) { Write-Host ("[init] 警告：" + $msg) -ForegroundColor Yellow }
function Fail([string]$msg) { Write-Host ("[init] 失败：" + $msg) -ForegroundColor Red; exit 1 }
function Step([string]$msg) { Write-Host ""; Write-Host ("== " + $msg + " ==") -ForegroundColor Cyan }

function Write-TextNoBom([string]$path, [string]$text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($path, $text, $enc)
}

function Remove-DirSafe([string]$path) {
    if (-not $path) { return }
    $full = [System.IO.Path]::GetFullPath($path)
    $rootFull = [System.IO.Path]::GetFullPath($Root)
    $cacheFull = [System.IO.Path]::GetFullPath($CacheDir)
    $inside = $full.StartsWith($rootFull + "\", [System.StringComparison]::OrdinalIgnoreCase) -or
              $full.StartsWith($cacheFull + "\", [System.StringComparison]::OrdinalIgnoreCase)
    if (-not $inside -or $full -eq $rootFull -or $full -eq $cacheFull) { throw "拒绝删除目录：$full" }
    if (Test-Path -LiteralPath $full) { Remove-Item -LiteralPath $full -Recurse -Force }
}

function Run-Native([string]$exe, [string[]]$arguments, [switch]$Quiet) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if ($Quiet) { & $exe @arguments *> $null } else { & $exe @arguments | Out-Host }
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
}

function Get-NativeText([string]$exe, [string[]]$arguments) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $exe @arguments 2>$null
        if ($LASTEXITCODE -ne 0) { return "" }
        return ((@($out) | Select-Object -First 1) + "").Trim()
    } catch {
        return ""
    } finally {
        $ErrorActionPreference = $old
    }
}

function Invoke-Download([string]$url, [string]$dest) {
    # 优先用 Windows 10 1803+ / 11 自带的 curl.exe（大文件不占内存、自带重试）；没有或失败时回退到 Invoke-WebRequest
    $curl = Join-Path $WinDir "System32\curl.exe"
    if (Test-Path -LiteralPath $curl) {
        $rc = Run-Native $curl @("-L", "--fail", "--silent", "--show-error", "--retry", "3",
                                 "--retry-delay", "2", "--connect-timeout", "30", "-o", $dest, $url) -Quiet
        if ($rc -eq 0 -and (Test-Path -LiteralPath $dest) -and ((Get-Item -LiteralPath $dest).Length -gt 0)) {
            return $true
        }
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue }
    }
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $dest -TimeoutSec 3600
        return ((Test-Path -LiteralPath $dest) -and ((Get-Item -LiteralPath $dest).Length -gt 0))
    } catch {
        return $false
    }
}

function Get-CachedFile([string]$url, [string]$name, [string]$sha256) {
    $dest = Join-Path $CacheDir $name
    if ((Test-Path -LiteralPath $dest) -and -not $Force) {
        if (-not $sha256) { return $dest }
        $actual = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLower()
        if ($actual -eq $sha256.ToLower()) { Say ("复用缓存 " + $name); return $dest }
        Warn ("缓存文件校验不匹配，重新下载：" + $name)
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    }
    $part = $dest + ".part"
    $ok = $false
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue }
        Say ("下载（" + $attempt + "/3）" + $url)
        if (Invoke-Download $url $part) { $ok = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ok) {
        if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue }
        Fail ("下载失败：" + $url + "。请检查网络或代理，或手动下载后放到 " + $CacheDir + " 再重试")
    }
    if ($sha256) {
        $actual = (Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $sha256.ToLower()) {
            Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
            Fail ("SHA-256 校验失败：" + $name + "（期望 " + $sha256 + "，实际 " + $actual + "）")
        }
    }
    Move-Item -LiteralPath $part -Destination $dest -Force
    try { Unblock-File -LiteralPath $dest -ErrorAction SilentlyContinue } catch { }
    return $dest
}

function Extract-ZipFiles([string]$zipPath, [hashtable]$map, [string]$destDir) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
    $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $hit = 0
        foreach ($entry in $zip.Entries) {
            $key = $entry.FullName.Replace("\", "/")
            if ($map.ContainsKey($key)) {
                $target = Join-Path $destDir $map[$key]
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
                $hit++
            }
        }
        if ($hit -lt $map.Count) {
            Fail ("压缩包内容不完整：" + (Split-Path -Leaf $zipPath) + "（缺少 " + ($map.Count - $hit) + " 个文件）")
        }
    } finally {
        $zip.Dispose()
    }
}

function Find-Csc {
    # Windows 10/11 自带 .NET Framework 4.x 的 C# 编译器，不依赖 gcc / Visual Studio
    foreach ($rel in @("Microsoft.NET\Framework64\v4.0.30319\csc.exe", "Microsoft.NET\Framework\v4.0.30319\csc.exe")) {
        $full = Join-Path $WinDir $rel
        if (Test-Path -LiteralPath $full) { return $full }
    }
    return $null
}

# ---------------- 1. Python 运行时与依赖 ----------------
function Ensure-Python {
    Step "1/7 Python 运行时与依赖（隔离安装到 vendor\python）"
    $pyDir = Join-Path $Root "vendor\python"
    $py = Join-Path $pyDir "python.exe"
    if ($Force -or -not (Test-Path -LiteralPath $py)) {
        $zip = Get-CachedFile $PyUrl ("python-" + $PyVersion + "-embed-amd64.zip") $PySha256
        if (Test-Path -LiteralPath $pyDir) { Remove-DirSafe $pyDir }
        New-Item -ItemType Directory -Force -Path $pyDir | Out-Null
        Expand-Archive -LiteralPath $zip -DestinationPath $pyDir -Force
        Say ("已安装嵌入式 Python " + $PyVersion + "（仅位于 vendor\python，不碰系统 Python）")
    } else {
        Say "已存在 vendor\python，跳过解压"
    }
    # 嵌入式 Python 默认隔离 site-packages：打开 import site 并加入 Lib\site-packages（按实际文件名适配任意 3.x 版本）
    $pth = Get-ChildItem -LiteralPath $pyDir -Filter "python*._pth" -File | Select-Object -First 1
    if (-not $pth) { Fail "嵌入式 Python 包中缺少 python*._pth" }
    $zipName = $pth.Name -replace '\._pth$', '.zip'
    $lines = @($zipName, ".", "Lib\site-packages", "import site")
    Write-TextNoBom $pth.FullName (($lines -join "`r`n") + "`r`n")
    $site = Join-Path $pyDir "Lib\site-packages"
    New-Item -ItemType Directory -Force -Path $site | Out-Null

    $probe = "import fastapi, uvicorn, capstone, pydantic, webview, clr_loader, pythonnet; from pypdf import PdfReader, __version__; assert __version__ == '7.2.0'"
    $ready = ((Run-Native $py @("-c", $probe) -Quiet) -eq 0)
    if ($ready -and -not $Force) {
        Say "Python 依赖已就绪"
        return
    }
    # 隔离 pip：禁用用户缓存与用户 site，优先使用二进制 wheel（扩展模块都有 wheel，不需要本机 C 编译器）
    $oldNoUser = $env:PYTHONNOUSERSITE
    $oldPipCheck = $env:PIP_DISABLE_PIP_VERSION_CHECK
    $oldPipNoCache = $env:PIP_NO_CACHE_DIR
    $env:PYTHONNOUSERSITE = "1"
    $env:PIP_DISABLE_PIP_VERSION_CHECK = "1"
    $env:PIP_NO_CACHE_DIR = "1"
    try {
        $pipOk = ((Run-Native $py @("-m", "pip", "--version") -Quiet) -eq 0)
        if (-not $pipOk) {
            $getpip = Get-CachedFile $PipUrl "get-pip.py" ""
            Say "引导 pip（只装进 vendor\python，不写用户目录缓存）…"
            $rc = Run-Native $py @($getpip, "--no-warn-script-location", "--disable-pip-version-check", "--no-cache-dir", "--no-input")
            if ($rc -ne 0) { Fail "pip 引导失败（get-pip.py）" }
        }
        Say "安装 setuptools（仅用于构建纯 Python 依赖，不需要本机 C 编译器）…"
        $rc = Run-Native $py @("-m", "pip", "install", "--disable-pip-version-check",
                               "--no-warn-script-location", "--no-cache-dir", "--no-input",
                               "--prefer-binary", ("setuptools==" + $SetuptoolsVersion))
        if ($rc -ne 0) { Fail "setuptools 安装失败" }
        $req = Join-Path $Root "requirements.txt"
        if (-not (Test-Path -LiteralPath $req)) { Fail "缺少 requirements.txt" }
        Say "安装 requirements.txt（fastapi / uvicorn / capstone / pywebview / pythonnet 等）…"
        $rc = Run-Native $py @("-m", "pip", "install", "--disable-pip-version-check",
                               "--no-warn-script-location", "--no-cache-dir", "--no-input",
                               "--prefer-binary", "--no-build-isolation", "-r", $req)
        if ($rc -ne 0) { Fail "pip install 失败（请检查网络或代理设置后重试）" }
        if ((Run-Native $py @("-c", $probe) -Quiet) -ne 0) { Fail "Python 依赖自检失败（fastapi/uvicorn/capstone/webview 导入失败）" }
        Say "Python 依赖安装完成（全部位于 vendor\python\Lib\site-packages）"
    } finally {
        if ($null -eq $oldNoUser) { Remove-Item Env:PYTHONNOUSERSITE -ErrorAction SilentlyContinue } else { $env:PYTHONNOUSERSITE = $oldNoUser }
        if ($null -eq $oldPipCheck) { Remove-Item Env:PIP_DISABLE_PIP_VERSION_CHECK -ErrorAction SilentlyContinue } else { $env:PIP_DISABLE_PIP_VERSION_CHECK = $oldPipCheck }
        if ($null -eq $oldPipNoCache) { Remove-Item Env:PIP_NO_CACHE_DIR -ErrorAction SilentlyContinue } else { $env:PIP_NO_CACHE_DIR = $oldPipNoCache }
    }
}

# ---------------- 2. Node.js ----------------
function Ensure-Node {
    Step "2/7 Node.js 运行时（MCP/REA 子进程与 UI 测试）"
    $nodeExe = Join-Path $Root "vendor\node\node.exe"
    if (-not $SkipNode) {
        $ver = ""
        if (Test-Path -LiteralPath $nodeExe) { $ver = Get-NativeText $nodeExe @("--version") }
        if ($ver -match '^v\d+\.' -and -not $Force) {
            Say ("已存在 Node.js " + $ver + "，跳过")
        } else {
            $zip = Get-CachedFile $NodeUrl ("node-v" + $NodeVersion + "-win-x64.zip") $NodeSha256
            $nodeDir = Join-Path $Root "vendor\node"
            $prefix = "node-v" + $NodeVersion + "-win-x64/"
            $map = @{
                ($prefix + "node.exe") = "node.exe"
                ($prefix + "LICENSE") = "LICENSE"
            }
            Extract-ZipFiles $zip $map $nodeDir
            $ver = Get-NativeText $nodeExe @("--version")
            if (-not ($ver -match '^v\d+\.')) { Fail "Node.js 安装自检失败" }
            Say ("已安装 Node.js " + $ver + "（仅位于 vendor\node）")
        }
    } else {
        Say "已跳过（-SkipNode）"
    }
}

# ---------------- 3. GDB + GDB Python 标准库 ----------------
function Ensure-Gdb {
    Step "3/7 GDB 调试器与 GDB Python 标准库"
    $gdbDir = Join-Path $Root "vendor\gdb"
    $gdbExe = Join-Path $gdbDir "gdb.exe"
    $libDir = Join-Path $Root "vendor\lib\python3.9"
    if (-not $SkipGdb) {
        if ((Test-Path -LiteralPath $gdbExe) -and -not $Force) {
            Say "已存在 vendor\gdb\gdb.exe，跳过"
        } else {
            $zip = Get-CachedFile $GdbUrl $GdbZipName $GdbSha256
            $map = @{}
            foreach ($n in $GdbFiles) { $map["mingw64/bin/$n"] = $n }
            Extract-ZipFiles $zip $map $gdbDir
            $copying = Join-Path $Root "LICENSES\GPL-3.0.txt"
            if (Test-Path -LiteralPath $copying) {
                Copy-Item -LiteralPath $copying -Destination (Join-Path $gdbDir "COPYING") -Force
            }
            $notice = @(
                "# GDB 17.2（MinGW-w64 构建）许可证与源码说明",
                "",
                "本目录内的 gdb.exe、gdbserver.exe 与运行期 DLL 来自 winlibs（Brecht Sanders）的",
                "MinGW-w64 16.1.0 r2 构建：<https://winlibs.com/>",
                "GDB 采用 GNU GPL v3 或更新版本，许可证全文见同目录 COPYING。",
                "",
                "对应源码：<https://ftp.gnu.org/gnu/gdb/gdb-17.2.tar.xz>",
                "完整组件与许可证清单见项目根目录 THIRD-PARTY-NOTICES.md 与 LICENSES/。"
            ) -join "`r`n"
            Write-TextNoBom (Join-Path $gdbDir "README-LICENSE.md") ($notice + "`r`n")
            Say "已安装 GDB 17.2（MinGW-w64 构建，含运行期 DLL）"
        }
    } else {
        Say "已跳过 GDB（-SkipGdb）"
    }

    if (-not $SkipGdb) {
        if ((Test-Path -LiteralPath (Join-Path $libDir "encodings")) -and -not $Force) {
            Say "已存在 vendor\lib\python3.9，跳过"
        } else {
            $zip39 = Get-CachedFile $Py39Url "python-3.9.7-embed-amd64.zip" $Py39Sha256
            $tmp = Join-Path $CacheDir "_init_py39"
            if (Test-Path -LiteralPath $tmp) { Remove-DirSafe $tmp }
            Expand-Archive -LiteralPath $zip39 -DestinationPath $tmp -Force
            $inner = Join-Path $tmp "python39.zip"
            if (-not (Test-Path -LiteralPath $inner)) { Fail "python-3.9.7 嵌入式包中缺少 python39.zip" }
            if (Test-Path -LiteralPath $libDir) { Remove-DirSafe $libDir }
            New-Item -ItemType Directory -Force -Path $libDir | Out-Null
            Expand-Archive -LiteralPath $inner -DestinationPath $libDir -Force
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
            Say "已安装 GDB 内嵌 Python 3.9 标准库（vendor\lib\python3.9）"
        }
        # 自检必须在标准库就绪之后：GDB 启动时会初始化内嵌 Python
        $rc = Run-Native $gdbExe @("--version") -Quiet
        if ($rc -ne 0) { Fail "GDB 启动自检失败（vendor\gdb\gdb.exe）" }
    }
}

# ---------------- 4. Ghidra / JDK / PyGhidra ----------------
function Ensure-Ghidra {
    Step "4/7 Ghidra 静态分析内核（Ghidra 12.2 + JDK 25 + PyGhidra）"
    if ($SkipGhidra) {
        Say "已跳过（-SkipGhidra）；静态分析需要时请运行 scripts\fetch-ghidra.ps1"
        return
    }
    $ready = (Test-Path -LiteralPath (Join-Path $Root "vendor\ghidra\support\analyzeHeadless.bat")) -and
             (Test-Path -LiteralPath (Join-Path $Root "vendor\jdk\bin\java.exe")) -and
             (Test-Path -LiteralPath (Join-Path $Root "vendor\python\Lib\site-packages\pyghidra"))
    if ($ready -and -not $Force) {
        Say "已就绪，跳过"
        return
    }
    $script = Join-Path $Root "scripts\fetch-ghidra.ps1"
    if (-not (Test-Path -LiteralPath $script)) {
        Warn "缺少 scripts\fetch-ghidra.ps1，跳过 Ghidra"
        $script:GhidraFailed = $true
        return
    }
    Say "调用 scripts\fetch-ghidra.ps1（约 600MB，首次较慢，可中断后重试）…"
    $psArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $script, "-CacheDir", $CacheDir)
    if ($Force) { $psArgs += "-Force" }
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & powershell.exe @psArgs
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($rc -ne 0) {
        # Ghidra 下载失败不阻塞启动：核心运行环境就绪即可先用，联网后重新运行 init.bat 自动补齐
        $script:GhidraFailed = $true
        Warn "Ghidra 内核准备失败（不影响启动；联网后重新运行 init.bat 或 scripts\fetch-ghidra.ps1 会自动补齐）"
        return
    }
    Say "Ghidra 内核已就绪"
}

# ---------------- 5. 启动器 TakeApart.exe ----------------
function Ensure-Launcher {
    Step "5/7 启动器 TakeApart.exe（系统自带 .NET 编译器，无需 gcc）"
    if ($SkipLauncher) {
        Say "已跳过（-SkipLauncher）；仍可双击 start.bat 启动"
        return
    }
    $src = Join-Path $Root "launcher\TakeApart.cs"
    $exe = Join-Path $Root "TakeApart.exe"
    if (-not (Test-Path -LiteralPath $src)) { Warn "缺少 launcher\TakeApart.cs，跳过"; return }
    $need = $Force -or -not (Test-Path -LiteralPath $exe)
    if (-not $need) {
        $need = (Get-Item -LiteralPath $src).LastWriteTimeUtc -gt (Get-Item -LiteralPath $exe).LastWriteTimeUtc
    }
    if (-not $need) {
        Say "TakeApart.exe 已是最新，跳过"
        return
    }
    $built = $false
    $csc = Find-Csc
    if ($csc) {
        $rc = Run-Native $csc @("/nologo", "/target:winexe", "/optimize+", "/codepage:65001",
                                "/r:System.dll", ("/out:" + $exe), $src)
        if ($rc -eq 0 -and (Test-Path -LiteralPath $exe)) { $built = $true }
    }
    if (-not $built) {
        # 回退：PowerShell 自带 Add-Type（同样使用系统内置 .NET Framework 编译器）
        try {
            if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue }
            Add-Type -Path $src -OutputAssembly $exe -OutputType WindowsApplication -ReferencedAssemblies @("System.dll") -ErrorAction Stop
            if (Test-Path -LiteralPath $exe) { $built = $true }
        } catch { }
    }
    if (-not $built) {
        Warn "启动器编译失败（不影响使用，可直接双击 start.bat）"
        return
    }
    Say ("已生成 TakeApart.exe（" + (Get-Item -LiteralPath $exe).Length + " 字节）")
}

# ---------------- 6. 可选组件 ----------------
function Ensure-Optional {
    Step "6/7 可选组件"
    if ($WithLlm) {
        $script = Join-Path $Root "scripts\fetch-llm.ps1"
        if (Test-Path -LiteralPath $script) {
            Say "准备本地小模型（scripts\fetch-llm.ps1）…"
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script
            if ($LASTEXITCODE -ne 0) { Warn "本地小模型准备失败，可稍后重试或忽略" }
        } else {
            Warn "缺少 scripts\fetch-llm.ps1"
        }
    }
    if ($WithRea) {
        $script = Join-Path $Root "scripts\fetch-rea.ps1"
        if (Test-Path -LiteralPath $script) {
            Say "准备 REA（scripts\fetch-rea.ps1，需要 git 与 npm）…"
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script
            if ($LASTEXITCODE -ne 0) { Warn "REA 准备失败（可在界面中使用 rea-npx 或稍后重试）" }
        } else {
            Warn "缺少 scripts\fetch-rea.ps1"
        }
    }
    if (-not $WithLlm -and -not $WithRea) {
        Say "未勾选本地小模型 / REA；需要时加 -WithLlm / -WithRea，或在界面内按需下载"
    }
}

# ---------------- 7. 自检与总结 ----------------
function Test-WebView2 {
    $keys = @(
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        "HKCU:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    )
    foreach ($k in $keys) {
        try {
            $v = (Get-ItemProperty -Path $k -Name pv -ErrorAction Stop).pv
            if ($v) { return ("WebView2 Runtime " + $v) }
        } catch { }
    }
    $candidates = @()
    if (${env:ProgramFiles(x86)}) { $candidates += (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe") }
    if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe") }
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return "Microsoft Edge（应用窗口回退模式）" }
    }
    return ""
}

function Show-Summary {
    Step "7/7 环境自检"
    $ok = $true
    $py = Join-Path $Root "vendor\python\python.exe"
    if (Test-Path -LiteralPath $py) {
        $ver = Get-NativeText $py @("-c", "import sys; print(sys.version.split()[0])")
        $imports = ((Run-Native $py @("-c", "import fastapi, uvicorn, capstone, webview") -Quiet) -eq 0)
        if ($ver -and $imports) { Say ("正常  Python " + $ver + " + 运行依赖（项目内隔离）") }
        else { Warn "Python 依赖不完整（可重新运行 init.ps1）"; $ok = $false }
    } else {
        Warn "缺少 vendor\python\python.exe"; $ok = $false
    }
    $node = Join-Path $Root "vendor\node\node.exe"
    if (Test-Path -LiteralPath $node) {
        $nv = Get-NativeText $node @("--version")
        if ($nv) { Say ("正常  Node.js " + $nv) } else { Warn "Node.js 启动失败"; $ok = $false }
    } else {
        Warn "缺少 vendor\node\node.exe（MCP/REA 与 UI 测试不可用）"
    }
    if (Test-Path -LiteralPath (Join-Path $Root "vendor\gdb\gdb.exe")) {
        Say "正常  GDB 调试器（vendor\gdb）"
    } else {
        Warn "缺少 vendor\gdb\gdb.exe（动态调试不可用）"
    }
    if (Test-Path -LiteralPath (Join-Path $Root "vendor\lib\python3.9\encodings")) {
        Say "正常  GDB Python 标准库（vendor\lib\python3.9）"
    } else {
        Warn "缺少 vendor\lib\python3.9"
    }
    $ghidraOk = (Test-Path -LiteralPath (Join-Path $Root "vendor\ghidra\support\analyzeHeadless.bat")) -and
                (Test-Path -LiteralPath (Join-Path $Root "vendor\jdk\bin\java.exe")) -and
                (Test-Path -LiteralPath (Join-Path $Root "vendor\python\Lib\site-packages\pyghidra"))
    if ($ghidraOk) {
        Say "正常  Ghidra 静态分析内核（Ghidra 12.2 + JDK 25 + PyGhidra）"
    } elseif ($SkipGhidra) {
        Say "跳过  Ghidra 内核（静态分析前请运行 scripts\fetch-ghidra.ps1）"
    } else {
        Warn "Ghidra 内核不完整（静态分析暂不可用；联网后重新运行 init.bat 或 scripts\fetch-ghidra.ps1 补齐）"
    }
    if (Test-Path -LiteralPath (Join-Path $Root "TakeApart.exe")) {
        Say "正常  启动器 TakeApart.exe"
    } else {
        Say "提示  未生成 TakeApart.exe；可直接双击 start.bat 启动"
    }
    $wv = Test-WebView2
    if ($wv) { Say ("正常  界面运行时：" + $wv) }
    else { Warn "未检测到 WebView2 或 Edge：可用浏览器模式 vendor\python\python.exe run.py" }
    $free = 0
    try {
        $drv = New-Object System.IO.DriveInfo((Get-Item -LiteralPath $Root).PSDrive.Name)
        $free = [math]::Round($drv.AvailableFreeSpace / 1GB, 1)
    } catch { }
    if ($free -gt 0) { Say ("磁盘剩余空间：" + $free + " GB") }
    return $ok
}

# ---------------- 主流程 ----------------
if ($PSVersionTable.PSVersion.Major -lt 5) { Fail "需要 Windows 自带的 PowerShell 5.1 或更高版本" }
if (-not [Environment]::Is64BitOperatingSystem) { Fail "仅支持 64 位 Windows" }

Write-Host "TakeApart 首次初始化（Windows 10/11 x64，免安装、隔离到 vendor\）" -ForegroundColor Cyan
Say ("项目目录：" + $Root)
Say ("下载缓存：" + $CacheDir + "（可随时删除）")
Say "隔离方式：不调用/不修改系统 Python、pip、PATH、注册表；所有组件只装进本目录 vendor\"

Ensure-Python
Ensure-Node
Ensure-Gdb
Ensure-Ghidra
Ensure-Launcher
Ensure-Optional
$ok = Show-Summary

Write-Host ""
if ($ok) {
    if ($script:GhidraFailed) {
        Write-Host "初始化完成：核心运行环境已就绪，可双击 start.bat 或 TakeApart.exe 启动。" -ForegroundColor Green
        Write-Host "Ghidra 静态分析内核尚未就绪：联网后重新运行 init.bat（或 scripts\fetch-ghidra.ps1）会自动补齐。" -ForegroundColor Yellow
    } else {
        Write-Host "初始化完成：双击 start.bat 或 TakeApart.exe 启动 TakeApart（缺少环境时也会自动初始化）。" -ForegroundColor Green
    }
    Write-Host "（所有文件只在本目录 vendor\ 内；下载缓存 $CacheDir 可随时删除；重新执行本脚本会跳过已就绪组件）"
    exit 0
} else {
    Write-Host "初始化未完全成功，请查看上方警告后重新运行 init.bat。" -ForegroundColor Yellow
    exit 1
}
