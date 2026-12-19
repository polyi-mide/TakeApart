# TakeApart 便携构建脚本：自检 → 编译启动器 → 打包 → 元信息 → 校验
# 用法：
#   powershell -ExecutionPolicy Bypass -File .\build.ps1
#   .\build.ps1 -Clean -Smoke -Zip
#   .\build.ps1 -BundleGhidra        # 把 vendor\ghidra 与 vendor\jdk 一起打进包（离线可用，体积大）
#   .\build.ps1 -BundleLLM           # 把 vendor\llm 本地小模型一起打进包（离线可用，+约 0.5GB）
[CmdletBinding()]
param(
    [switch]$Clean,          # 清理源码树里的运行产物（缓存、数据库、日志、报告）
    [switch]$SkipLauncher,   # 跳过 TakeApart.exe 重编译
    [switch]$Smoke,          # 构建后跑冒烟测试
    [switch]$Zip,            # 额外生成 zip 分发包
    [switch]$BundleGhidra,   # 打包 Ghidra 内核与 JDK（默认不打包，由 scripts\fetch-ghidra.ps1 首次下载）
    [switch]$BundleLLM,      # 打包本地小模型与 llama.cpp（默认不打包，由界面或 scripts\fetch-llm.ps1 首次下载）
    [string]$OutDir = "dist",
    [string]$PackageName = "TakeApart-portable",
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
$Log = Join-Path $Root "build.log"
if (Test-Path $Log) { Remove-Item $Log -Force }

function Say([string]$msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $msg
    Write-Host $line
    Add-Content -LiteralPath $Log -Value $line -Encoding UTF8
}
function Fail([string]$msg) {
    Say ("错误：" + $msg)
    exit 1
}
function Write-TextNoBom([string]$path, [string]$text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($path, $text, $enc)
}

if (-not $Version) { $Version = Get-Date -Format "yyyy.MM.dd" }

# ---------------- 1. 环境自检 ----------------
Say "== 1/6 环境自检 =="
$required = @(
    @{ Path = "vendor\python\pythonw.exe"; Name = "Python 运行时" },
    @{ Path = "vendor\gdb\gdb.exe"; Name = "GDB 调试器" },
    @{ Path = "vendor\node\node.exe"; Name = "Node.js 运行时" },
    @{ Path = "vendor\lib\python3.9"; Name = "GDB Python 标准库" }
)
foreach ($item in $required) {
    if (Test-Path (Join-Path $Root $item.Path)) {
        Say ("  正常  " + $item.Name)
    } else {
        Fail ("缺少组件：" + $item.Name + "（" + $item.Path + "）")
    }
}
# 公开发布硬性检查：商业授权组件绝不能进入发布目录
foreach ($rel in @("vendor\ida", "vendor\python\Lib\site-packages\idapro")) {
    if (Test-Path (Join-Path $Root $rel)) {
        Fail ("检测到需要商业授权的组件：" + $rel + "；请先移出项目目录再打包")
    }
}
foreach ($rel in @("LICENSE", "THIRD-PARTY-NOTICES.md", "LICENSES\GPL-3.0.txt", "LICENSES\Apache-2.0.txt", "vendor\gdb\COPYING")) {
    if (-not (Test-Path (Join-Path $Root $rel))) {
        Fail ("缺少许可证文件：" + $rel)
    }
}
Say "  正常  MIT 许可证与第三方许可证文件"
$ghidraReady = Test-Path (Join-Path $Root "vendor\ghidra\support\analyzeHeadless.bat")
$jdkReady = Test-Path (Join-Path $Root "vendor\jdk\bin\java.exe")
$pyghidraReady = Test-Path (Join-Path $Root "vendor\python\Lib\site-packages\pyghidra")
if ($ghidraReady -and $jdkReady -and $pyghidraReady) {
    Say "  正常  Ghidra 静态分析内核（含 JDK 与 PyGhidra）"
} else {
    Say "  提示  Ghidra 内核不完整：打包仍会继续，使用者首次运行需执行 scripts\fetch-ghidra.ps1"
}
$llmReady = (Test-Path (Join-Path $Root "vendor\llm\llama-server.exe")) -and
    (Test-Path (Join-Path $Root "vendor\llm\models\qwen2.5-0.5b-instruct-q4_k_m.gguf"))
if ($llmReady) {
    Say "  正常  本地小模型（llama.cpp + Qwen2.5-0.5B）"
} else {
    Say "  提示  本地小模型未下载：打包仍会继续，首次使用由界面或 scripts\fetch-llm.ps1 下载（约 0.5GB）"
}

function Find-Gcc {
    if ($env:TAKEAPART_GCC -and (Test-Path $env:TAKEAPART_GCC)) { return $env:TAKEAPART_GCC }
    $cmd = Get-Command gcc -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($rel in @("vendor\toolchain\bin\gcc.exe", "..\mingw64\bin\gcc.exe", "..\msys64\mingw64\bin\gcc.exe")) {
        $full = Join-Path $Root $rel
        if (Test-Path $full) { return (Resolve-Path $full).Path }
    }
    if ($env:MINGW_HOME) {
        $g = Join-Path $env:MINGW_HOME "bin\gcc.exe"
        if (Test-Path $g) { return $g }
    }
    return $null
}

$python = Join-Path $Root "vendor\python\python.exe"

# ---------------- 2. 编译启动器 ----------------
Say "== 2/6 编译启动器 =="
if ($SkipLauncher) {
    Say "  已跳过（-SkipLauncher）"
} else {
    $gcc = Find-Gcc
    if (-not $gcc) { Fail "找不到 gcc；请安装 MinGW-w64 或设置 TAKEAPART_GCC 指向 gcc.exe" }
    Say ("  使用 " + $gcc)
    & $gcc -O2 -s -mwindows "launcher\TakeApart.c" -o "TakeApart.exe" -luser32
    if ($LASTEXITCODE -ne 0) { Fail "启动器编译失败" }
    Say ("  TakeApart.exe 已生成（" + (Get-Item "TakeApart.exe").Length + " 字节）")
}

# ---------------- 3. 清理源码树（可选） ----------------
Say "== 3/6 清理运行产物 =="
if ($Clean) {
    Get-ChildItem -Path $Root -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($rel in @("data\db\work", "data\fw", "data\drops", "data\reports", "data\exports", "data\logs")) {
        $p = Join-Path $Root $rel
        if (Test-Path $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Get-ChildItem -Path (Join-Path $Root "data") -File -Include "*.log", "*.tmp" -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Say "  已清理缓存、数据库、解包产物与日志"
} else {
    Say "  仅做打包排除（加 -Clean 可同时清理源码树）"
}

# ---------------- 4. 组装便携包 ----------------
Say "== 4/6 组装便携包 =="
if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $distRoot = $OutDir
} else {
    $distRoot = Join-Path $Root $OutDir
}
$stage = Join-Path $distRoot $PackageName
if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

$xd = @($distRoot, (Join-Path $Root ".git"),
        (Join-Path $Root "data"), (Join-Path $Root "dist"), "__pycache__")
if (-not $BundleGhidra) {
    $xd += (Join-Path $Root "vendor\ghidra")
    $xd += (Join-Path $Root "vendor\jdk")
}
if (-not $BundleLLM) {
    $xd += (Join-Path $Root "vendor\llm")
}
$roboArgs = @($Root, $stage, "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP",
              "/XD") + $xd + @("/XF", "*.log", "*.pyc", "build.log")
& robocopy @roboArgs | Out-Null
if ($LASTEXITCODE -ge 8) {
    Say "  robocopy 失败，改用逐文件复制…"
    function Copy-Tree([string]$src, [string]$dst) {
        New-Item -ItemType Directory -Force -Path $dst | Out-Null
        foreach ($item in Get-ChildItem -LiteralPath $src -Force) {
            if ($item.PSIsContainer) {
                if ($item.Name -eq "__pycache__") { continue }
                if ($xd -contains $item.FullName) { continue }
                Copy-Tree $item.FullName (Join-Path $dst $item.Name)
            } else {
                if ($item.Extension -eq ".pyc") { continue }
                if ($item.Name -eq "build.log") { continue }
                Copy-Item -LiteralPath $item.FullName -Destination $dst -Force
            }
        }
    }
    Copy-Tree $Root $stage
}

# 干净的 data 目录：只带配置模板，不带任何本机产物
$dataDir = Join-Path $stage "data"
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
$configTemplate = @'
{
  "gdb_cmd": "vendor\\gdb\\gdb.exe",
  "remote": "",
  "last_path": "samples\\keygenme.exe",
  "agent": {}
}
'@
$mcpTemplate = @'
{
  "servers": [
    {
      "name": "rea",
      "enabled": true,
      "command": "node",
      "args": ["scripts/rea.mjs", "mcp"],
      "cwd": "../rea",
      "requires": ["dist/mcp/main.js", "node_modules"],
      "timeout": 600,
      "note": "REA 7.0（MIT，284 个 MCP 工具，可选）；自动复用 vendor/ghidra 与 vendor/jdk。源码检出缺少 Windows native 控件时，Ghidra 后端不可用，离线 inspect_* 工具仍可用。"
    },
    {
      "name": "rea-npx",
      "enabled": false,
      "command": "npx",
      "args": ["-y", "rea-agents@7.0.0", "mcp"],
      "cwd": "",
      "requires": [],
      "timeout": 600,
      "note": "REA 发布包（含 Windows native 控件；首次启动需联网）。本地源码缺少 native/windows/build 时优先用它。"
    }
  ]
}
'@
Write-TextNoBom (Join-Path $dataDir "config.json") $configTemplate
Write-TextNoBom (Join-Path $dataDir "mcp.json") $mcpTemplate
# 试跑配置固定用默认模板：本机启用过的命令可能含个人路径，且试跑默认必须关闭
$modelTestTemplate = @'
{
  "enabled": false,
  "command": "",
  "threads": 4,
  "ctx": 512,
  "max_tokens": 64,
  "timeout": 120
}
'@
Write-TextNoBom (Join-Path $dataDir "model_test.json") $modelTestTemplate

# ---------------- 5. 构建元信息 ----------------
Say "== 5/6 生成构建元信息 =="
$pyVersion = (& $python -c "import sys; print(sys.version.split()[0])") 2>$null
$gccLine = ""
if (-not $SkipLauncher) { $gccLine = (& $gcc --version | Select-Object -First 1) }
$engineState = "downloaded-on-first-run"
if ($BundleGhidra) { $engineState = "bundled" }
$llmState = "downloaded-on-first-run"
if ($BundleLLM) { $llmState = "bundled" }
$buildInfo = [ordered]@{
    name          = "TakeApart"
    version       = $Version
    built_at      = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    portable      = $true
    python        = "$pyVersion"
    gcc           = "$gccLine"
    static_engine = "ghidra"
    ghidra        = $engineState
    local_llm     = $llmState
    license       = "MIT"
    notes         = "所有路径均相对于本目录；可直接整体复制/移动"
}
$buildJson = $buildInfo | ConvertTo-Json -Depth 4
Write-TextNoBom (Join-Path $dataDir "build.json") $buildJson

$noticeSrc = Join-Path $Root "THIRD-PARTY-NOTICES.md"
if (Test-Path $noticeSrc) {
    Copy-Item $noticeSrc (Join-Path $stage "THIRD-PARTY-NOTICES.md") -Force
}
Say ("  版本 " + $Version + "（静态引擎：Ghidra / " + $engineState + "）")

# ---------------- 6. 校验 + 冒烟 ----------------
Say "== 6/6 校验 =="
$patterns = @(("C:" + "\Users"), ("D:" + "\"), ("C:" + "\Program Files"))
$hits = @()
$scanFiles = Get-ChildItem -LiteralPath $stage -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object {
        $_.FullName -notmatch "\\vendor\\" -and
        $_.Name -ne "build.ps1" -and
        $_.Extension -in @(".py", ".js", ".mjs", ".c", ".json", ".md", ".bat", ".ps1")
    }
foreach ($f in $scanFiles) {
    foreach ($pat in $patterns) {
        $m = Select-String -LiteralPath $f.FullName -SimpleMatch -Pattern $pat -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($m) { $hits += ($f.FullName.Substring($stage.Length + 1) + " -> " + $pat) }
    }
}
if ($hits.Count -gt 0) {
    Say ("  警告：发现 " + $hits.Count + " 处绝对路径")
    $hits | Select-Object -First 10 | ForEach-Object { Say ("    " + $_) }
} else {
    Say "  未发现绝对路径"
}

$total = (Get-ChildItem -LiteralPath $stage -Recurse -File -Force -ErrorAction SilentlyContinue |
    Measure-Object Length -Sum)
Say ("  包体积 " + [math]::Round($total.Sum / 1MB, 1) + " MB / " + $total.Count + " 个文件")

if ($Smoke) {
    Say "  运行冒烟测试…"
    foreach ($t in @("smoke_hw.py", "smoke_rootfs.py", "smoke_static.py", "smoke_firmware.py", "smoke_debug.py")) {
        Say ("    " + $t)
        & $python (Join-Path $Root ("tests\" + $t)) | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail ("冒烟测试失败：" + $t) }
    }
    Say "  冒烟测试通过"
}

$zipPath = ""
if ($Zip) {
    Say "  生成 zip…"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zipPath = Join-Path $distRoot ($PackageName + "-" + $Version + ".zip")
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $stage, $zipPath, [System.IO.Compression.CompressionLevel]::Fastest, $true)
    Say ("  " + $zipPath + "（" + [math]::Round((Get-Item $zipPath).Length / 1MB, 1) + " MB）")
}

Say ("完成：便携包位于 " + $stage)
