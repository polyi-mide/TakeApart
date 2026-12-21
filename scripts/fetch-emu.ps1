# 安装 gdb-multiarch 到 vendor\gdb\multiarch（ARM / MIPS / ARM64 远程调试与固件模拟需要）
# 用法：powershell -ExecutionPolicy Bypass -File .\scripts\fetch-emu.ps1
#       .\scripts\fetch-emu.ps1 -Force     # 忽略缓存重新下载
# 说明：从 MSYS2 官方仓库（自动切换多个镜像）下载固定版本的 gdb-multiarch 与所需运行时 DLL，
#       校验 SHA-256 后只解出 exe 与 DLL 到 vendor\gdb\multiarch；只写项目目录与临时下载缓存，
#       不修改系统环境、PATH 或注册表。也可以在界面「动态调试 → 固件模拟」点「安装 gdb-multiarch」。
#       Windows 没有官方 qemu-user 构建，本脚本不下载 qemu；需要模拟时请自备 qemu-*.exe
#       放进 vendor\qemu 或加入 PATH，或在 WSL/Linux 里运行 qemu-*-static -g 后用「远程目标」接入。
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$Status
)

$ErrorActionPreference = "Stop"
$Scripts = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $Scripts
$python = Join-Path $Root "vendor\python\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    Write-Host "[emu] 失败：缺少 vendor\python\python.exe，请先运行 init.ps1" -ForegroundColor Red
    exit 1
}
$pyArgs = @((Join-Path $Scripts "fetch_emu.py"))
if ($Force) { $pyArgs += "--force" }
if ($Status) { $pyArgs += "--status" }
Push-Location $Root
try {
    & $python @pyArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
