# TakeApart 本地小模型准备脚本：下载 llama.cpp 运行时 + Qwen2.5-0.5B-Instruct（约 0.5GB）
# 用法：
#   powershell -ExecutionPolicy Bypass -File .\scripts\fetch-llm.ps1
#   .\scripts\fetch-llm.ps1 -Status
#   .\scripts\fetch-llm.ps1 -Stop
#   .\scripts\fetch-llm.ps1 -Force     # 删除 vendor\llm 后重新下载
[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Stop,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

$python = Join-Path $Root "vendor\python\python.exe"
if (-not (Test-Path $python)) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) {
        Write-Host "错误：找不到 Python 运行时（vendor\python\python.exe）" -ForegroundColor Red
        exit 1
    }
    $python = $cmd.Source
}

$script = Join-Path $Root "scripts\fetch_llm.py"
if (-not (Test-Path $script)) {
    Write-Host "错误：缺少 scripts\fetch_llm.py" -ForegroundColor Red
    exit 1
}

if ($Force) {
    $llm = Join-Path $Root "vendor\llm"
    if (Test-Path $llm) {
        Write-Host "删除旧的 vendor\llm …"
        Remove-Item -LiteralPath $llm -Recurse -Force
    }
}

$cliArgs = @($script, "--root", $Root)
if ($Status) { $cliArgs += "--status" }
elseif ($Stop) { $cliArgs += "--stop" }
else { $cliArgs += "--prepare" }

& $python @cliArgs
exit $LASTEXITCODE
