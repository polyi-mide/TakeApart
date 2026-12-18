# 拉取并编译 REA（MCP 逆向桥，可选组件）
# 用法：powershell -ExecutionPolicy Bypass -File .\scripts\fetch-rea.ps1
# 说明：默认安装到 TakeApart 的同级目录，装完在“分析助手”页点“重载”即可看到服务。
[CmdletBinding()]
param(
    [string]$Dir = "",
    [switch]$SkipInstall
)

$ErrorActionPreference = "Stop"
$Scripts = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $Scripts
if (-not $Dir) { $Dir = Join-Path (Split-Path -Parent $Root) "rea" }
$Repo = "https://github.com/morluto/rea.git"

Write-Host "REA 目录：$Dir"

$git = Get-Command git -ErrorAction SilentlyContinue
if (-not $git) { Write-Host "缺少 git，请先安装 Git for Windows 后重试"; exit 1 }

if (Test-Path (Join-Path $Dir "package.json")) {
    Write-Host "已存在 REA 源码，执行 git pull…"
    & git -C $Dir pull --ff-only
} else {
    Write-Host "克隆 REA 源码…"
    & git clone --depth 1 $Repo $Dir
}
if ($LASTEXITCODE -ne 0) { Write-Host "获取 REA 源码失败"; exit 1 }

if ($SkipInstall) {
    Write-Host "已跳过 npm 安装（-SkipInstall）"
    Write-Host "完成后请手动执行：cd `"$Dir`"; npm install; npm run compile"
    exit 0
}

$npm = Get-Command npm -ErrorAction SilentlyContinue
if (-not $npm) {
    Write-Host "缺少 npm：请安装 Node.js 22/24 后重试；或改用 data\mcp.json 里的 rea-npx（需联网）"
    exit 1
}

Push-Location $Dir
try {
    Write-Host "安装依赖（首次较慢）…"
    & npm install --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { Write-Host "npm install 失败"; exit 1 }
    Write-Host "编译 REA…"
    & npm run compile
    if ($LASTEXITCODE -ne 0) { Write-Host "npm run compile 失败"; exit 1 }
} finally {
    Pop-Location
}

$entry = Join-Path $Dir "dist\mcp\main.js"
if (Test-Path $entry) {
    Write-Host "完成：$entry"
    Write-Host "回到 TakeApart → 分析助手 → MCP 服务 → 重载/启动"
} else {
    Write-Host "编译完成但未找到 dist\mcp\main.js，请检查 REA 的编译输出"
}
