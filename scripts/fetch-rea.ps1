# 拉取并编译 REA（MCP 逆向桥，可选组件）
# 用法：powershell -ExecutionPolicy Bypass -File .\scripts\fetch-rea.ps1
# 说明：默认安装到 TakeApart 的同级目录，装完在“分析助手”页点“重载”即可看到服务。
[CmdletBinding()]
param(
    [string]$Dir = "",
    # Pin the optional provider to a reviewed commit.  Pass an explicit commit
    # when deliberately upgrading, then review the diff before running npm.
    [string]$Ref = "ce315f04843ed3d70ba7659013dfffb68fc1e144",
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
    if (-not (Test-Path (Join-Path $Dir ".git"))) {
        Write-Host "目标目录已有源码但不是 Git 仓库，拒绝覆盖：$Dir"
        exit 1
    }
    Write-Host "已存在 REA 源码，获取并切换到固定提交：$Ref"
    & git -C $Dir fetch --depth 1 origin $Ref
    if ($LASTEXITCODE -eq 0) { & git -C $Dir checkout --detach --force $Ref }
} else {
    Write-Host "克隆 REA 源码并获取固定提交：$Ref"
    & git clone --filter=blob:none --no-checkout $Repo $Dir
    if ($LASTEXITCODE -eq 0) { & git -C $Dir fetch --depth 1 origin $Ref }
    if ($LASTEXITCODE -eq 0) { & git -C $Dir checkout --detach --force $Ref }
}
if ($LASTEXITCODE -ne 0) { Write-Host "获取 REA 源码失败"; exit 1 }

$resolved = (& git -C $Dir rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $resolved -ne $Ref) {
    Write-Host "REA 提交校验失败：期望 $Ref，实际 $resolved"; exit 1
}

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
