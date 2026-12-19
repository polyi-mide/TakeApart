# 便携包发布前校验：检查运行时完整性、构建元信息，并跑一次根文件系统冒烟。
# 用法：
#   powershell -ExecutionPolicy Bypass -File .\scripts\verify-portable.ps1 -Package dist\TakeApart-portable\TakeApart-portable-2026.12.19.zip
#   powershell -ExecutionPolicy Bypass -File .\scripts\verify-portable.ps1 -Package dist\TakeApart-portable
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [switch]$Keep
)

$ErrorActionPreference = "Stop"

function Fail([string]$msg) {
    Write-Host ("错误：" + $msg)
    exit 1
}
function Say([string]$msg) {
    Write-Host $msg
}

$tmp = ""
$root = ""
$isZip = $Package -match '\.zip$'
if ($isZip) {
    if (-not (Test-Path -LiteralPath $Package)) { Fail ("找不到 zip：" + $Package) }
    $tmp = Join-Path $env:TEMP ("takeapart-verify-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    Say ("解压校验：" + $Package)
    Expand-Archive -LiteralPath $Package -DestinationPath $tmp -Force
    $dirs = @(Get-ChildItem -LiteralPath $tmp -Directory)
    if ($dirs.Count -eq 1 -and (Test-Path (Join-Path $dirs[0].FullName "TakeApart.exe"))) {
        $root = $dirs[0].FullName
    } else {
        $root = $tmp
    }
} else {
    if (-not (Test-Path -LiteralPath $Package -PathType Container)) {
        Fail ("找不到便携包目录：" + $Package)
    }
    $root = (Resolve-Path -LiteralPath $Package).Path
}

try {
    $need = @(
        "TakeApart.exe",
        "start.bat",
        "run.py",
        "vendor\python\python.exe",
        "vendor\python\pythonw.exe",
        "vendor\gdb\gdb.exe",
        "vendor\node\node.exe",
        "vendor\lib\python3.9",
        "tests\smoke_rootfs.py",
        "data\build.json",
        "data\config.json",
        "data\mcp.json"
    )
    foreach ($rel in $need) {
        if (-not (Test-Path -LiteralPath (Join-Path $root $rel))) {
            Fail ("缺少必要文件：" + $rel)
        }
    }

    $exe = Get-Item -LiteralPath (Join-Path $root "TakeApart.exe")
    if ($exe.Length -lt 1024) { Fail "TakeApart.exe 体积异常" }

    $build = Get-Content -LiteralPath (Join-Path $root "data\build.json") -Raw | ConvertFrom-Json
    if (-not $build.portable) { Fail "data\build.json 未标记 portable=true" }
    if ($build.ghidra -eq "bundled") {
        if (-not (Test-Path -LiteralPath (Join-Path $root "vendor\ghidra\support\analyzeHeadless.bat"))) {
            Fail "build.json 声称 bundled，但 vendor\ghidra 不完整"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $root "vendor\jdk\bin\java.exe"))) {
            Fail "build.json 声称 bundled，但 vendor\jdk 不完整"
        }
    } elseif ($build.ghidra -eq "downloaded-on-first-run") {
        if (Test-Path -LiteralPath (Join-Path $root "vendor\ghidra")) {
            Fail "精简便携包不应包含 vendor\ghidra（除非 build.ps1 -BundleGhidra）"
        }
        if (Test-Path -LiteralPath (Join-Path $root "vendor\jdk")) {
            Fail "精简便携包不应包含 vendor\jdk（除非 build.ps1 -BundleGhidra）"
        }
    } else {
        Fail ("未知的 ghidra 状态：" + $build.ghidra)
    }

    Say ("包体积：" + [math]::Round(((Get-ChildItem -LiteralPath $root -Recurse -File -Force |
        Measure-Object Length -Sum).Sum / 1MB), 1) + " MB")
    Say "运行根文件系统冒烟…"
    Push-Location $root
    try {
        & (Join-Path $root "vendor\python\python.exe") (Join-Path $root "tests\smoke_rootfs.py")
        if ($LASTEXITCODE -ne 0) { Fail "smoke_rootfs.py 失败" }
    } finally {
        Pop-Location
    }
    Say "PORTABLE VERIFY: PASS"
} finally {
    if ($tmp -and -not $Keep) {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
