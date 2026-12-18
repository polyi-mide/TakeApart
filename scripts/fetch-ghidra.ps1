# 拉取 Ghidra 静态分析内核（开源替代 IDA）与配套 JDK
# 用法：powershell -ExecutionPolicy Bypass -File .\scripts\fetch-ghidra.ps1
#       .\scripts\fetch-ghidra.ps1 -Force          # 强制重新下载
#       .\scripts\fetch-ghidra.ps1 -SkipJdk        # 已有 JDK 21+，只装 Ghidra
# 说明：装到 vendor\ghidra、vendor\jdk，并把 pyghidra/jpype1 解包进 vendor\python。
#       全部来自官方源（NSA GitHub Releases / Adoptium / PyPI），不含任何本机绝对路径。
#       Ghidra 12.2 要求 JDK 25（见 Ghidra\application.properties 的 application.java.min）。
[CmdletBinding()]
param(
    [string]$GhidraVersion = "12.2",
    [string]$GhidraBuild = "20261016",
    [string]$JdkVersion = "25",
    [string]$CacheDir = "",
    [switch]$SkipJdk,
    [switch]$ReinstallWheels,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

$Scripts = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $Scripts
$Vendor = Join-Path $Root "vendor"
$SitePackages = Join-Path $Vendor "python\Lib\site-packages"
$StateFile = Join-Path $Root "data\ghidra.json"
if (-not $CacheDir) { $CacheDir = Join-Path $env:TEMP "takeapart-downloads" }
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null

function Say([string]$msg) { Write-Host ("[ghidra] " + $msg) }
function Fail([string]$msg) { Write-Host ("[ghidra] 失败：" + $msg); exit 1 }

function Get-File([string]$url, [string]$dest) {
    if ((Test-Path $dest) -and -not $Force) {
        Say ("复用已下载文件 " + (Split-Path -Leaf $dest))
        return $dest
    }
    $part = $dest + ".part"
    if (Test-Path $part) { Remove-Item $part -Force }
    Say ("下载 " + $url)
    try {
        $ProgressPreference = "SilentlyContinue"
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $part -TimeoutSec 3600
    } catch {
        if (Test-Path $part) { Remove-Item $part -Force -ErrorAction SilentlyContinue }
        Fail ("下载中断（" + $_.Exception.Message + "）。可手动下载后放到 " + $CacheDir + " 再重试")
    }
    Move-Item -LiteralPath $part -Destination $dest -Force
    return $dest
}

function Expand-Zip([string]$zip, [string]$dest) {
    if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Say ("解压 " + (Split-Path -Leaf $zip) + " …")
    $tar = Get-Command tar.exe -ErrorAction SilentlyContinue
    if ($tar) {
        & tar.exe -xf $zip -C $dest
        if ($LASTEXITCODE -eq 0) { return }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $dest)
}

# ---------------- 1. Ghidra ----------------
$ghidraDest = Join-Path $Vendor "ghidra"
$headless = Join-Path $ghidraDest "support\analyzeHeadless.bat"
if ((Test-Path $headless) -and -not $Force) {
    Say ("已存在 Ghidra：" + $ghidraDest)
} else {
    $zipName = "ghidra_" + $GhidraVersion + "_PUBLIC_" + $GhidraBuild + ".zip"
    $url = "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_" +
           $GhidraVersion + "_build/" + $zipName
    $zip = Get-File $url (Join-Path $CacheDir $zipName)
    $tmp = Join-Path $CacheDir "_ghidra_extract"
    Expand-Zip $zip $tmp
    $inner = Get-ChildItem -LiteralPath $tmp -Directory | Select-Object -First 1
    if (-not $inner) { Fail "Ghidra 压缩包结构异常" }
    if (Test-Path $ghidraDest) { Remove-Item $ghidraDest -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $Vendor | Out-Null
    Move-Item -LiteralPath $inner.FullName -Destination $ghidraDest
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path (Join-Path $ghidraDest "support\analyzeHeadless.bat"))) {
        Fail "Ghidra 解压后未找到 support\analyzeHeadless.bat"
    }
    Say ("Ghidra 已安装到 " + $ghidraDest)
}

# ---------------- 2. JDK ----------------
$jdkDest = Join-Path $Vendor "jdk"
$javaExe = Join-Path $jdkDest "bin\java.exe"
$needJdk = (-not (Test-Path $javaExe)) -or $Force
if ($SkipJdk) {
    Say "已跳过 JDK（-SkipJdk）"
} elseif (-not $needJdk) {
    Say ("已存在 JDK：" + $jdkDest)
} else {
    $api = "https://api.adoptium.net/v3/binary/latest/$JdkVersion/ga/windows/x64/jdk/hotspot/normal/eclipse?project=jdk"
    $zip = Get-File $api (Join-Path $CacheDir ("temurin-" + $JdkVersion + "-jdk-win-x64.zip"))
    $tmp = Join-Path $CacheDir "_jdk_extract"
    Expand-Zip $zip $tmp
    $inner = Get-ChildItem -LiteralPath $tmp -Directory | Select-Object -First 1
    if (-not $inner) { Fail "JDK 压缩包结构异常" }
    if (Test-Path $jdkDest) { Remove-Item $jdkDest -Recurse -Force }
    Move-Item -LiteralPath $inner.FullName -Destination $jdkDest
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path $javaExe)) { Fail "JDK 解压后未找到 bin\java.exe" }
    Say ("JDK 已安装到 " + $jdkDest)
}

# ---------------- 3. PyGhidra（纯 Python 侧绑定） ----------------
function Get-WheelUrl([string]$project, [string]$match) {
    $meta = Invoke-RestMethod -Uri ("https://pypi.org/pypi/" + $project + "/json") -TimeoutSec 120
    $files = $meta.releases.($meta.info.version)
    foreach ($f in $files) {
        if ($f.filename -like $match) { return $f.url }
    }
    return $null
}

function Install-Wheel([string]$project, [string]$match, [string]$module = "") {
    $targets = @((Join-Path $SitePackages $project), (Join-Path $SitePackages ($project.Replace("-", "_"))))
    if ($module) { $targets += (Join-Path $SitePackages $module) }
    $present = $false
    foreach ($t in $targets) { if (Test-Path $t) { $present = $true } }
    $forceWheel = $Force -or $ReinstallWheels
    if ($present -and -not $forceWheel) {
        Say ($project + " 已存在，跳过")
        return
    }
    $url = Get-WheelUrl $project $match
    if (-not $url) { Fail ("找不到适配当前 Python 的 " + $project + " wheel（" + $match + "）") }
    $name = Split-Path -Leaf ([uri]::UnescapeDataString($url))
    $whl = Get-File $url (Join-Path $CacheDir $name)
    $tmp = Join-Path $CacheDir ("_whl_" + $project)
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($whl, $tmp)
    New-Item -ItemType Directory -Force -Path $SitePackages | Out-Null
    foreach ($item in Get-ChildItem -LiteralPath $tmp -Force) {
        if ($item.Name -like "*.data") { continue }
        Copy-Item -LiteralPath $item.FullName -Destination $SitePackages -Recurse -Force
    }
    # wheel 规范：*.data\platlib、*.data\purelib 要落到 site-packages 根，
    # *.data\scripts 落到 vendor\python\Scripts（delvewheel 打包的 DLL 就在这里）
    $scriptsDir = Join-Path $Vendor "python\Scripts"
    foreach ($dataDir in Get-ChildItem -LiteralPath $tmp -Directory -Filter "*.data") {
        foreach ($sub in Get-ChildItem -LiteralPath $dataDir.FullName -Directory) {
            $target = $SitePackages
            if ($sub.Name -eq "scripts") {
                $target = $scriptsDir
                New-Item -ItemType Directory -Force -Path $target | Out-Null
            }
            foreach ($entry in Get-ChildItem -LiteralPath $sub.FullName -Force) {
                Copy-Item -LiteralPath $entry.FullName -Destination $target -Recurse -Force
            }
        }
    }
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    Say ($project + " 已解包到 vendor\python\Lib\site-packages")
}

if (-not (Test-Path $SitePackages)) { Fail "缺少 vendor\python\Lib\site-packages（Python 运行时未随项目携带）" }
Install-Wheel "pyghidra" "pyghidra-*.whl" "pyghidra"
Install-Wheel "jpype1" "jpype1-*cp312*win_amd64.whl" "jpype"
Install-Wheel "packaging" "packaging-*-py3-none-any.whl" "packaging"

# ---------------- 4. 自检 + 状态 ----------------
$py = Join-Path $Vendor "python\python.exe"
if (-not (Test-Path $py)) { Fail "缺少 vendor\python\python.exe" }
$env:GHIDRA_INSTALL_DIR = $ghidraDest
if (Test-Path $javaExe) { $env:JAVA_HOME = $jdkDest }
Say "自检：导入 pyghidra …"
$ErrorActionPreference = "Continue"
$probe = & $py -c "import pyghidra; print('pyghidra ' + pyghidra.__version__)" 2>&1 | Out-String
$rc = $LASTEXITCODE
$ErrorActionPreference = "Stop"
Say ($probe.Trim())
if ($rc -ne 0) { Fail "pyghidra 导入失败（见上方输出）" }

$verFile = Join-Path $ghidraDest "Ghidra\application.properties"
$appVersion = ""
if (Test-Path $verFile) {
    $line = Select-String -LiteralPath $verFile -Pattern "^application.version=" | Select-Object -First 1
    if ($line) { $appVersion = ($line.Line -split "=", 2)[1] }
}
$state = [ordered]@{
    engine          = "ghidra"
    ghidra_dir      = "vendor\ghidra"
    ghidra_version  = $appVersion
    java_home       = $(if (Test-Path $javaExe) { "vendor\jdk" } else { "" })
    python          = "vendor\python\python.exe"
    updated_at      = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
}
$json = $state | ConvertTo-Json -Depth 4
$dataDir = Split-Path -Parent $StateFile
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
$enc = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($StateFile, $json, $enc)

Say ("完成：Ghidra " + $appVersion + " + JDK 就绪，静态分析可直接使用")
