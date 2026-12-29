# 拉取 Ghidra 静态分析内核（开源替代 IDA）与配套 JDK
# 用法：powershell -ExecutionPolicy Bypass -File .\scripts\fetch-ghidra.ps1
#       .\scripts\fetch-ghidra.ps1 -Force          # 强制重新下载
#       .\scripts\fetch-ghidra.ps1 -SkipJdk        # 已有 JDK 25，只装 Ghidra
# 说明：装到 vendor\ghidra、vendor\jdk，并把 pyghidra/jpype1 解包进 vendor\python。
#       全部来自官方源（NSA GitHub Releases / Adoptium / PyPI），不含任何本机绝对路径。
#       版本与 SHA-256 全部写死：Ghidra 12.2 build 20261016、Temurin JDK 25.0.5.1+2、
#       pyghidra 3.2.0、jpype1 1.8.1、packaging 26.4；下载后逐一校验，不匹配即删除并中止。
#       Ghidra 12.2 要求 JDK 25（见 Ghidra\application.properties 的 application.java.min）。
[CmdletBinding()]
param(
    [string]$GhidraVersion = "12.2",
    [string]$GhidraBuild = "20261016",
    [string]$GhidraSha256 = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67",
    [string]$JdkUrl = "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip",
    [string]$JdkSha256 = "849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b",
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
$portable = $false
try {
    if ($env:TAKEAPART_PORTABLE -match '^(1|true|yes|on)$') { $portable = $true }
    $marker = Join-Path $Root "data\build.json"
    if ((Test-Path -LiteralPath $marker) -and ((Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json).portable)) { $portable = $true }
} catch {}
$dataRoot = $env:TAKEAPART_DATA_DIR
if (-not $dataRoot) {
    if ($portable) { $dataRoot = Join-Path $Root "data" }
    else {
        $localAppData = $env:LOCALAPPDATA
        if (-not $localAppData) { $localAppData = Join-Path $HOME "AppData\Local" }
        $dataRoot = Join-Path $localAppData "TakeApart\data"
    }
}
New-Item -ItemType Directory -Force -Path $dataRoot | Out-Null
$StateFile = Join-Path $dataRoot "ghidra.json"
if (-not $CacheDir) { $CacheDir = Join-Path $env:TEMP "takeapart-downloads" }
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null

function Say([string]$msg) { Write-Host ("[ghidra] " + $msg) }
function Fail([string]$msg) { Write-Host ("[ghidra] 失败：" + $msg); exit 1 }

function Invoke-Download([string]$url, [string]$dest) {
    # 优先用 Windows 10 1803+ / 11 自带的 curl.exe（大文件不占内存、自带重试）；没有或失败时回退到 Invoke-WebRequest
    $winDir = $env:WINDIR
    if (-not $winDir) { $winDir = $env:SystemRoot }
    $curl = Join-Path $winDir "System32\curl.exe"
    if (Test-Path -LiteralPath $curl) {
        $old = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $curl -L --fail --silent --show-error --retry 3 --retry-delay 2 --connect-timeout 30 -o $dest $url
            $rc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $old
        }
        if ($rc -eq 0 -and (Test-Path -LiteralPath $dest) -and ((Get-Item -LiteralPath $dest).Length -gt 0)) { return $true }
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue }
    }
    try {
        $ProgressPreference = "SilentlyContinue"
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $dest -TimeoutSec 3600
        return ((Test-Path -LiteralPath $dest) -and ((Get-Item -LiteralPath $dest).Length -gt 0))
    } catch {
        return $false
    }
}

function Get-File([string]$url, [string]$dest) {
    if ((Test-Path $dest) -and -not $Force) {
        Say ("复用已下载文件 " + (Split-Path -Leaf $dest))
        return $dest
    }
    $part = $dest + ".part"
    $ok = $false
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        if (Test-Path $part) { Remove-Item $part -Force -ErrorAction SilentlyContinue }
        Say ("下载（" + $attempt + "/3）" + $url)
        if (Invoke-Download $url $part) { $ok = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ok) {
        if (Test-Path $part) { Remove-Item $part -Force -ErrorAction SilentlyContinue }
        Fail ("下载中断（" + $url + "）。请检查网络或代理，或手动下载后放到 " + $CacheDir + " 再重试")
    }
    Move-Item -LiteralPath $part -Destination $dest -Force
    try { Unblock-File -LiteralPath $dest -ErrorAction SilentlyContinue } catch { }
    return $dest
}

function Assert-Sha256([string]$path, [string]$expected, [string]$label) {
    if (-not $expected) { return }
    Say ("校验 SHA-256：" + $label)
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected.ToLower()) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        Fail ("SHA-256 不匹配（" + $label + "）：期望 " + $expected + "，实际 " + $actual + "；已删除该文件，请重试下载")
    }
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
    Assert-Sha256 $zip $GhidraSha256 ("Ghidra " + $GhidraVersion)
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
    # 写死版本与 SHA-256（Temurin 25.0.5.1+2），不再跟随 "latest" 漂移
    $jdkZipName = Split-Path -Leaf ([uri]::UnescapeDataString($JdkUrl))
    $zip = Get-File $JdkUrl (Join-Path $CacheDir $jdkZipName)
    Assert-Sha256 $zip $JdkSha256 "Temurin JDK"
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
function Get-WheelUrl([string]$project, [string]$version, [string]$match) {
    $meta = Invoke-RestMethod -Uri ("https://pypi.org/pypi/" + $project + "/" + $version + "/json") -TimeoutSec 120
    foreach ($f in $meta.urls) {
        if ($f.filename -like $match) { return $f.url }
    }
    return $null
}

function Install-Wheel([string]$project, [string]$version, [string]$match, [string]$sha256, [string]$module = "") {
    $targets = @((Join-Path $SitePackages $project), (Join-Path $SitePackages ($project.Replace("-", "_"))))
    if ($module) { $targets += (Join-Path $SitePackages $module) }
    $present = $false
    foreach ($t in $targets) { if (Test-Path $t) { $present = $true } }
    $forceWheel = $Force -or $ReinstallWheels
    if ($present -and -not $forceWheel) {
        Say ($project + " 已存在，跳过")
        return
    }
    $url = Get-WheelUrl $project $version $match
    if (-not $url) { Fail ("找不到适配当前 Python 的 " + $project + " wheel（" + $match + "）") }
    $name = Split-Path -Leaf ([uri]::UnescapeDataString($url))
    $whl = Get-File $url (Join-Path $CacheDir $name)
    Assert-Sha256 $whl $sha256 ($project + " wheel")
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
Install-Wheel "pyghidra" "3.2.0" "pyghidra-3.2.0-*.whl" "9a8c4a5825daa51fc1a94c13380c9526c7ceda2e51bdba5e05c6f035c3c6d971" "pyghidra"
Install-Wheel "jpype1" "1.8.1" "jpype1-1.8.1-cp312-cp312-win_amd64.whl" "0a13024e78f15ce818d2c464e5c777cf27666b20416ea944d93b449e9fc269b2" "jpype"
Install-Wheel "packaging" "26.4" "packaging-26.4-py3-none-any.whl" "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2" "packaging"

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
