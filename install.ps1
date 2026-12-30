#Requires -Version 5.1
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
    throw '请在支持 x64 程序的 64 位 Windows 上安装。'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Get-InstallDigest([string]$Path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($Path)
        try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
        finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}

function Get-CheckedArchive([string]$Name) {
    $path = Join-Path $PSScriptRoot "dist\$Name"
    $record = (Get-Content -LiteralPath "$path.sha256" -Raw -Encoding UTF8).Trim()
    $hash = Get-InstallDigest $path
    if ($record -ne "$hash  $Name") {
        throw "$Name SHA-256 校验失败。请从可信来源重新获取完整仓库。"
    }
    Write-Host "SHA-256 通过  $Name"
    return $path
}

function Test-ExistingInstall([string]$Source, [string]$Destination) {
    if (-not (Test-Path -LiteralPath $Destination)) { return $false }
    foreach ($file in Get-ChildItem -LiteralPath $Source -File -Recurse -Force) {
        $relative = $file.FullName.Substring($Source.Length + 1)
        $existing = Join-Path $Destination $relative
        if (-not (Test-Path -LiteralPath $existing -PathType Leaf) -or
            (Get-InstallDigest $existing) -ne (Get-InstallDigest $file.FullName)) {
            throw "已有目录中缺少文件或内容不同，已停止安装。请先备份并移走目录，再重试。目录为 $Destination"
        }
    }
    Write-Host "文件一致，跳过  $Destination"
    return $true
}

function Show-KeilEnvironment {
    $uv4 = Get-Process -Name UV4 -ErrorAction SilentlyContinue
    $roots = @($env:KEILDBG_KEIL_DIR, $env:UV4_DIR, $env:KEIL_ROOT, $env:KEIL_DIR,
               'C:\Keil_v5', 'C:\Keil', 'D:\Keil_v5', 'D:\Keil', 'E:\Keil_v5')
    $found = foreach ($dir in $roots) {
        if ($dir) {
            foreach ($file in 'UV4.exe', 'UV4\UV4.exe') {
                $candidate = [IO.Path]::Combine($dir, $file)
                if ([IO.File]::Exists($candidate)) { $candidate }
            }
        }
    }
    if ($uv4) { Write-Host '检测到正在运行的 UV4 进程。' }
    elseif ($found) { Write-Host "找到 Keil  $(@($found)[0])" }
    else { Write-Warning '常用路径中未找到 Keil。在线调试前请确认已安装 µVision。' }

    $listeners = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    if ($listeners | Where-Object { $_.Port -eq 4823 }) {
        Write-Host 'TCP 4823 正在监听。请核对端口所属进程和工程，尚未验证 UVSOCK 通信。'
    } else {
        Write-Warning '未检测到 TCP 4823 监听。请在 Keil 的 Edit → Configuration → Other 核对 UVSOCK 和实际端口，修改后重启 Keil。'
    }
}

$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Cargo.toml') -Raw -Encoding UTF8
if ($manifest -notmatch '(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"\s*$') { throw '无法确定包版本。' }
$version = $Matches[1]
$appZip = Get-CheckedArchive "keildbg-rs-$version-windows-x64.zip"
$skillZip = Get-CheckedArchive "keildbg-skill-$version.zip"
$app = Join-Path $env:LOCALAPPDATA 'Programs\keildbg'
$skill = Join-Path $env:USERPROFILE '.agents\skills\keildbg'
$exe = Join-Path $app 'keildbg-rs.exe'

# 每个临时目录和对应目标位于同一卷，目录重命名不会覆盖已有安装。
$id = [guid]::NewGuid().ToString('N')
$appStage = "$app.install-$id"
$skillStage = "$skill.install-$id"
$skillSource = Join-Path $skillStage 'keildbg'
$created = @()
try {
    foreach ($dir in $appStage, $skillStage) {
        $null = New-Item -Path $dir -ItemType Directory -ErrorAction Stop
        $created += $dir
    }
    [IO.Compression.ZipFile]::ExtractToDirectory($appZip, $appStage)
    [IO.Compression.ZipFile]::ExtractToDirectory($skillZip, $skillStage)
    $stagedExe = Join-Path $appStage 'keildbg-rs.exe'
    foreach ($path in $stagedExe, (Join-Path $skillSource 'SKILL.md')) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "安装包缺少 $path" }
    }

    $hasApp = Test-ExistingInstall $appStage $app
    $hasSkill = Test-ExistingInstall $skillSource $skill
    $actual = & $stagedExe --version
    if ($LASTEXITCODE -ne 0 -or $actual -ne "keildbg-rs $version") { throw '程序版本检查失败。' }
    if (-not $hasApp) { [IO.Directory]::Move($appStage, $app) }
    try {
        if (-not $hasSkill) { [IO.Directory]::Move($skillSource, $skill) }
    } catch {
        if (-not $hasApp) { [IO.Directory]::Move($app, $appStage) }
        throw
    }
} finally {
    foreach ($dir in $created) {
        if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir, $true) }
    }
}

Write-Host "安装完成  $actual"
Write-Host "程序  $exe"
Write-Host "技能  $skill"
if ($env:KEILDBG_EXE -and $env:KEILDBG_EXE -ne $exe) {
    Write-Warning '已设置 KEILDBG_EXE，技能会优先使用该变量指向的程序。请核对路径。'
}
try { Show-KeilEnvironment } catch { Write-Warning "环境检查未完成。$($_.Exception.Message)" }
Write-Host '请重新打开 Codex 会话以加载技能。未连接 Keil 或板卡。'
