<#
.SYNOPSIS
    Packages AegisWarp-2 into a standalone Windows x64 Setup.exe installer, a clean portable ZIP release,
    and SHA256SUMS.txt inside dist\.
#>
[CmdletBinding()]
param(
    [string]$Version = "2.0.0",
    [string]$AppDir = "",
    [switch]$SkipInstaller
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($AppDir)) {
    $appDir = Join-Path $repoRoot "App"
} elseif ([System.IO.Path]::IsPathRooted($AppDir)) {
    $appDir = $AppDir
} else {
    $appDir = Join-Path $repoRoot $AppDir
}
$appDir = [System.IO.Path]::GetFullPath($appDir)

$distDir = Join-Path $repoRoot "dist"
$stageDir = Join-Path $repoRoot ".cache\pkg-stage\AegisWarp-2-v$Version-win-x64"
$zipName = "AegisWarp-2-v$Version-win-x64-portable.zip"
$zipPath = Join-Path $distDir $zipName
$setupName = "AegisWarp-2-v$Version-win-x64-Setup.exe"
$setupPath = Join-Path $distDir $setupName
$sumsPath = Join-Path $distDir "SHA256SUMS.txt"

$requiredBinaries = @("AegisWarp.exe", "aegiswarp-core.exe", "aegis_wfp.dll", "wintun.dll")
foreach ($b in $requiredBinaries) {
    $p = Join-Path $appDir $b
    if (-not (Test-Path -LiteralPath $p)) {
        throw "Missing required binary $p — run scripts\build.ps1 first."
    }
}

if (Test-Path -LiteralPath $stageDir) {
    Remove-Item -LiteralPath $stageDir -Recurse -Force
}
$stageApp = Join-Path $stageDir "App"
$stageScripts = Join-Path $stageDir "scripts"
$stageInstaller = Join-Path $stageDir "installer"
$stageDocs = Join-Path $stageDir "docs"
New-Item -ItemType Directory -Force -Path $stageApp, $stageScripts, $stageInstaller, $stageDocs, $distDir | Out-Null

# Stage clean portable ZIP layout (exact 4 binaries + runtime scripts + CLI installer + user docs).
foreach ($b in $requiredBinaries) {
    Copy-Item -LiteralPath (Join-Path $appDir $b) -Destination (Join-Path $stageApp $b) -Force
}
foreach ($s in @("Install-Service.ps1", "Uninstall-Service.ps1", "Update-Install.ps1")) {
    Copy-Item -LiteralPath (Join-Path $repoRoot (Join-Path "scripts" $s)) -Destination (Join-Path $stageScripts $s) -Force
}
foreach ($i in @("setup.cmd", "setup.ps1")) {
    $srcInst = Join-Path $repoRoot (Join-Path "installer" $i)
    if (Test-Path -LiteralPath $srcInst) {
        Copy-Item -LiteralPath $srcInst -Destination (Join-Path $stageInstaller $i) -Force
    }
}
foreach ($d in @("ARCHITECTURE.md", "OPERATIONS.md", "SECURITY.md")) {
    Copy-Item -LiteralPath (Join-Path $repoRoot (Join-Path "docs" $d)) -Destination (Join-Path $stageDocs $d) -Force
}
Copy-Item -LiteralPath (Join-Path $repoRoot "README.md") -Destination (Join-Path $stageDir "README.md") -Force

if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
}
Compress-Archive -Path (Join-Path $stageDir "*") -DestinationPath $zipPath -CompressionLevel Optimal -Force

if (-not $SkipInstaller) {
    & (Join-Path $PSScriptRoot "build-installer.ps1") -Version $Version -OutputDir $distDir -AppDir $appDir
    if ($LASTEXITCODE -ne 0) {
        throw "build-installer.ps1 failed with exit code $LASTEXITCODE"
    }
}

$lines = @()
if (-not $SkipInstaller) {
    $setupHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $setupPath).Hash.ToLowerInvariant()
    $lines += "$setupHash  $setupName"
}
$zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
$lines += "$zipHash  $zipName"
foreach ($b in $requiredBinaries) {
    $bp = Join-Path $appDir $b
    $bh = (Get-FileHash -Algorithm SHA256 -LiteralPath $bp).Hash.ToLowerInvariant()
    $lines += "$bh  App/$b"
}

[System.IO.File]::WriteAllLines($sumsPath, $lines, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "=== Package Created ==="
if (-not $SkipInstaller) {
    Write-Host "EXE : $setupPath ($([math]::Round((Get-Item -LiteralPath $setupPath).Length / 1MB, 2)) MB)"
}
Write-Host "ZIP : $zipPath ($([math]::Round((Get-Item -LiteralPath $zipPath).Length / 1MB, 2)) MB)"
Write-Host "SUMS: $sumsPath"
Get-Content -LiteralPath $sumsPath
