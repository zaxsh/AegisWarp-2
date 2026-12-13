<#
.SYNOPSIS
    Compiles the standalone Windows x64 Inno Setup 6 installer (AegisWarp-2-v<Version>-win-x64-Setup.exe).
#>
[CmdletBinding()]
param(
    [string]$Version = "2.0.0",
    [string]$OutputDir = "",
    [string]$AppDir = "",
    [string]$IsccPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "dist"
} elseif (-not [System.IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir = Join-Path $repoRoot $OutputDir
}
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)

if ([string]::IsNullOrWhiteSpace($AppDir)) {
    $AppDir = Join-Path $repoRoot "App"
} elseif (-not [System.IO.Path]::IsPathRooted($AppDir)) {
    $AppDir = Join-Path $repoRoot $AppDir
}
$AppDir = [System.IO.Path]::GetFullPath($AppDir)

function Resolve-InnoSetupCompiler {
    param([string]$ExplicitPath)

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath)) {
            throw "Explicit ISCC.exe path not found: $ExplicitPath"
        }
        return [System.IO.Path]::GetFullPath($ExplicitPath)
    }

    $candidates = @()
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }

    $pf86 = ${env:ProgramFiles(x86)}
    if (-not [string]::IsNullOrWhiteSpace($pf86)) {
        $candidates += (Join-Path $pf86 "Inno Setup 6\ISCC.exe")
    }
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
        $candidates += (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
    }
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $candidates += (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
    }

    foreach ($cand in ($candidates | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $cand) {
            return [System.IO.Path]::GetFullPath($cand)
        }
    }

    throw "Inno Setup 6 (ISCC.exe) not found. Install it via: winget install --id JRSoftware.InnoSetup --exact --scope user"
}

$requiredBinaries = @("AegisWarp.exe", "aegiswarp-core.exe", "aegis_wfp.dll", "wintun.dll")
foreach ($b in $requiredBinaries) {
    $p = Join-Path $AppDir $b
    if (-not (Test-Path -LiteralPath $p)) {
        throw "Missing required binary $p — run scripts\build.ps1 first."
    }
}

$requiredAssets = @("aegiswarp.ico", "wizard-sidebar.bmp", "wizard-small.bmp")
foreach ($a in $requiredAssets) {
    $ap = Join-Path $repoRoot (Join-Path "installer\assets" $a)
    if (-not (Test-Path -LiteralPath $ap)) {
        throw "Missing installer asset $ap — run scripts\generate-installer-assets.ps1 first."
    }
}

$issPath = Join-Path $repoRoot "installer\AegisWarp2.iss"
if (-not (Test-Path -LiteralPath $issPath)) {
    throw "Missing Inno Setup script: $issPath"
}

$iscc = Resolve-InnoSetupCompiler -ExplicitPath $IsccPath
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$setupName = "AegisWarp-2-v$Version-win-x64-Setup.exe"
$setupPath = Join-Path $OutputDir $setupName
if (Test-Path -LiteralPath $setupPath) {
    Remove-Item -LiteralPath $setupPath -Force
}

Write-Host "[installer] Using ISCC: $iscc"
Write-Host "[installer] Staging App binaries from: $AppDir"
Write-Host "[installer] Compiling $setupName ..."

$isccArgs = @(
    "/Q",
    "/DMyAppVersion=$Version",
    "/DMySourceRoot=$repoRoot",
    "/DMyAppDir=$AppDir",
    "/DMyOutputDir=$OutputDir",
    $issPath
)

& $iscc @isccArgs
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

if (-not (Test-Path -LiteralPath $setupPath)) {
    throw "Expected installer executable not found after compilation: $setupPath"
}

# Verify valid PE MZ header
$fs = [System.IO.File]::OpenRead($setupPath)
try {
    $hdr = New-Object byte[] 2
    $read = $fs.Read($hdr, 0, 2)
    if ($read -lt 2 -or $hdr[0] -ne 0x4D -or $hdr[1] -ne 0x5A) {
        throw "Compiled installer failed PE MZ header check: $setupPath"
    }
} finally {
    $fs.Dispose()
}

$sizeMb = [math]::Round((Get-Item -LiteralPath $setupPath).Length / 1MB, 2)
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $setupPath).Hash.ToLowerInvariant()
Write-Host "[installer] Built: $setupPath ($sizeMb MB)"
Write-Host "[installer] SHA-256: $hash"
