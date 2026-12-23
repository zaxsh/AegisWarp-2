<#
.SYNOPSIS
    PowerShell 5.1-safe UAC self-elevating atomic updater for AegisWarp-2.
    Stops service & GUI, waits for file-handle release, copies all 4 core binaries, verifies SHA-256, and restarts.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceAppDir,
    [string]$TargetAppDir = "",
    [switch]$LaunchUi
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not [System.IO.Path]::IsPathRooted($SourceAppDir)) {
    $SourceAppDir = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $SourceAppDir))
} else {
    $SourceAppDir = [System.IO.Path]::GetFullPath($SourceAppDir)
}

if ([string]::IsNullOrWhiteSpace($TargetAppDir)) {
    $TargetAppDir = Join-Path (Split-Path -Parent $PSScriptRoot) "App"
} elseif (-not [System.IO.Path]::IsPathRooted($TargetAppDir)) {
    $TargetAppDir = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $TargetAppDir))
} else {
    $TargetAppDir = [System.IO.Path]::GetFullPath($TargetAppDir)
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $elevArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -SourceAppDir `"$SourceAppDir`" -TargetAppDir `"$TargetAppDir`""
    if ($LaunchUi) { $elevArgs += " -LaunchUi" }
    Start-Process -FilePath "powershell.exe" -ArgumentList $elevArgs -Verb RunAs -Wait
    exit 0
}

$coreFiles = @("AegisWarp.exe", "aegiswarp-core.exe", "aegis_wfp.dll", "wintun.dll")
foreach ($f in $coreFiles) {
    $src = Join-Path $SourceAppDir $f
    if (-not (Test-Path -LiteralPath $src)) {
        throw "Source binary missing: $src"
    }
}

$serviceName = "AegisWarp2Service"
$svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
$wasRunning = ($null -ne $svc -and $svc.Status -ne "Stopped")

if ($wasRunning) {
    Write-Host "[update] Stopping $serviceName ..."
    & sc.exe stop $serviceName | Out-Null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 25) {
        Start-Sleep -Milliseconds 300
        $cur = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($null -eq $cur -or $cur.Status -eq "Stopped") { break }
    }
}

# Close any running UI / core executables holding handles inside TargetAppDir.
Get-Process -Name "AegisWarp", "aegiswarp-core" -ErrorAction SilentlyContinue | ForEach-Object {
    try {
        if ($_.Path -and $_.Path.StartsWith($TargetAppDir, [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
        }
    } catch { }
}

function Wait-FileUnlocked {
    param([string]$Path, [int]$TimeoutSeconds = 20)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        try {
            $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
            $fs.Close()
            return
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    throw "Timed out waiting for file handle release on $Path"
}

New-Item -ItemType Directory -Force -Path $TargetAppDir | Out-Null

foreach ($f in $coreFiles) {
    $src = Join-Path $SourceAppDir $f
    $dst = Join-Path $TargetAppDir $f
    Wait-FileUnlocked -Path $dst

    $srcHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $src).Hash
    Copy-Item -LiteralPath $src -Destination $dst -Force
    $dstHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dst).Hash
    if ($srcHash -ne $dstHash) {
        throw "SHA-256 verification failed after copying $f!"
    }
    Write-Host "[update] Verified $f ($dstHash)"
}

if ($wasRunning) {
    Write-Host "[update] Restarting $serviceName ..."
    Start-Service -Name $serviceName
}

if ($LaunchUi) {
    $uiExe = Join-Path $TargetAppDir "AegisWarp.exe"
    Start-Process -FilePath $uiExe
}

Write-Host "[update] Atomic update completed successfully."
