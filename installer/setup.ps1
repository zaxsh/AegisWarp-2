<#
.SYNOPSIS
    AegisWarp-2 Universal Installer (Windows PowerShell 5.1-safe).
    Supports interactive menu or silent CLI flags: User, Machine, Portable, Uninstall.
#>
[CmdletBinding()]
param(
    [ValidateSet("", "User", "Machine", "Portable", "Uninstall")]
    [string]$Mode = "",
    [string]$InstallDir = "",
    [switch]$Silent,
    [switch]$SkipService
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$packageRoot = Split-Path -Parent $PSScriptRoot
$sourceApp = Join-Path $packageRoot "App"
$sourceScripts = Join-Path $packageRoot "scripts"
$sourceDocs = Join-Path $packageRoot "docs"
$sourceReadme = Join-Path $packageRoot "README.md"

function Test-IsAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-StartMenuShortcut {
    param(
        [string]$Folder,
        [string]$Name,
        [string]$TargetExe,
        [string]$WorkingDir,
        [string]$Description
    )
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    $lnkPath = Join-Path $Folder "$Name.lnk"
    $shell = New-Object -ComObject WScript.Shell
    $sc = $shell.CreateShortcut($lnkPath)
    $sc.TargetPath = $TargetExe
    $sc.WorkingDirectory = $WorkingDir
    $sc.Description = $Description
    $sc.Save()
    return $lnkPath
}

function Write-DualStartMenuShortcuts {
    param([string]$TargetExe, [string]$WorkingDir)
    # 1. Per-user Start Menu shortcut (always writable).
    $userStart = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\AegisWarp-2"
    $uLnk = New-StartMenuShortcut -Folder $userStart -Name "AegisWarp-2" -TargetExe $TargetExe -WorkingDir $WorkingDir -Description "AegisWarp-2 Local-First Privacy Suite"
    Write-Host "[installer] Created per-user Start Menu shortcut: $uLnk"

    # 2. All-users %ProgramData% Start Menu shortcut when writable (ensures Windows Search indexing).
    $commonStart = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\AegisWarp-2"
    try {
        $cLnk = New-StartMenuShortcut -Folder $commonStart -Name "AegisWarp-2" -TargetExe $TargetExe -WorkingDir $WorkingDir -Description "AegisWarp-2 Local-First Privacy Suite"
        Write-Host "[installer] Created all-users Start Menu shortcut: $cLnk"
    } catch {
        Write-Host "[installer] Skipped all-users Start Menu shortcut (non-elevated)."
    }
}

function Remove-DualStartMenuShortcuts {
    $dirs = @(
        (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\AegisWarp-2"),
        (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\AegisWarp-2")
    )
    foreach ($d in $dirs) {
        if (Test-Path -LiteralPath $d) {
            try { Remove-Item -LiteralPath $d -Recurse -Force } catch { }
        }
    }
}

if ([string]::IsNullOrWhiteSpace($Mode)) {
    if ($Silent) {
        $Mode = "User"
    } else {
        Write-Host "========================================="
        Write-Host "  AegisWarp-2 Universal Windows Installer"
        Write-Host "========================================="
        Write-Host "  [1] User Install     (%LOCALAPPDATA%\Programs\AegisWarp2)"
        Write-Host "  [2] Machine Install  (%ProgramFiles%\AegisWarp2 + Windows Service)"
        Write-Host "  [3] Portable Extract (Custom folder, no registry/service)"
        Write-Host "  [4] Uninstall        (Remove service, shortcuts, and binaries)"
        $choice = Read-Host "Select mode [1-4]"
        switch ($choice) {
            "1" { $Mode = "User" }
            "2" { $Mode = "Machine" }
            "3" { $Mode = "Portable" }
            "4" { $Mode = "Uninstall" }
            default { throw "Invalid selection: $choice" }
        }
    }
}

if ($Mode -eq "Machine" -and -not (Test-IsAdmin)) {
    Write-Host "[installer] Machine install requires elevation; requesting UAC..."
    $elevArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Mode Machine"
    if (-not [string]::IsNullOrWhiteSpace($InstallDir)) { $elevArgs += " -InstallDir `"$InstallDir`"" }
    if ($Silent) { $elevArgs += " -Silent" }
    if ($SkipService) { $elevArgs += " -SkipService" }
    Start-Process -FilePath "powershell.exe" -ArgumentList $elevArgs -Verb RunAs -Wait
    exit 0
}

if ($Mode -eq "Uninstall") {
    if (Test-IsAdmin) {
        $uninst = Join-Path $sourceScripts "Uninstall-Service.ps1"
        if (Test-Path -LiteralPath $uninst) {
            & $uninst -RestoreInternet
        }
    } else {
        Write-Warning "Running non-elevated; if AegisWarp2Service is installed, re-run elevated to remove the Windows Service."
    }
    Remove-DualStartMenuShortcuts
    $defaultDirs = @(
        (Join-Path $env:LOCALAPPDATA "Programs\AegisWarp2"),
        (Join-Path $env:ProgramFiles "AegisWarp2")
    )
    if (-not [string]::IsNullOrWhiteSpace($InstallDir)) { $defaultDirs = @($InstallDir) }
    foreach ($dir in $defaultDirs) {
        $runKeyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
        $runProp = Get-ItemProperty -Path $runKeyPath -Name "AegisWarp2" -ErrorAction SilentlyContinue
        if ($null -ne $runProp -and $runProp.AegisWarp2 -like "*$dir*") {
            Remove-ItemProperty -Path $runKeyPath -Name "AegisWarp2" -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $dir) {
            try {
                Remove-Item -LiteralPath $dir -Recurse -Force
                Write-Host "[installer] Removed $dir"
            } catch {
                Write-Warning "Could not fully remove $($dir): $($_.Exception.Message)"
            }
        }
    }
    Write-Host "[installer] Uninstall finished."
    exit 0
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    switch ($Mode) {
        "User"     { $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\AegisWarp2" }
        "Machine"  { $InstallDir = Join-Path $env:ProgramFiles "AegisWarp2" }
        "Portable" { $InstallDir = Join-Path (Get-Location).Path "AegisWarp2-Portable" }
    }
}

foreach ($f in @("AegisWarp.exe", "aegiswarp-core.exe", "aegis_wfp.dll", "wintun.dll")) {
    $src = Join-Path $sourceApp $f
    if (-not (Test-Path -LiteralPath $src)) {
        throw "Missing staged binary $src — run scripts\build.ps1 first."
    }
}

$targetApp = Join-Path $InstallDir "App"
$targetScripts = Join-Path $InstallDir "scripts"
New-Item -ItemType Directory -Force -Path $targetApp | Out-Null
New-Item -ItemType Directory -Force -Path $targetScripts | Out-Null

# If service exists and is running, delegate to atomic Update-Install.ps1 semantics.
$existingSvc = Get-Service -Name "AegisWarp2Service" -ErrorAction SilentlyContinue
if ($null -ne $existingSvc -and $existingSvc.Status -ne "Stopped" -and (Test-IsAdmin)) {
    & (Join-Path $sourceScripts "Update-Install.ps1") -SourceAppDir $sourceApp -TargetAppDir $targetApp
} else {
    Copy-Item -Path (Join-Path $sourceApp "*") -Destination $targetApp -Force
}
foreach ($s in @("Install-Service.ps1", "Uninstall-Service.ps1", "Update-Install.ps1")) {
    $srcScript = Join-Path $sourceScripts $s
    if (Test-Path -LiteralPath $srcScript) {
        Copy-Item -LiteralPath $srcScript -Destination (Join-Path $targetScripts $s) -Force
    }
}
if (Test-Path -LiteralPath $sourceDocs) {
    $targetDocs = Join-Path $InstallDir "docs"
    New-Item -ItemType Directory -Force -Path $targetDocs | Out-Null
    foreach ($d in @("ARCHITECTURE.md", "OPERATIONS.md", "SECURITY.md")) {
        $srcDoc = Join-Path $sourceDocs $d
        if (Test-Path -LiteralPath $srcDoc) {
            Copy-Item -LiteralPath $srcDoc -Destination (Join-Path $targetDocs $d) -Force
        }
    }
}
if (Test-Path -LiteralPath $sourceReadme) {
    Copy-Item -LiteralPath $sourceReadme -Destination (Join-Path $InstallDir "README.md") -Force
}

if ($Mode -ne "Portable") {
    Write-DualStartMenuShortcuts -TargetExe (Join-Path $targetApp "AegisWarp.exe") -WorkingDir $targetApp
}

if ($Mode -eq "Machine" -and -not $SkipService) {
    & (Join-Path $targetScripts "Install-Service.ps1") -StartNow
}

Write-Host "[installer] AegisWarp-2 ($Mode) installed cleanly to $InstallDir"
