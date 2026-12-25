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

# Refresh AegisWarp2BootRecovery scheduled task XML on upgrades so legacy battery-restricted tasks are fixed.
$targetCoreExe = Join-Path $TargetAppDir "aegiswarp-core.exe"
$regSvc = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName" -ErrorAction SilentlyContinue
if ($null -ne $regSvc -and $null -ne $regSvc.ImagePath -and $regSvc.ImagePath.ToLowerInvariant().Contains($targetCoreExe.ToLowerInvariant())) {
    $taskName = "AegisWarp2BootRecovery"
    $escapedExe = [System.Security.SecurityElement]::Escape($targetCoreExe)
    $taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>AegisWarp-2 boot-time stale state safety-net cleanup (runs only if service is not active).</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$escapedExe</Command>
      <Arguments>--restore-internet --boot-cleanup</Arguments>
    </Exec>
  </Actions>
</Task>
"@
    $tmpXml = Join-Path ([System.IO.Path]::GetTempPath()) ("aegiswarp-boot-task-" + [guid]::NewGuid().ToString("N") + ".xml")
    try {
        [System.IO.File]::WriteAllText($tmpXml, $taskXml, [System.Text.Encoding]::Unicode)
        & schtasks.exe /Create /TN $taskName /XML $tmpXml /F | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to update scheduled task $taskName (exit $LASTEXITCODE)"
        }
        $qXml = (& schtasks.exe /Query /TN $taskName /XML) -join "`n"
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to verify scheduled task $taskName XML (exit $LASTEXITCODE)"
        }
        [xml]$parsed = $qXml
        $s = $parsed.Task.Settings
        $p = $parsed.Task.Principals.Principal
        $e = $parsed.Task.Actions.Exec
        $startWhenAvail = $null
        if ($null -ne $s -and $null -ne $s.PSObject.Properties["StartWhenAvailable"]) {
            $startWhenAvail = [string]$s.StartWhenAvailable
        }
        if ($s.DisallowStartIfOnBatteries -ne "false" -or
            $s.StopIfGoingOnBatteries -ne "false" -or
            (-not [string]::IsNullOrWhiteSpace($startWhenAvail) -and $startWhenAvail -ne "false") -or
            $s.MultipleInstancesPolicy -ne "IgnoreNew" -or
            $p.UserId -ne "S-1-5-18" -or
            $p.RunLevel -ne "HighestAvailable" -or
            $e.Arguments.Trim() -ne "--restore-internet --boot-cleanup") {
            throw "Updated scheduled task $taskName XML failed verification."
        }
        Write-Host "[update] Verified hardened scheduled task: $taskName"
    } finally {
        if (Test-Path -LiteralPath $tmpXml) {
            Remove-Item -LiteralPath $tmpXml -Force -ErrorAction SilentlyContinue
        }
    }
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
