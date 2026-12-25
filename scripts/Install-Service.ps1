<#
.SYNOPSIS
    Installs and hardens AegisWarp2Service in Windows SCM + registers the ONSTART boot recovery task.
#>
[CmdletBinding()]
param(
    [switch]$StartNow
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Install-Service.ps1 requires Administrator privileges. Re-run from an elevated PowerShell prompt."
}

function Invoke-NativeProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [Parameter(Mandatory = $true)][string]$Arguments
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $outTask.GetAwaiter().GetResult()
    $stderr = $errTask.GetAwaiter().GetResult()
    $exitCode = $proc.ExitCode
    $proc.Dispose()

    return [PSCustomObject]@{
        ExitCode = $exitCode
        StdOut   = $stdout
        StdErr   = $stderr
        Combined = ($stdout + "`n" + $stderr).Trim()
    }
}

$serviceName = "AegisWarp2Service"
$displayName = "AegisWarp-2 Protection Service"
$description = "AegisWarp-2 Transparent L3 Wintun, Encrypted DNS, DPI-Bypass, and WireGuard/WARP Service"
$taskName = "AegisWarp2BootRecovery"
$repoRoot = Split-Path -Parent $PSScriptRoot
$coreExe = [System.IO.Path]::GetFullPath((Join-Path (Join-Path $repoRoot "App") "aegiswarp-core.exe"))
if (-not (Test-Path -LiteralPath $coreExe)) {
    throw "aegiswarp-core.exe not found at $coreExe. Run scripts\build.ps1 first."
}
$binPath = "`"$coreExe`" --service"

# Stop and remove any previous registration safely (handling SERVICE_MARKED_FOR_DELETE).
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    if ($existing.Status -ne "Stopped") {
        Write-Host "[service] Stopping existing $serviceName ..."
        [void](Invoke-NativeProcess -FileName "sc.exe" -Arguments "stop $serviceName")
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt 20) {
            Start-Sleep -Milliseconds 300
            $cur = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($null -eq $cur -or $cur.Status -eq "Stopped") { break }
        }
    }
    Write-Host "[service] Updating existing SCM registration..."
    [void](Invoke-NativeProcess -FileName "sc.exe" -Arguments "delete $serviceName")
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 20) {
        $q = Invoke-NativeProcess -FileName "sc.exe" -Arguments "query $serviceName"
        if ($q.ExitCode -eq 1060) { break } # ERROR_SERVICE_DOES_NOT_EXIST
        Start-Sleep -Milliseconds 400
    }
}

Write-Host "[service] Creating $serviceName -> $binPath"
# Explicit Win32 escaping (\") inside ProcessStartInfo.Arguments avoids PowerShell 5.1 space/quote mangling.
$createArgs = "create $serviceName binPath= `"\`"$coreExe\`" --service`" start= auto DisplayName= `"$displayName`""
$res = Invoke-NativeProcess -FileName "sc.exe" -Arguments $createArgs
if ($res.ExitCode -ne 0) {
    throw "sc.exe create failed (exit $($res.ExitCode)): $($res.Combined)"
}

$descRes = Invoke-NativeProcess -FileName "sc.exe" -Arguments "description $serviceName `"$description`""
if ($descRes.ExitCode -ne 0) {
    Write-Warning "sc.exe description returned exit $($descRes.ExitCode): $($descRes.Combined)"
}

# Configure SCM failure recovery: 5s / 15s / 60s restart, 24h (86400s) reset, enabled for non-crash failures.
$failRes = Invoke-NativeProcess -FileName "sc.exe" -Arguments "failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/60000"
if ($failRes.ExitCode -ne 0) {
    throw "sc.exe failure failed (exit $($failRes.ExitCode)): $($failRes.Combined)"
}
$flagRes = Invoke-NativeProcess -FileName "sc.exe" -Arguments "failureflag $serviceName 1"
if ($flagRes.ExitCode -ne 0) {
    throw "sc.exe failureflag failed (exit $($flagRes.ExitCode)): $($flagRes.Combined)"
}

# Verify SCM ImagePath and raw FailureActions registry binary blob (20-byte header + three 8-byte action pairs).
$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
$regItem = Get-ItemProperty -LiteralPath $regPath
if ($regItem.ImagePath -ne $binPath) {
    throw "SCM ImagePath verification failed! Got '$($regItem.ImagePath)' want '$binPath'"
}
[byte[]]$faBlob = $regItem.FailureActions
if ($null -eq $faBlob -or $faBlob.Length -lt 44) {
    throw "FailureActions binary blob too short ($($faBlob.Length) bytes; expected >= 44 bytes)."
}
$resetPeriod = [BitConverter]::ToUInt32($faBlob, 0)
$actionCount = [BitConverter]::ToUInt32($faBlob, 12)
$delay1 = [BitConverter]::ToUInt32($faBlob, 24)
$delay2 = [BitConverter]::ToUInt32($faBlob, 32)
$delay3 = [BitConverter]::ToUInt32($faBlob, 40)
if ($resetPeriod -ne 86400 -or $actionCount -ne 3 -or $delay1 -ne 5000 -or $delay2 -ne 15000 -or $delay3 -ne 60000) {
    throw "FailureActions verification failed: reset=$resetPeriod count=$actionCount delays=($delay1,$delay2,$delay3)"
}
Write-Host "[service] Verified ImagePath & FailureActions (reset=86400s, delays=5s/15s/60s, failureflag=1)."

function Register-HardenedBootRecoveryTask {
    param(
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][string]$CoreExePath
    )
    $escapedExe = [System.Security.SecurityElement]::Escape($CoreExePath)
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
        $taskRes = Invoke-NativeProcess -FileName "schtasks.exe" -Arguments "/Create /TN `"$TaskName`" /XML `"$tmpXml`" /F"
        if ($taskRes.ExitCode -ne 0) {
            throw "Failed to register $TaskName scheduled task (exit $($taskRes.ExitCode)): $($taskRes.Combined)"
        }
    } finally {
        if (Test-Path -LiteralPath $tmpXml) {
            Remove-Item -LiteralPath $tmpXml -Force -ErrorAction SilentlyContinue
        }
    }

    $taskQueryRes = Invoke-NativeProcess -FileName "schtasks.exe" -Arguments "/Query /TN `"$TaskName`" /XML"
    if ($taskQueryRes.ExitCode -ne 0) {
        throw "Scheduled task $TaskName XML query failed (exit $($taskQueryRes.ExitCode)): $($taskQueryRes.Combined)"
    }
    [xml]$parsed = $taskQueryRes.StdOut
    $settings = $parsed.Task.Settings
    $principalNode = $parsed.Task.Principals.Principal
    $execNode = $parsed.Task.Actions.Exec
    $startWhenAvail = $null
    if ($null -ne $settings -and $null -ne $settings.PSObject.Properties["StartWhenAvailable"]) {
        $startWhenAvail = [string]$settings.StartWhenAvailable
    }
    if ($null -eq $settings -or
        $settings.DisallowStartIfOnBatteries -ne "false" -or
        $settings.StopIfGoingOnBatteries -ne "false" -or
        (-not [string]::IsNullOrWhiteSpace($startWhenAvail) -and $startWhenAvail -ne "false") -or
        $settings.MultipleInstancesPolicy -ne "IgnoreNew" -or
        $null -eq $principalNode -or
        $principalNode.UserId -ne "S-1-5-18" -or
        $principalNode.RunLevel -ne "HighestAvailable" -or
        $null -eq $execNode -or
        $execNode.Arguments.Trim() -ne "--restore-internet --boot-cleanup") {
        throw "Scheduled task $TaskName XML verification failed!`n$($taskQueryRes.StdOut)"
    }
}

# Register hardened ONSTART SYSTEM boot recovery scheduled task via XML import and verify all settings.
Register-HardenedBootRecoveryTask -TaskName $taskName -CoreExePath $coreExe
Write-Host "[service] Verified hardened ONSTART SYSTEM boot recovery task: $taskName"

if ($StartNow) {
    Write-Host "[service] Starting $serviceName ..."
    Start-Service -Name $serviceName
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $st = "Unknown"
    while ($sw.Elapsed.TotalSeconds -lt 15) {
        $st = (Get-Service -Name $serviceName).Status
        if ($st -eq "Running") { break }
        Start-Sleep -Milliseconds 250
    }
    if ($st -ne "Running") {
        throw "$serviceName failed to reach Running state (status: $st)"
    }
    Write-Host "[service] $serviceName status: $st"
}
