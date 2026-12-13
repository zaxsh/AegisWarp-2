<#
.SYNOPSIS
    Cleanly removes AegisWarp2Service, its ONSTART boot recovery scheduled task, and optionally runs --restore-internet.
#>
[CmdletBinding()]
param(
    [switch]$RestoreInternet
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Uninstall-Service.ps1 requires Administrator privileges. Re-run from an elevated PowerShell prompt."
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
$taskName = "AegisWarp2BootRecovery"
$repoRoot = Split-Path -Parent $PSScriptRoot
$coreExe = Join-Path (Join-Path $repoRoot "App") "aegiswarp-core.exe"

$svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $svc) {
    if ($svc.Status -ne "Stopped") {
        Write-Host "[uninstall] Stopping $serviceName ..."
        [void](Invoke-NativeProcess -FileName "sc.exe" -Arguments "stop $serviceName")
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt 20) {
            Start-Sleep -Milliseconds 300
            $cur = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($null -eq $cur -or $cur.Status -eq "Stopped") { break }
        }
    }
    Write-Host "[uninstall] Deleting SCM service $serviceName ..."
    [void](Invoke-NativeProcess -FileName "sc.exe" -Arguments "delete $serviceName")
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 20) {
        $q = Invoke-NativeProcess -FileName "sc.exe" -Arguments "query $serviceName"
        if ($q.ExitCode -eq 1060) { break }
        Start-Sleep -Milliseconds 300
    }
}

[void](Invoke-NativeProcess -FileName "schtasks.exe" -Arguments "/Delete /TN `"$taskName`" /F")
Write-Host "[uninstall] Removed scheduled task $taskName (if present)."

if ($RestoreInternet -and (Test-Path -LiteralPath $coreExe)) {
    Write-Host "[uninstall] Running --restore-internet ..."
    & $coreExe --restore-internet
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "aegiswarp-core.exe --restore-internet exited with code $LASTEXITCODE"
    }
}

Write-Host "[uninstall] Service cleanup complete."
