<#
.SYNOPSIS
    Downloads and verifies official WHQL-signed wintun.dll (amd64) and stages it into App\wintun.dll.
#>
[CmdletBinding()]
param(
    [string]$Version = "0.14.1",
    [string]$ExpectedZipSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
    [string]$OutputDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "App"
}
$cacheDir = Join-Path $repoRoot ".cache"
$zipName = "wintun-$Version.zip"
$zipPath = Join-Path $cacheDir $zipName
$targetDll = Join-Path $OutputDir "wintun.dll"
$downloadUrl = "https://www.wintun.net/builds/$zipName"

New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

function Test-WintunSignature {
    param([string]$DllPath)
    if (-not (Test-Path -LiteralPath $DllPath)) {
        return $false
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $DllPath
    if ($sig.Status -ne "Valid") {
        Write-Warning "wintun.dll Authenticode status is '$($sig.Status)' ($($sig.StatusMessage))"
        return $false
    }
    Write-Host "[wintun] Authenticode Valid: $($sig.SignerCertificate.Subject)"
    return $true
}

if (Test-Path -LiteralPath $targetDll) {
    if (Test-WintunSignature -DllPath $targetDll) {
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $targetDll).Hash.ToLowerInvariant()
        Write-Host "[wintun] Already staged and verified at $targetDll (SHA-256: $hash)"
        exit 0
    }
    Remove-Item -LiteralPath $targetDll -Force
}

if (-not (Test-Path -LiteralPath $zipPath)) {
    Write-Host "[wintun] Downloading $downloadUrl ..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $downloadUrl -OutFile $zipPath -UseBasicParsing
}

$actualZipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
if (-not [string]::IsNullOrWhiteSpace($ExpectedZipSha256)) {
    if ($actualZipHash -ne $ExpectedZipSha256.ToLowerInvariant()) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "wintun zip SHA-256 mismatch! Got $actualZipHash, expected $ExpectedZipSha256"
    }
    Write-Host "[wintun] ZIP SHA-256 verified: $actualZipHash"
}

$extractDir = Join-Path $cacheDir "wintun-extract"
if (Test-Path -LiteralPath $extractDir) {
    Remove-Item -LiteralPath $extractDir -Recurse -Force
}
Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

$amd64Dll = Join-Path $extractDir "wintun\bin\amd64\wintun.dll"
if (-not (Test-Path -LiteralPath $amd64Dll)) {
    throw "Expected wintun\bin\amd64\wintun.dll inside $zipPath"
}

if (-not (Test-WintunSignature -DllPath $amd64Dll)) {
    throw "Refusing to stage unsigned or invalidly signed wintun.dll!"
}

Copy-Item -LiteralPath $amd64Dll -Destination $targetDll -Force
$dllHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $targetDll).Hash.ToLowerInvariant()
Write-Host "[wintun] Staged verified WHQL-signed wintun.dll -> $targetDll (SHA-256: $dllHash)"
