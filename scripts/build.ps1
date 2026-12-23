<#
.SYNOPSIS
    Builds native C++20 WFP DLL, Go core daemon, and single-file .NET 8 WPF UI into a clean 4-binary App\ directory.
#>
[CmdletBinding()]
param(
    [string]$Version = "2.0.1",
    [switch]$SkipWintunFetch,
    [string]$OutputDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$defaultAppDir = Join-Path $repoRoot "App"
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $appDir = $defaultAppDir
} elseif ([System.IO.Path]::IsPathRooted($OutputDir)) {
    $appDir = $OutputDir
} else {
    $appDir = Join-Path $repoRoot $OutputDir
}
$appDir = [System.IO.Path]::GetFullPath($appDir)
$targetingLiveApp = [string]::Equals(
    $appDir.TrimEnd('\'),
    [System.IO.Path]::GetFullPath($defaultAppDir).TrimEnd('\'),
    [System.StringComparison]::OrdinalIgnoreCase
)

function Resolve-CMakeVsGenerator {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere) {
        $ver = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion 2>$null | Select-Object -First 1)
        if ($ver -match "^(\d+)\.") {
            switch ([int]$Matches[1]) {
                18 { return "Visual Studio 18 2026" }
                17 { return "Visual Studio 17 2022" }
                16 { return "Visual Studio 16 2019" }
            }
        }
    }
    return ""
}

function Resolve-DotNetSdk {
    $candidates = @()
    $cmd = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }
    $userDotnet = Join-Path $env:USERPROFILE ".dotnet\dotnet.exe"
    if (Test-Path -LiteralPath $userDotnet) { $candidates += $userDotnet }
    $pfDotnet = "C:\Program Files\dotnet\dotnet.exe"
    if (Test-Path -LiteralPath $pfDotnet) { $candidates += $pfDotnet }

    foreach ($cand in ($candidates | Select-Object -Unique)) {
        $sdks = & $cand --list-sdks 2>$null
        if ($LASTEXITCODE -eq 0 -and ($sdks | Where-Object { $_ -match "^8\." })) {
            return $cand
        }
    }
    throw ".NET 8 SDK not found. Install .NET 8 SDK (x64) and re-run build.ps1."
}

# 1. Fail fast if targeting App\ while AegisWarp2Service or GUI is currently locking App\ binaries.
if ($targetingLiveApp) {
    $svc = Get-Service -Name "AegisWarp2Service" -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -ne "Stopped") {
        throw "AegisWarp2Service is currently $($svc.Status) and may lock App\ binaries. Stop it first (sc.exe stop AegisWarp2Service) or use -OutputDir .cache\app-stage + scripts\Update-Install.ps1."
    }
}
$runningProcs = Get-Process -Name "AegisWarp", "aegiswarp-core" -ErrorAction SilentlyContinue | Where-Object {
    try { $_.Path -and $_.Path.StartsWith($appDir, [System.StringComparison]::OrdinalIgnoreCase) } catch { $false }
}
if ($runningProcs) {
    throw "Running processes are locking $($appDir): $((($runningProcs | Select-Object -ExpandProperty Name) -join ', ')). Close them before building."
}

New-Item -ItemType Directory -Force -Path $appDir | Out-Null

# 2. Build Component 1 — Native C++20 WFP Kill Switch (aegis_wfp.dll)
Write-Host "`n=== [1/4] Building Native C++20 WFP Engine (aegis_wfp.dll) ==="
$wfpSrc = Join-Path $repoRoot "native\wfp"
$wfpBuild = Join-Path $wfpSrc "build"
$cmakeGen = Resolve-CMakeVsGenerator
$cmakeArgs = @("-S", $wfpSrc, "-B", $wfpBuild)
if (-not [string]::IsNullOrWhiteSpace($cmakeGen)) {
    Write-Host "[cmake] Using generator: $cmakeGen"
    $cmakeArgs += @("-G", $cmakeGen)
}
$cmakeArgs += @("-A", "x64")
& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed for native/wfp" }
& cmake --build $wfpBuild --config Release --parallel
if ($LASTEXITCODE -ne 0) { throw "CMake build failed for native/wfp" }

$builtWfpDll = Join-Path $wfpBuild "Release\aegis_wfp.dll"
if (-not (Test-Path -LiteralPath $builtWfpDll)) {
    throw "Expected $builtWfpDll after CMake build"
}
Copy-Item -LiteralPath $builtWfpDll -Destination (Join-Path $appDir "aegis_wfp.dll") -Force

# 3. Stage verified WHQL-signed wintun.dll
Write-Host "`n=== [2/4] Staging WHQL-signed wintun.dll ==="
if (-not $SkipWintunFetch) {
    & (Join-Path $PSScriptRoot "fetch-wintun.ps1") -OutputDir $appDir
    if ($LASTEXITCODE -ne 0) { throw "fetch-wintun.ps1 failed" }
} elseif (-not (Test-Path -LiteralPath (Join-Path $appDir "wintun.dll"))) {
    throw "App\wintun.dll missing and -SkipWintunFetch was set"
}

# 4. Build Component 2 — Go Core Daemon (aegiswarp-core.exe)
Write-Host "`n=== [3/4] Building Go Core Engine (aegiswarp-core.exe) ==="
$commit = "dev"
try {
    $gitOut = & git -C $repoRoot rev-parse --short HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($gitOut)) {
        $commit = $gitOut.Trim()
    }
} catch { }
$buildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$ldflags = "-s -w -X main.Version=$Version -X main.Commit=$commit -X main.BuildDate=$buildDate"

Push-Location (Join-Path $repoRoot "core")
try {
    $prevCgo = $env:CGO_ENABLED
    $env:CGO_ENABLED = "0"
    & go build -trimpath -ldflags $ldflags -o (Join-Path $appDir "aegiswarp-core.exe") .\cmd\aegiswarp-core
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
} finally {
    $env:CGO_ENABLED = $prevCgo
    Pop-Location
}

# 5. Publish Component 3 — Lightweight .NET 8 WPF Client (single-file AegisWarp.exe)
Write-Host "`n=== [4/4] Publishing Single-File .NET 8 WPF UI (AegisWarp.exe) ==="
$dotnetExe = Resolve-DotNetSdk
$dotnetRoot = Split-Path -Parent $dotnetExe
Write-Host "[dotnet] Using SDK host: $dotnetExe"

$prevDotnetRoot = $env:DOTNET_ROOT
$env:DOTNET_ROOT = $dotnetRoot
$uiStage = Join-Path $repoRoot ".cache\ui-publish"
if (Test-Path -LiteralPath $uiStage) {
    Remove-Item -LiteralPath $uiStage -Recurse -Force
}

try {
    $publishArgs = @(
        "publish", (Join-Path $repoRoot "ui\AegisWarp.UI.csproj"),
        "-c", "Release",
        "-r", "win-x64",
        "--self-contained", "true",
        "-p:PublishSingleFile=true",
        "-p:IncludeNativeLibrariesForSelfExtract=true",
        "-p:EnableCompressionInSingleFile=true",
        "-p:PublishTrimmed=false",
        "-p:_RequiresILLinkPack=false",
        "-o", $uiStage
    )
    & $dotnetExe @publishArgs
    if ($LASTEXITCODE -ne 0) {
        $localNuget = Join-Path $env:USERPROFILE ".nuget\packages"
        if (Test-Path -LiteralPath $localNuget) {
            Write-Warning "[dotnet] Online NuGet restore failed; retrying publish against local NuGet cache ($localNuget)..."
            $offlineArgs = $publishArgs + @("--source", $localNuget)
            & $dotnetExe @offlineArgs
        }
    }
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }
} finally {
    $env:DOTNET_ROOT = $prevDotnetRoot
}

$publishedUi = Join-Path $uiStage "AegisWarp.exe"
if (-not (Test-Path -LiteralPath $publishedUi)) {
    throw "Expected single-file $publishedUi after publish"
}
Copy-Item -LiteralPath $publishedUi -Destination (Join-Path $appDir "AegisWarp.exe") -Force

# 6. Enforce clean 4-binary App\ directory (remove any unexpected leftover files).
$expectedFiles = @("AegisWarp.exe", "aegiswarp-core.exe", "aegis_wfp.dll", "wintun.dll")
Get-ChildItem -LiteralPath $appDir -Force | ForEach-Object {
    if ($expectedFiles -notcontains $_.Name) {
        Remove-Item -LiteralPath $_.FullName -Recurse -Force
    }
}

Write-Host "`n=== Build Complete: Clean 4-Binary Layout in App\ ==="
Get-ChildItem -LiteralPath $appDir | Select-Object Name, @{Name="SizeMB";Expression={[math]::Round($_.Length / 1MB, 2)}}, Length | Format-Table -AutoSize
