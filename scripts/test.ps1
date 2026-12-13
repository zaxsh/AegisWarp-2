<#
.SYNOPSIS
    Runs the complete AegisWarp-2 verification suite:
      1. Native C++20 WFP unit tests
      2. PE export table verification against App\aegis_wfp.dll
      3. Clean-room & Zero-Telemetry compliance audit
      4. Go vet + Go test (-race when GCC is available)
      5. .NET 8 xUnit UI & statistics pipeline tests
      6. PowerShell 5.1 AST syntax check on all scripts
      7. Windows .exe installer assets, Inno Setup invariants & PE audit
#>
[CmdletBinding()]
param(
    [string]$AppDir = ""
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
    throw ".NET 8 SDK not found."
}

function Get-PeExportNames {
    param([string]$DllPath)
    $bytes = [System.IO.File]::ReadAllBytes($DllPath)
    if ($bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Invalid PE MZ header: $DllPath"
    }
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    $numSections = [BitConverter]::ToUInt16($bytes, $peOffset + 6)
    $optHeaderSize = [BitConverter]::ToUInt16($bytes, $peOffset + 20)
    $optStart = $peOffset + 24
    $magic = [BitConverter]::ToUInt16($bytes, $optStart)
    if ($magic -ne 0x020B) {
        throw "Expected PE32+ (x64) DLL, got magic 0x$($magic.ToString('X4'))"
    }
    $exportRva = [BitConverter]::ToUInt32($bytes, $optStart + 112)
    $sectionStart = $optStart + $optHeaderSize

    $sections = @()
    for ($i = 0; $i -lt $numSections; $i++) {
        $off = $sectionStart + ($i * 40)
        $sections += [PSCustomObject]@{
            VirtualSize = [BitConverter]::ToUInt32($bytes, $off + 8)
            VirtualAddr = [BitConverter]::ToUInt32($bytes, $off + 12)
            RawSize     = [BitConverter]::ToUInt32($bytes, $off + 16)
            RawPtr      = [BitConverter]::ToUInt32($bytes, $off + 20)
        }
    }

    function Convert-RvaToOffset([uint32]$rva) {
        foreach ($s in $sections) {
            $span = [Math]::Max($s.VirtualSize, $s.RawSize)
            if ($rva -ge $s.VirtualAddr -and $rva -lt ($s.VirtualAddr + $span)) {
                return [int]($s.RawPtr + ($rva - $s.VirtualAddr))
            }
        }
        throw "RVA 0x$($rva.ToString('X')) not mapped to any PE section"
    }

    $expOff = Convert-RvaToOffset $exportRva
    $numNames = [BitConverter]::ToUInt32($bytes, $expOff + 24)
    $namesRva = [BitConverter]::ToUInt32($bytes, $expOff + 32)
    $namesOff = Convert-RvaToOffset $namesRva

    $exports = @()
    for ($i = 0; $i -lt $numNames; $i++) {
        $nameRva = [BitConverter]::ToUInt32($bytes, $namesOff + ($i * 4))
        $strOff = Convert-RvaToOffset $nameRva
        $end = $strOff
        while ($end -lt $bytes.Length -and $bytes[$end] -ne 0) { $end++ }
        $exports += [System.Text.Encoding]::ASCII.GetString($bytes, $strOff, $end - $strOff)
    }
    return $exports
}

# ==============================================================================
# 1. Native C++20 WFP Unit Tests
# ==============================================================================
Write-Host "`n=== [1/7] Native C++20 WFP Unit Tests ==="
$wfpTestExe = Join-Path $repoRoot "native\wfp\build\Release\aegis_wfp_tests.exe"
if (-not (Test-Path -LiteralPath $wfpTestExe)) {
    throw "Missing $wfpTestExe — run scripts\build.ps1 first."
}
& $wfpTestExe
if ($LASTEXITCODE -ne 0) { throw "Native C++ WFP unit tests failed" }

# ==============================================================================
# 2. PE Export Verification Test (App\aegis_wfp.dll)
# ==============================================================================
Write-Host "`n=== [2/7] PE Export Table Verification (App\aegis_wfp.dll) ==="
$wfpDll = Join-Path $appDir "aegis_wfp.dll"
if (-not (Test-Path -LiteralPath $wfpDll)) {
    $wfpDll = Join-Path $repoRoot "native\wfp\build\Release\aegis_wfp.dll"
}
$actualExports = Get-PeExportNames -DllPath $wfpDll
$requiredExports = @(
    "AegisWfpGetAbiVersion",
    "AegisWfpCheckBfeRunning",
    "AegisWfpApplyPolicy",
    "AegisWfpRemovePermanentFilters",
    "AegisWfpRemoveAllObjects",
    "AegisWfpGetStatus",
    "AegisWfpGetLastErrorMessage",
    "AegisWfpDryRunPolicy"
)
$missing = @()
foreach ($sym in $requiredExports) {
    if ($actualExports -notcontains $sym) { $missing += $sym }
}
if ($missing.Count -gt 0) {
    throw "PE Export Audit FAILED: missing exports in $($wfpDll): $($missing -join ', ')"
}
Write-Host "[PASS] PE Export Audit: $($requiredExports.Count)/$($requiredExports.Count) required C ABI symbols verified in $wfpDll"

# ==============================================================================
# 3. Clean-Room & Zero-Telemetry Compliance Audit
# ==============================================================================
Write-Host "`n=== [3/7] Clean-Room & Zero-Telemetry Compliance Audit ==="
$forbiddenPatterns = @(
    "WindowsAppSDK",
    "Microsoft\.WindowsAppSDK",
    "Autofac",
    "protobuf-net\.Grpc",
    "ApplicationInsights",
    "AppCenter",
    "Sentry\.Init",
    "getsentry/sentry-go",
    "ProxyEnable",
    "ProxyServer",
    "DnsPolicyConfig"
)
$sourceFiles = Get-ChildItem -Path (Join-Path $repoRoot "core"), (Join-Path $repoRoot "native"), (Join-Path $repoRoot "ui") -Recurse -File | Where-Object {
    $_.FullName -notmatch "\\(bin|obj|build)\\" -and $_.Extension -in @(".go", ".cs", ".csproj", ".xaml", ".cpp", ".h", ".mod")
}
$violations = @()
foreach ($f in $sourceFiles) {
    $content = Get-Content -LiteralPath $f.FullName -Raw
    foreach ($pat in $forbiddenPatterns) {
        if ($content -match $pat) {
            $violations += "$($f.FullName) matched forbidden pattern '$pat'"
        }
    }
}
if ($violations.Count -gt 0) {
    throw "Clean-Room Audit FAILED:`n$($violations -join "`n")"
}

# Verify core/internal/logging has ZERO disk-write calls!
$loggingFiles = Get-ChildItem -Path (Join-Path $repoRoot "core\internal\logging") -Filter "*.go" -File
$diskWritePatterns = @("os\.WriteFile", "os\.Create", "os\.OpenFile", "ioutil\.WriteFile", "os\.Mkdir")
foreach ($lf in $loggingFiles) {
    $content = Get-Content -LiteralPath $lf.FullName -Raw
    foreach ($dp in $diskWritePatterns) {
        if ($content -match $dp) {
            throw "Zero-Disk-Log Audit FAILED: $($lf.FullName) matched '$dp'"
        }
    }
}

# Verify clean 4-binary App\ layout if App\ exists.
if (Test-Path -LiteralPath $appDir) {
    $appFiles = Get-ChildItem -LiteralPath $appDir -Force | Select-Object -ExpandProperty Name | Sort-Object
    $expected = @("AegisWarp.exe", "aegis_wfp.dll", "aegiswarp-core.exe", "wintun.dll") | Sort-Object
    if (($appFiles -join ",") -ne ($expected -join ",")) {
        throw "App\ binary layout audit FAILED! Found: [$($appFiles -join ', ')] Expected: [$($expected -join ', ')]"
    }
    Write-Host "[PASS] App\ Layout Audit: exact 4 clean binaries verified."
}
Write-Host "[PASS] Clean-Room, Zero-Telemetry, and Zero-Disk-Logging Audit passed across $($sourceFiles.Count) source files."

# ==============================================================================
# 4. Go Vet & Full Go Test Suite (with -race when MinGW GCC is present)
# ==============================================================================
Write-Host "`n=== [4/7] Go Vet & Go Core Test Suite ==="
$mingwBin = Join-Path $env:USERPROFILE "scoop\apps\mingw\current\bin"
$prevPath = $env:PATH
$prevCgo = $env:CGO_ENABLED
if ((Test-Path -LiteralPath (Join-Path $mingwBin "gcc.exe")) -and ($env:PATH -notlike "*$mingwBin*")) {
    $env:PATH = "$mingwBin;$env:PATH"
}
$hasGcc = $null -ne (Get-Command gcc -ErrorAction SilentlyContinue)

Push-Location (Join-Path $repoRoot "core")
try {
    & go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
    if ($hasGcc) {
        Write-Host "[go] Running full suite with -race detector (CGO_ENABLED=1)..."
        $env:CGO_ENABLED = "1"
        & go test -race -count=1 -timeout 120s ./...
    } else {
        Write-Warning "[go] gcc not found on PATH; running go test without -race"
        $env:CGO_ENABLED = "0"
        & go test -count=1 -timeout 120s ./...
    }
    if ($LASTEXITCODE -ne 0) { throw "go test failed" }
} finally {
    $env:PATH = $prevPath
    $env:CGO_ENABLED = $prevCgo
    Pop-Location
}

# ==============================================================================
# 5. .NET 8 xUnit UI & Statistics Pipeline Tests
# ==============================================================================
Write-Host "`n=== [5/7] .NET 8 xUnit UI & Statistics Pipeline Tests ==="
$dotnetExe = Resolve-DotNetSdk
$prevDotnetRoot = $env:DOTNET_ROOT
$env:DOTNET_ROOT = Split-Path -Parent $dotnetExe
try {
    & $dotnetExe test (Join-Path $repoRoot "ui\tests\AegisWarp.UI.Tests.csproj") -c Release --verbosity minimal
    if ($LASTEXITCODE -ne 0) { throw ".NET xUnit tests failed" }
} finally {
    $env:DOTNET_ROOT = $prevDotnetRoot
}

# ==============================================================================
# 6. PowerShell 5.1 AST Parse Verification
# ==============================================================================
Write-Host "`n=== [6/7] PowerShell 5.1 Syntax Parse Audit ==="
$psScripts = @()
$psScripts += Get-ChildItem -Path (Join-Path $repoRoot "scripts") -Filter "*.ps1" -File
$psScripts += Get-ChildItem -Path (Join-Path $repoRoot "installer") -Filter "*.ps1" -File -ErrorAction SilentlyContinue
foreach ($scriptFile in $psScripts) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($scriptFile.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        $msg = ($parseErrors | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }) -join "; "
        throw "PowerShell syntax error in $($scriptFile.Name): $msg"
    }
}
Write-Host "[PASS] Parsed $($psScripts.Count) PowerShell scripts with 0 syntax errors."

# ==============================================================================
# 7. Windows .exe Installer Assets, Inno Setup Invariants & Built PE Audit
# ==============================================================================
Write-Host "`n=== [7/7] Installer Assets, Inno Setup Invariants & Built PE Audit ==="
Add-Type -AssemblyName System.Drawing

$icoPath = Join-Path $repoRoot "installer\assets\aegiswarp.ico"
$sidebarPath = Join-Path $repoRoot "installer\assets\wizard-sidebar.bmp"
$smallPath = Join-Path $repoRoot "installer\assets\wizard-small.bmp"
foreach ($asset in @($icoPath, $sidebarPath, $smallPath)) {
    if (-not (Test-Path -LiteralPath $asset)) {
        throw "Installer asset missing: $asset"
    }
}

$icoBytes = [System.IO.File]::ReadAllBytes($icoPath)
if ($icoBytes.Length -lt 1024 -or $icoBytes[0] -ne 0 -or $icoBytes[1] -ne 0 -or $icoBytes[2] -ne 1 -or $icoBytes[3] -ne 0) {
    throw "Invalid ICO header or truncated icon file: $icoPath"
}
$icoCount = [BitConverter]::ToUInt16($icoBytes, 4)
if ($icoCount -lt 7) {
    throw "Expected >= 7 resolutions in $icoPath, got $icoCount"
}
$icoObj = New-Object System.Drawing.Icon $icoPath
$icoObj.Dispose()

$sideImg = [System.Drawing.Image]::FromFile($sidebarPath)
try {
    if ($sideImg.Width -ne 164 -or $sideImg.Height -ne 314) {
        throw "Expected wizard-sidebar.bmp to be 164x314, got $($sideImg.Width)x$($sideImg.Height)"
    }
} finally {
    $sideImg.Dispose()
}

$smallImg = [System.Drawing.Image]::FromFile($smallPath)
try {
    if ($smallImg.Width -ne 55 -or $smallImg.Height -ne 58) {
        throw "Expected wizard-small.bmp to be 55x58, got $($smallImg.Width)x$($smallImg.Height)"
    }
} finally {
    $smallImg.Dispose()
}

$issPath = Join-Path $repoRoot "installer\AegisWarp2.iss"
if (-not (Test-Path -LiteralPath $issPath)) {
    throw "Missing Inno Setup script: $issPath"
}
$issContent = Get-Content -LiteralPath $issPath -Raw
$requiredIssTokens = @(
    "ArchitecturesAllowed=x64compatible",
    "ArchitecturesInstallIn64BitMode=x64compatible",
    "DefaultDirName={autopf}\AegisWarp2",
    "--install-service --start",
    "--uninstall-service --restore-internet",
    "AegisWarp2Service",
    "PrepareToInstall",
    "CurStepChanged",
    "InitializeUninstall",
    "CurUninstallStepChanged",
    "IsServiceRunning",
    "RestartServiceAfterUserUpgrade",
    "TerminateUiProcessesInDir",
    "TerminateAppProcessesInDir",
    "RemoveStartupRunKeyForDir"
)
foreach ($tok in $requiredIssTokens) {
    if (-not $issContent.Contains($tok)) {
        throw "Inno Setup script audit FAILED: missing required invariant '$tok' in $issPath"
    }
}

# Verify elevated uninstall runs graceful --uninstall-service --restore-internet BEFORE force-killing core processes.
$uninstIdx = $issContent.IndexOf("procedure CurUninstallStepChanged")
if ($uninstIdx -lt 0) {
    throw "Missing CurUninstallStepChanged in $issPath"
}
$uninstBlock = $issContent.Substring($uninstIdx)
$gracefulIdx = $uninstBlock.IndexOf("--uninstall-service --restore-internet")
$killAllIdx = $uninstBlock.IndexOf("TerminateAppProcessesInDir")
if ($gracefulIdx -lt 0 -or $killAllIdx -lt 0 -or $killAllIdx -lt $gracefulIdx) {
    throw "Inno Setup uninstall ordering audit FAILED: CurUninstallStepChanged must run --uninstall-service --restore-internet before TerminateAppProcessesInDir!"
}

# Verify InitializeUninstall aborts (Result := False) if elevated service teardown fails or UAC is cancelled.
$initUninstIdx = $issContent.IndexOf("function InitializeUninstall")
if ($initUninstIdx -lt 0) {
    throw "Missing InitializeUninstall in $issPath"
}
$initUninstBlock = $issContent.Substring($initUninstIdx, $uninstIdx - $initUninstIdx)
if (-not ($initUninstBlock.Contains("ShellExec('runas'") -and $initUninstBlock.Contains("Result := False"))) {
    throw "Inno Setup audit FAILED: InitializeUninstall must check ShellExec('runas', ...) and return False on cancellation/failure!"
}

# Verify real PE embedded icon groups using shell32.dll ExtractIconEx (unlike ExtractAssociatedIcon which falls back to default icon).
if (-not ("AegisPeIconProbe" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AegisPeIconProbe {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    public static extern uint ExtractIconExW(string lpszFile, int nIconIndex, IntPtr[] phiconLarge, IntPtr[] phiconSmall, uint nIcons);
    public static uint CountIcons(string path) { return ExtractIconExW(path, -1, null, null, 0); }
}
"@
}

$uiExe = Join-Path $appDir "AegisWarp.exe"
if (Test-Path -LiteralPath $uiExe) {
    $uiIcons = [AegisPeIconProbe]::CountIcons($uiExe)
    if ($uiIcons -lt 1) {
        throw "UI executable missing embedded PE icon resource (iconGroups=$uiIcons): $uiExe"
    }
}

$builtInstallers = @(Get-ChildItem -Path (Join-Path $repoRoot "dist") -Filter "AegisWarp-2-v*-win-x64-Setup.exe" -File -ErrorAction SilentlyContinue)
foreach ($exe in $builtInstallers) {
    if ($exe.Length -lt 20MB) {
        throw "Built installer unexpectedly small ($($exe.Length) bytes): $($exe.FullName)"
    }
    $fs = [System.IO.File]::OpenRead($exe.FullName)
    try {
        $mz = New-Object byte[] 2
        [void]$fs.Read($mz, 0, 2)
        if ($mz[0] -ne 0x4D -or $mz[1] -ne 0x5A) {
            throw "Invalid PE MZ header in $($exe.FullName)"
        }
    } finally {
        $fs.Dispose()
    }
    $setupIcons = [AegisPeIconProbe]::CountIcons($exe.FullName)
    if ($setupIcons -lt 1) {
        throw "Built installer missing embedded PE icon resource (iconGroups=$setupIcons): $($exe.FullName)"
    }
}

# Verify dist\SHA256SUMS.txt matches on-disk artifacts when present.
$sumsPath = Join-Path $repoRoot "dist\SHA256SUMS.txt"
if (Test-Path -LiteralPath $sumsPath) {
    foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = $line -split "\s+", 2
        if ($parts.Count -ne 2) { throw "Malformed SHA256SUMS line: $line" }
        $wantHash = $parts[0].ToLowerInvariant()
        $relName = $parts[1].Trim()
        if ($relName.StartsWith("App/", [System.StringComparison]::OrdinalIgnoreCase)) {
            $targetFile = Join-Path $appDir $relName.Substring(4)
        } else {
            $targetFile = Join-Path (Join-Path $repoRoot "dist") $relName
        }
        if (-not (Test-Path -LiteralPath $targetFile)) {
            throw "SHA256SUMS references missing file: $targetFile"
        }
        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $targetFile).Hash.ToLowerInvariant()
        if ($actualHash -ne $wantHash) {
            throw "SHA256SUMS mismatch for ${relName} ($targetFile): got $actualHash want $wantHash"
        }
    }
}

# Verify CI smoke test asserts pre-upgrade liveness, Start Menu shortcut, Run key creation, and SHA256SUMS contents.
$ciPath = Join-Path $repoRoot ".github\workflows\ci.yml"
if (Test-Path -LiteralPath $ciPath) {
    $ciText = Get-Content -LiteralPath $ciPath -Raw
    foreach ($ciToken in @(
        "if (`$trayProc.HasExited)",
        "Start Menu\Programs\AegisWarp-2\AegisWarp-2.lnk",
        "AegisWarp-2-v2.0.0-win-x64-Setup.exe",
        "Get-ItemProperty -Path `"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`" -Name `"AegisWarp2`""
    )) {
        if (-not $ciText.Contains($ciToken)) {
            throw "CI workflow audit FAILED: missing required smoke-test assertion '$ciToken' in $ciPath"
        }
    }
}

Write-Host "[PASS] Installer Audit: ICO ($icoCount sizes), wizard BMPs, $($requiredIssTokens.Count) Inno invariants, PE icon groups, SHA256SUMS, and CI smoke assertions checked."
Write-Host "`n=== ALL AEGISWARP-2 VERIFICATION GATES PASSED ==="
