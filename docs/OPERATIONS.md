# AegisWarp-2 Operations, Recovery & Elevated Kernel Validation Guide

## 1. Installing & Running the Protection Service

### Recommended: Windows `.exe` Installer

Run `dist\AegisWarp-2-v2.0.0-win-x64-Setup.exe` (built by `scripts\package.ps1` using Inno Setup 6):

```powershell
# Silent machine install (C:\Program Files\AegisWarp2 + AegisWarp2Service + boot recovery)
.\dist\AegisWarp-2-v2.0.0-win-x64-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /ALLUSERS

# Silent per-user install (%LOCALAPPDATA%\Programs\AegisWarp2, no upfront elevation)
.\dist\AegisWarp-2-v2.0.0-win-x64-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER
```

- **Upgrades:** Automatically stops `AegisWarp2Service` (including elevating via UAC if a per-user install later registered the service via Connect, then restarting it post-install) and terminates tray-minimized `AegisWarp.exe` / `aegiswarp-core.exe` processes scoped strictly to the target `App\` directory before updating binaries.
- **Uninstall:** Remove via Windows **Settings → Apps → Installed apps**. Runs `aegiswarp-core.exe --uninstall-service --restore-internet` (elevating pre-flight in `InitializeUninstall` if needed and aborting cleanly if UAC is cancelled so no orphaned service or WFP filters remain), removes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AegisWarp2`, removes installed files/shortcuts, and preserves user runtime data in `%ProgramData%\AegisWarp2` and `%LOCALAPPDATA%\AegisWarp2`.

### Native Binary Service Commands & Manual / Portable Script Install

From an **Administrator** PowerShell prompt, you can manage `AegisWarp2Service` directly with `aegiswarp-core.exe` or via the included PowerShell scripts:

```powershell
# Option A: Native Go SCM lifecycle commands (used internally by Setup.exe and AegisWarp.exe)
.\App\aegiswarp-core.exe --install-service --start
.\App\aegiswarp-core.exe --start-service
.\App\aegiswarp-core.exe --uninstall-service --restore-internet

# Option B: PowerShell SCM script with registry FailureActions & schtasks XML verification
powershell -ExecutionPolicy Bypass -File scripts\Install-Service.ps1 -StartNow

# Verify service status and Named Pipe IPC
Get-Service AegisWarp2Service
.\App\aegiswarp-core.exe --cli status
```

To install from the portable ZIP via the CLI script (Machine install to `%ProgramFiles%\AegisWarp2`, User install to `%LOCALAPPDATA%\Programs\AegisWarp2`, or Portable extract):

```powershell
powershell -ExecutionPolicy Bypass -File installer\setup.ps1 -Mode Machine
```

## 2. Building, Testing & Atomic Upgrades While Service Is Running

`scripts\build.ps1` fails fast if `AegisWarp2Service` or `AegisWarp.exe` is currently running from `App\`. To build, package, and verify while live protection remains active, stage into `.cache\app-stage` and apply atomically:

```powershell
# 1. Build into isolated staging directory (does not disturb running App\ binaries)
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -OutputDir .cache\app-stage

# 2. Package Setup.exe + portable ZIP + SHA256SUMS.txt from the staged binaries
powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -AppDir .cache\app-stage

# 3. Run all 7 verification gates against the staged binaries
powershell -ExecutionPolicy Bypass -File scripts\test.ps1 -AppDir .cache\app-stage

# 4. Atomically swap staged binaries into live App\ (or C:\Program Files\AegisWarp2\App)
powershell -ExecutionPolicy Bypass -File scripts\Update-Install.ps1 -SourceAppDir .cache\app-stage -TargetAppDir .\App -LaunchUi
```

`Update-Install.ps1` self-elevates via UAC, stops `AegisWarp2Service`, closes processes locking `TargetAppDir`, waits for file-handle release, copies all 4 binaries with SHA-256 verification, restarts the service, and optionally relaunches `AegisWarp.exe`.

## 3. CLI Quick Reference

All `--cli` commands talk to `AegisWarp2Service` over `\\.\pipe\AegisWarp2` and accept `--json`:

```powershell
.\App\aegiswarp-core.exe --cli status
.\App\aegiswarp-core.exe --cli connect
.\App\aegiswarp-core.exe --cli disconnect
.\App\aegiswarp-core.exe --cli mode <SmartHybrid|ZeroVpnIpAccelerator|FullAnycastPrivacy>
.\App\aegiswarp-core.exe --cli settings
.\App\aegiswarp-core.exe --cli domains [list | override <domain> <Auto|Direct|DpiBypass|AnycastTunnel> | wipe]
.\App\aegiswarp-core.exe --cli netshield update
.\App\aegiswarp-core.exe --cli logs
.\App\aegiswarp-core.exe --cli restore-internet
.\App\aegiswarp-core.exe --cli doctor
.\App\aegiswarp-core.exe --cli watch
.\App\aegiswarp-core.exe --version
```

## 4. Four-Layer Crash & Network Recovery

1. **Dynamic WFP Default:** Dynamic Kill Switch (`FWPM_SESSION_FLAG_DYNAMIC`, sublayer weight `1001`) is automatically dropped by the Windows kernel if `aegiswarp-core.exe` crashes or is killed.
2. **SCM Failure Actions:** Windows SCM automatically restarts `AegisWarp2Service` after `5s / 15s / 60s` (`reset=86400`, `failureflag=1`).
3. **ONSTART Boot Cleanup Task:** `AegisWarp2BootRecovery` runs `aegiswarp-core.exe --restore-internet --boot-cleanup` as `SYSTEM` at startup (purges stale WFP filters/TUN adapter/route journal and flushes DNS while keeping the local Content Shield CA intact).
4. **Manual Emergency Recovery:** Click **Emergency Restore Internet** in the UI Diagnostics page, or run from an elevated PowerShell prompt (also removes `AegisWarp Local Content Shield CA` from `LocalMachine\Root`):

```powershell
.\App\aegiswarp-core.exe --restore-internet
```

Exit codes for automation:
- `0`: Success / Help
- `1`: General / runtime error
- `2`: Usage / invalid arguments
- `3`: `AegisWarp2Service` Named Pipe unreachable
- `5`: Administrator elevation required

## 5. Elevated Live Kernel Validation Checklist

The 7-gate automated CI/local test suite (`scripts\test.ps1`) verifies C++20 WFP rule planning via compiled `aegis_wfp.dll` (`AegisWfpDryRunPolicy`), PE exports, BFE status, gVisor netstack packet injection, DNS/NetShield, Content Shield, DPI-Bypass byte-level fragmentation, WireGuard netstack bring-up, SQLite routing, Actor FSM concurrency, Named Pipe IPC/SSE, .NET 8 WPF xUnit tests, PowerShell 5.1 AST syntax, and Inno Setup installer assets/invariants/PE icons/`SHA256SUMS.txt` **without requiring elevation**.

To validate **live kernel Wintun adapter creation and live BFE WFP filter commits** on a Windows 10/11 machine, run these exact checks from an **Administrator** PowerShell prompt:

```powershell
# 1. Run elevated 11-check self-doctor (confirms OS, Elevation, BFE, aegis_wfp.dll, wintun.dll, NIC, DoH, WARP API, Anycast, Stale State, Content Shield CA)
.\App\aegiswarp-core.exe --doctor

# 2. Install & start AegisWarp2Service
powershell -ExecutionPolicy Bypass -File scripts\Install-Service.ps1 -StartNow

# 3. Connect in SmartHybrid mode and verify Wintun adapter (10.64.0.1/24, DNS 10.64.0.2)
.\App\aegiswarp-core.exe --cli connect
Get-NetAdapter -Name "AegisWarp TUN"
Get-DnsClientServerAddress -InterfaceAlias "AegisWarp TUN" -AddressFamily IPv4

# 4. Switch to FullAnycastPrivacy with Dynamic Kill Switch and confirm active WFP filters
.\App\aegiswarp-core.exe --cli mode FullAnycastPrivacy
netsh wfp show filters file=wfp_filters.xml
Select-String -Path wfp_filters.xml -Pattern "AegisWarp-2" | Select-Object -First 10

# 5. Switch back to SmartHybrid or Disconnect and verify zero lingering AegisWarp WFP filters
.\App\aegiswarp-core.exe --cli disconnect
.\App\aegiswarp-core.exe --restore-internet
netsh wfp show filters file=wfp_after.xml
Select-String -Path wfp_after.xml -Pattern "AegisWarp-2" # Expect 0 matches

# 6. Cleanly uninstall service & boot recovery task if desired
powershell -ExecutionPolicy Bypass -File scripts\Uninstall-Service.ps1 -RestoreInternet
```
