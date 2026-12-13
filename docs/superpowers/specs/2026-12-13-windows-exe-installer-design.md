# AegisWarp-2 Windows `.exe` Installer Design

**Date:** 2026-12-13  
**Size:** Small, focused change  
**Status:** Implemented & verified (2026-12-13)

## Intent & Why

End users previously had to download a ~70 MB portable ZIP (`AegisWarp-2-v2.0.0-win-x64-portable.zip`), extract it, and run `installer\setup.cmd` (a console PowerShell script). We wanted a proper standalone Windows `.exe` installer so anyone can download one file, double-click through a familiar setup wizard, and upgrade or uninstall cleanly from Windows Settings ("Installed apps").

## Goals

- Produce a single self-contained x64 installer executable (`dist\AegisWarp-2-v<Version>-win-x64-Setup.exe`) bundling the 4 staged `App\` binaries, runtime `scripts\` (`Install-Service.ps1`, `Uninstall-Service.ps1`, `Update-Install.ps1`), user `docs\` (`ARCHITECTURE.md`, `OPERATIONS.md`, `SECURITY.md`), and `README.md`.
- Default to a standard Machine install (`C:\Program Files\AegisWarp2`) that registers and starts `AegisWarp2Service` and the `AegisWarp2BootRecovery` ONSTART task via `aegiswarp-core.exe --install-service --start`.
- Allow per-user installation (`%LOCALAPPDATA%\Programs\AegisWarp2`, separated from runtime data in `%LOCALAPPDATA%\AegisWarp2`) without upfront admin rights; the UI already prompts for UAC on first Connect.
- Support clean in-place upgrades by stopping `AegisWarp2Service` (elevating via UAC if a per-user install later registered the service, then restarting it post-install) and closing running `AegisWarp.exe` / `aegiswarp-core.exe` processes in the target directory before replacing files.
- Register a proper Windows Installed Apps / Add-Remove Programs entry with an uninstaller that closes the UI, runs `aegiswarp-core.exe --uninstall-service --restore-internet` (elevating pre-flight in `InitializeUninstall` if a per-user install later registered the service and aborting cleanly on UAC cancel/failure), removes the `HKCU\...\Run\AegisWarp2` startup value and shortcuts, and removes installed binaries.
- Provide Start Menu shortcuts, optional Desktop shortcut, optional "Start minimized with Windows" task (reconciled by `SettingsViewModel`), optional "Launch AegisWarp-2" finish action, and standard silent flags (`/SILENT`, `/VERYSILENT`, `/DIR=...`, `/ALLUSERS`, `/CURRENTUSER`).
- Give the installer, Installed Apps entry, shortcuts, and `AegisWarp.exe` a proper AegisWarp shield `.ico` (plus Matte Graphite wizard banners).
- Integrate `.exe` installer generation into `scripts\package.ps1` (alongside the portable ZIP + `dist\SHA256SUMS.txt`), `scripts\test.ps1` (Gate 7), and `.github\workflows\ci.yml`.

## Non-Goals

- Authenticode / EV code-signing setup (no certificates exist in this repository; optional signing hooks can be added later).
- Removing the existing portable ZIP release or the PowerShell scripts (`installer\setup.ps1`, `scripts\Install-Service.ps1`, `Update-Install.ps1`, `Uninstall-Service.ps1`).
- Adding network auto-update checks (preserves AegisWarp-2's zero-telemetry, offline-first architecture).

## Anti-Goals

- Never leave orphaned `AegisWarp2Service`, `AegisWarp2BootRecovery`, or active WFP kill-switch filters after uninstall.
- Never break the strict 4-binary `App\` layout invariant verified by `scripts\test.ps1`.
- Never bloat the download by bundling a second .NET 8 runtime.
- Never accidentally delete user configuration/cache data (`%ProgramData%\AegisWarp2` or `%LOCALAPPDATA%\AegisWarp2`) by colliding the per-user install folder with the data directory.

## Constraints

- Windows 10/11 x64 only (`x64compatible` 64-bit install mode).
- Zero end-user runtime prerequisites; zero telemetry.
- Must build locally (with Inno Setup 6 installed via `winget`) and in GitHub Actions `windows-latest` (where Inno Setup 6 is preinstalled or installed via Chocolatey).
- All PowerShell build/package scripts must stay Windows PowerShell 5.1-safe and pass `scripts\test.ps1` AST validation.

## Approaches Considered

1. **Inno Setup 6 (`installer\AegisWarp2.iss` -> `Setup.exe`) — Picked**  
   Produces a compact (~70–74 MB LZMA2) native Win32 installer with built-in Add/Remove Programs registration, uninstaller (`unins000.exe`), rollback, file-in-use handling, standard enterprise silent flags, and low AV false-positive risk. Trades off a custom dark-mode wizard UI and requires Inno Setup 6 (`ISCC.exe`) at build time.
2. **Custom Native Installer (Go or C++20 Win32 + embedded payload)**  
   Requires zero new build tools and could match AegisWarp-2's dark Matte Graphite palette, but requires building and maintaining custom extraction, rollback, file-lock handling, COM shortcuts, and self-deleting uninstaller logic, with higher Windows Defender heuristic friction for unsigned self-extractors.
3. **Ruled out:** .NET 8 WPF installer (~135 MB download due to duplicating .NET 8/WPF runtime) and WiX Toolset (native `.msi` rather than a simple standalone `.exe`).

## Finalized Design Decisions (Implemented)

- **User decided:** Build a standalone graphical `.exe` installer using **Option 1: Inno Setup 6**.
- **Artifact naming & coexistence:** `scripts\package.ps1` emits `dist\AegisWarp-2-v<Version>-win-x64-Setup.exe` alongside `dist\AegisWarp-2-v<Version>-win-x64-portable.zip`, with both plus all 4 `App/*` binaries hashed in `dist\SHA256SUMS.txt`. `installer\setup.ps1` / `setup.cmd` remain inside the portable ZIP for power users (and align per-user installs to `%LOCALAPPDATA%\Programs\AegisWarp2` so user data is never collided with).
- **Installed layout:** Preserves `{app}\App\` (`AegisWarp.exe`, `aegiswarp-core.exe`, `aegis_wfp.dll`, `wintun.dll`), `{app}\scripts\` (`Install-Service.ps1`, `Uninstall-Service.ps1`, `Update-Install.ps1`), `{app}\docs\` (`ARCHITECTURE.md`, `OPERATIONS.md`, `SECURITY.md`), and `{app}\README.md`.
- **Default scope:** `PrivilegesRequired=admin` with `PrivilegesRequiredOverridesAllowed=dialog` (defaults to Machine install in `C:\Program Files\AegisWarp2` with `AegisWarp2Service` installed and started; allows per-user install in `%LOCALAPPDATA%\Programs\AegisWarp2` when chosen or run with `/CURRENTUSER`).
- **App icon:** Embeds the generated 7-size AegisWarp shield `.ico` (`installer\assets\aegiswarp.ico`) into both `Setup.exe` (`SetupIconFile`) and `ui\AegisWarp.UI.csproj` (`<ApplicationIcon>`), keeping `App\` strictly 4 binaries.

## Implementation Summary (As Built)

- **Branded Assets (`scripts\generate-installer-assets.ps1`):** Deterministically renders `installer\assets\aegiswarp.ico` (16/24/32/48/64/128/256 px, 32-bit BGRA DIB for <=128 px + PNG for 256 px), `wizard-sidebar.bmp` (164x314 24-bit), and `wizard-small.bmp` (55x58 24-bit).
- **Inno Setup Lifecycle (`installer\AegisWarp2.iss`):**
  - `PrepareToInstall`: stops `AegisWarp2Service` if registered to `{app}\App\aegiswarp-core.exe` (directly when admin, or via `ShellExec('runas', sc.exe, 'stop AegisWarp2Service')` + 20s poll in per-user mode, setting `RestartServiceAfterUserUpgrade := True`), then terminates stray `AegisWarp` / `aegiswarp-core` processes inside `{app}\App\`.
  - `CurStepChanged(ssPostInstall)`: restarts `AegisWarp2Service` via `aegiswarp-core.exe --start-service` after a per-user upgrade that stopped a running service.
  - `InitializeUninstall`: for non-elevated per-user uninstalls where `AegisWarp2Service` points into `{app}\App\`, closes tray UI (`TerminateUiProcessesInDir`) and runs elevated `aegiswarp-core.exe --uninstall-service --restore-internet` *before* Inno Setup removes files or the Installed Apps entry — returning `False` to abort cleanly if UAC is cancelled or teardown fails.
  - `CurUninstallStepChanged(usUninstall)`: closes tray UI, runs graceful `--uninstall-service --restore-internet` when admin before sweeping processes (`TerminateAppProcessesInDir`), and removes `HKCU\...\Run\AegisWarp2` if pointing to `{app}\App\AegisWarp.exe`.
- **UI & Build/CI Integration:** `SettingsViewModel` reconciles `HKCU\...\Run\AegisWarp2` on load (`ServiceHelper.IsStartWithWindowsEnabled`, tested in `UiPipelineTests.cs`); `scripts\build-installer.ps1`, `scripts\package.ps1` (`-AppDir`, `-SkipInstaller`), `scripts\test.ps1` Gate 7 (`-AppDir`, `AegisPeIconProbe` via `shell32.dll ExtractIconExW`, `SHA256SUMS.txt` integrity, CI smoke assertions), and `.github\workflows\ci.yml` end-to-end silent install/upgrade/uninstall smoke testing are all implemented and passing.
