# AegisWarp-2 Windows `.exe` Installer Implementation Plan

> **Status:** Completed & verified (2026-12-13). All 3 tasks and end-to-end verification gates are implemented and passing.

**Goal:** Build a self-contained Windows x64 Inno Setup 6 installer (`dist\AegisWarp-2-v<Version>-win-x64-Setup.exe`) with branded shield icon/wizard artwork, safe service lifecycle handling, clean upgrades/uninstalls, and integrated packaging/CI/verification.

**Architecture:** A deterministic PowerShell 5.1 asset generator produces the AegisWarp shield `.ico` (embedded in both `Setup.exe` and `AegisWarp.exe`) and Matte Graphite Inno Setup wizard BMPs. An Inno Setup 6 script (`installer\AegisWarp2.iss`) bundles the 4 staged `App\` binaries plus runtime `scripts\`, user `docs\`, and `README.md`, delegating SCM/boot-recovery lifecycle to `aegiswarp-core.exe --install-service --start`, `--start-service`, and `--uninstall-service --restore-internet`. `scripts\build-installer.ps1` drives `ISCC.exe` and integrates into `scripts\package.ps1`, `scripts\test.ps1`, and `.github\workflows\ci.yml` alongside the existing portable ZIP.

**Tech Stack:** Inno Setup 6 (`ISCC.exe`, Pascal `[Code]`), Windows PowerShell 5.1 (`System.Drawing`), .NET 8 WPF (`ui\AegisWarp.UI.csproj`), Go 1.26+ (`aegiswarp-core.exe` service CLI), GitHub Actions (`windows-latest`).

**Spec:** [docs/superpowers/specs/2026-12-13-windows-exe-installer-design.md](../specs/2026-12-13-windows-exe-installer-design.md)

## Global Constraints

- Target platform: Windows 10/11 x64 only (`ArchitecturesAllowed=x64compatible`, `ArchitecturesInstallIn64BitMode=x64compatible`).
- Output naming: `dist\AegisWarp-2-v<Version>-win-x64-Setup.exe` coexisting with `dist\AegisWarp-2-v<Version>-win-x64-portable.zip`, both hashed alongside `App/*` in `dist\SHA256SUMS.txt`.
- Strict 4-binary `App\` layout (`AegisWarp.exe`, `aegiswarp-core.exe`, `aegis_wfp.dll`, `wintun.dll`) must remain intact and pass `scripts\test.ps1`.
- Preserve `{app}\App\`, `{app}\scripts\`, and `{app}\docs\` layout inside the installed directory.
- Default scope: `PrivilegesRequired=admin` with `PrivilegesRequiredOverridesAllowed=dialog` (`DefaultDirName={autopf}\AegisWarp2` -> `C:\Program Files\AegisWarp2` in Machine mode, `%LOCALAPPDATA%\Programs\AegisWarp2` in User mode).
- Zero end-user runtime prerequisites, zero telemetry, zero deletion of user runtime data (`%ProgramData%\AegisWarp2` or `%LOCALAPPDATA%\AegisWarp2`).
- All PowerShell scripts must be Windows PowerShell 5.1-safe (`Set-StrictMode -Version Latest`, `$ErrorActionPreference = "Stop"`) and pass the AST audit in `scripts\test.ps1`.
- Note on git: this repository has no initial commit yet, so do not create commits during task execution unless requested.

## Review Focus

1. **Tray-minimized `AegisWarp.exe` ignores `WM_CLOSE`:** `ui\MainWindow.xaml.cs` cancels `Closing` to hide to tray, so Inno Setup's `CloseApplications=yes` alone cannot stop it on upgrade/uninstall. `AegisWarp2.iss` explicitly terminates matching processes scoped strictly to `{app}\App\` (`TerminateUiProcessesInDir` before graceful SCM teardown, and `TerminateAppProcessesInDir` after).
2. **Running `AegisWarp2Service` locks `App\` binaries on upgrade:** `PrepareToInstall` stops `AegisWarp2Service` if registered to `{app}\App\` (directly when admin, or via elevated `sc.exe stop` + 20s poll in per-user mode, restarting via `CurStepChanged(ssPostInstall)` + `RestartServiceAfterUserUpgrade`).
3. **Per-user install whose user later clicked Connect (installing `AegisWarp2Service`) then uninstalls non-elevated:** `InitializeUninstall()` inspects `HKLM\SYSTEM\CurrentControlSet\Services\AegisWarp2Service\ImagePath` via `ServiceBelongsToDir`; if it points inside `{app}\App\` and the uninstaller is non-elevated, it closes tray UI and invokes `ShellExec('runas', CoreExe, '--uninstall-service --restore-internet', ...)` *before* file deletion — returning `False` if UAC is cancelled or cleanup fails.
4. **Install paths containing spaces (e.g., `C:\Program Files\AegisWarp2` or custom `C:\Temp\AegisWarp Test Dir`):** Every `[Run]`, `[Registry]`, and `[Code]` command invoking `{app}` quotes and escapes paths properly (`EscapePsSingleQuoted`).
5. **Startup Run key & per-user data safety:** Uninstall removes `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\AegisWarp2` when pointing into `{app}\App\AegisWarp.exe` (`RemoveStartupRunKeyForDir`), `SettingsViewModel` reconciles the registry Run key on load (`ServiceHelper.IsStartWithWindowsEnabled`), and uninstall never deletes `%LOCALAPPDATA%\AegisWarp2` or `%ProgramData%\AegisWarp2`.

---

### Task 1: Branded Installer Assets & Embedded App Icon

**Files:**
- Created: `scripts/generate-installer-assets.ps1`
- Created: `installer/assets/aegiswarp.ico`
- Created: `installer/assets/wizard-sidebar.bmp`
- Created: `installer/assets/wizard-small.bmp`
- Modified: `ui/AegisWarp.UI.csproj`

**Interfaces:**
- Consumes: Matte Graphite palette (`#111317`, `#171A21`, `#232731`, `#EDEFF3`, `#22C55E`) and shield vector outline (`M 8,1 L 14,3.4 L 14,8.2 C 14,11.6 11.4,14.2 8,15.5 C 4.6,14.2 2,11.6 2,8.2 L 2,3.4 Z`) from `ui/App.xaml` and `ui/MainWindow.xaml`.
- Produces:
  - `scripts/generate-installer-assets.ps1` (parameter `[string]$OutputDir = "<repo>\installer\assets"`)
  - `installer/assets/aegiswarp.ico` (multi-size ICO containing 16, 24, 32, 48, 64, 128 px 32-bit BGRA DIB + 256 px PNG entries)
  - `installer/assets/wizard-sidebar.bmp` (164x314 24-bit BMP)
  - `installer/assets/wizard-small.bmp` (55x58 24-bit BMP)
  - `AegisWarp.exe` compiled with `<ApplicationIcon>..\installer\assets\aegiswarp.ico</ApplicationIcon>`

- [x] **Step 1: Write asset validation check and verify it fails before assets exist**
- [x] **Step 2: Implement `scripts/generate-installer-assets.ps1`**
- [x] **Step 3: Run `scripts/generate-installer-assets.ps1` and verify asset binary headers and dimensions**
- [x] **Step 4: Wire `<ApplicationIcon>` in `ui/AegisWarp.UI.csproj` and rebuild single-file UI**

---

### Task 2: Inno Setup 6 Script (`installer/AegisWarp2.iss`) & Compiler Driver (`scripts/build-installer.ps1`)

**Files:**
- Created: `installer/AegisWarp2.iss`
- Created: `scripts/build-installer.ps1`
- Modified: `ui/Services/ServiceHelper.cs`, `ui/ViewModels/SettingsViewModel.cs`, `ui/tests/UiPipelineTests.cs` (reconciling installer-created `HKCU\...\Run\AegisWarp2` key on settings load)

**Interfaces:**
- Consumes:
  - `installer/assets/aegiswarp.ico`, `wizard-sidebar.bmp`, `wizard-small.bmp` (Task 1)
  - `App\AegisWarp.exe`, `App\aegiswarp-core.exe`, `App\aegis_wfp.dll`, `App\wintun.dll` (or custom `-AppDir` stage)
  - `aegiswarp-core.exe --install-service --start`, `--start-service`, and `--uninstall-service --restore-internet` (`core/cmd/aegiswarp-core/service_install_windows.go`)
- Produces:
  - `installer/AegisWarp2.iss` accepting preprocessor defines `MyAppVersion` (default `2.0.0`), `MySourceRoot` (default `..`), `MyAppDir` (default `MySourceRoot + "\App"`), `MyOutputDir` (default `..\dist`), bundling the 4 `App\` binaries, 3 runtime scripts (`Install-Service.ps1`, `Uninstall-Service.ps1`, `Update-Install.ps1`), 3 user docs (`ARCHITECTURE.md`, `OPERATIONS.md`, `SECURITY.md`), and `README.md`.
  - `scripts/build-installer.ps1` with parameters `Version`, `OutputDir`, `AppDir`, `IsccPath`.
  - Compiled installer: `dist\AegisWarp-2-v<Version>-win-x64-Setup.exe`.

- [x] **Step 1: Ensure Inno Setup 6 (`ISCC.exe`) is installed locally**
- [x] **Step 2: Create `installer/AegisWarp2.iss` with full `[Setup]`, `[Tasks]`, `[Files]`, `[Icons]`, `[Registry]`, `[Run]`, and `[Code]` lifecycle hooks (`PrepareToInstall`, `CurStepChanged`, `InitializeUninstall`, `CurUninstallStepChanged`)**
- [x] **Step 3: Create `scripts/build-installer.ps1`**
- [x] **Step 4: Compile `Setup.exe` and run end-to-end silent install, tray-minimized upgrade, space-in-path, startup-key, and uninstall smoke tests**

---

### Task 3: Packaging (`scripts/package.ps1`), Verification Gate (`scripts/test.ps1`), CI (`.github/workflows/ci.yml`), & Docs

**Files:**
- Modified: `scripts/package.ps1` (added `-AppDir`, `-SkipInstaller`, unified `Setup.exe` + portable ZIP + `dist/SHA256SUMS.txt`)
- Modified: `scripts/test.ps1` (added `-AppDir` and Gate 7 verifying ICO/BMP assets, 15 Inno invariants, uninstall ordering, `InitializeUninstall` abort guard, `shell32.dll ExtractIconExW` PE icon groups, `dist/SHA256SUMS.txt` hashes, and CI smoke assertions)
- Modified: `.github/workflows/ci.yml` (Inno Setup 6 setup, `Setup.exe` + ZIP + `SHA256SUMS.txt` assertions, and full silent install/tray-upgrade/uninstall CI smoke test)
- Modified: `README.md`, `docs/OPERATIONS.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`

- [x] **Step 1: Update `scripts/package.ps1` to build `Setup.exe` alongside the portable ZIP and hash both in `dist/SHA256SUMS.txt`**
- [x] **Step 2: Update `scripts/test.ps1` to add Gate 7 (Installer Assets, Inno Script Invariants, PE Icon Groups, `SHA256SUMS.txt`, & CI Smoke Audit)**
- [x] **Step 3: Update `.github/workflows/ci.yml` to build & smoke-test the `.exe` installer on `windows-latest`**
- [x] **Step 4: Update `README.md` and `docs/*.md`**
- [x] **Step 5: Run full end-to-end verification (`scripts/package.ps1` + `scripts/test.ps1` + checksum check)**
