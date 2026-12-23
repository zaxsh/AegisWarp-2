# AegisWarp-2

[![CI](https://github.com/zaxsh/AegisWarp-2/actions/workflows/ci.yml/badge.svg)](https://github.com/zaxsh/AegisWarp-2/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zaxsh/AegisWarp-2?display_name=tag)](https://github.com/zaxsh/AegisWarp-2/releases/latest)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6)

**100% free, accountless, zero-telemetry, local-first Windows 10/11 (x64) network acceleration, DPI-bypass, and WireGuard/WARP privacy suite.**

AegisWarp-2 is a clean-sheet rewrite built around **three cleanly separated components** and **four staged binaries** (`App\AegisWarp.exe`, `App\aegiswarp-core.exe`, `App\aegis_wfp.dll`, `App\wintun.dll`) — zero WinINET proxy hacks, zero NRPT registry hacks, zero blanket HTTPS MITM (selective DPAPI-sealed local Content Shield CA strictly scoped to first-party YouTube HTML/Innertube & `10.64.0.3` anti-adblock surrogates only), zero unsigned kernel drivers, zero Windows App SDK bloat, and zero disk traffic logs.

## Architecture Overview

| Component | Technology | Binary | Role |
| :--- | :--- | :--- | :--- |
| **1. Native Kill Switch** | C++20 / MSVC x64 / Stock Windows SDK (`fwpuclnt.lib`) | `App\aegis_wfp.dll` | Fail-closed BFE check, strict weight hierarchy (16→1), dynamic default + deterministic permanent teardown |
| **2. Core Engine & Daemon** | Go 1.26+ (zero CGO) + Wintun + gVisor + `wireguard-go` + pure-Go SQLite | `App\aegiswarp-core.exe` | L3 TUN data plane, Encrypted DNS (DoH/DoT/DoQ + ECH + `<1ms` Radix NetShield + Browser DoH guard), Selective Content Shield, DPI-Bypass, Accountless WARP / BYO WireGuard / ObfuscatedUDP / StealthRelay, Smart Router, Actor FSM, Named Pipe IPC + SSE, CLI, `--doctor`, `--restore-internet`, native SCM install/uninstall |
| **3. Desktop Client** | .NET 8 WPF single-file (`TreatWarningsAsErrors=true`, zero WindowsAppSDK, embedded shield icon) | `App\AegisWarp.exe` | Matte Graphite dark UI (`Overview`, `Domains`, `Split Tunnel`, `Diagnostics`, `Settings`), single-instance mutex, native Win32 System Tray, UAC service bootstrap |
| **4. L3 Virtual NIC** | Official WHQL-signed upstream Wintun driver | `App\wintun.dll` | Secure Boot & HVCI-compatible transparent Layer-3 capture |

## Three Operating Modes

1. **Smart Hybrid (Default):** Keeps banking, e-government, payment gateways, gaming, and streaming on your native residential ISP IP (`~0 ms` overhead) while automatically self-healing ISP-censored domains (`Direct → DPI-Bypass → Anycast Tunnel → ObfuscatedUDP / StealthRelay`) and caching winning routes locally in SQLite.
2. **Zero-VPN-IP Accelerator:** 100% native residential ISP IP guaranteed (Wintun + Encrypted DNS + Radix NetShield + Selective Content Shield + TLS SNI/HTTP/QUIC DPI-Bypass only; zero WARP/VPN egress).
3. **Full Anycast Privacy:** Routes all traffic through WireGuard/WARP (honoring per-app/CIDR/domain Split Tunneling) backed by the kernel WFP Kill Switch and strict IPv6/DNS leak protection.

## Install (Windows 10/11 x64)

Download and run **`AegisWarp-2-v2.0.1-win-x64-Setup.exe`** from [GitHub Releases](https://github.com/zaxsh/AegisWarp-2/releases/latest) (or `dist\` after packaging):

- **Standard Install (Default):** Installs to `C:\Program Files\AegisWarp2`, creates Start Menu shortcuts, and installs/starts `AegisWarp2Service` + `AegisWarp2BootRecovery` via `aegiswarp-core.exe --install-service --start`.
- **Per-User Install:** Select "Install for me only" (or pass `/CURRENTUSER`) to install to `%LOCALAPPDATA%\Programs\AegisWarp2` without upfront admin rights (separated from runtime data in `%LOCALAPPDATA%\AegisWarp2`; the UI automatically prompts for UAC on first Connect).
- **Silent Install:** `AegisWarp-2-v2.0.1-win-x64-Setup.exe /VERYSILENT /NORESTART` (append `/ALLUSERS` or `/CURRENTUSER`).
- **Uninstall:** Remove cleanly from Windows **Settings → Apps → Installed apps** (automatically closes tray-minimized UI, runs `aegiswarp-core.exe --uninstall-service --restore-internet` to remove `AegisWarp2Service`, boot task, WFP rules, and local Content Shield CA, removes `HKCU\...\Run\AegisWarp2`, and preserves user data directories).

A portable archive (`AegisWarp-2-v2.0.1-win-x64-portable.zip`) is also produced alongside `Setup.exe` (with `installer\setup.cmd` / `installer\setup.ps1`) for manual or air-gapped deployments.

## Quick Build, Test & Package

Prerequisites: Windows 10/11 x64, Visual Studio 2022 C++20 Build Tools + CMake 3.24+, Go 1.26+ (`core/go.mod`), .NET 8 SDK, and Inno Setup 6 (`ISCC.exe`) for `.exe` installer packaging.

```powershell
# 1. Build native C++20 WFP DLL, fetch/verify wintun.dll, build Go core, publish single-file WPF UI
powershell -ExecutionPolicy Bypass -File scripts\build.ps1

# 2. Package Windows .exe installer + portable ZIP + SHA256SUMS.txt (pass -SkipInstaller for ZIP-only)
powershell -ExecutionPolicy Bypass -File scripts\package.ps1

# 3. Run full 7-gate verification suite (C++ tests, PE export audit, Clean-Room/Zero-Telemetry, Go -race, .NET xUnit, PS 5.1 AST, Installer & SHA256SUMS audit)
powershell -ExecutionPolicy Bypass -File scripts\test.ps1

# 4. Run live 11-check self-doctor
.\App\aegiswarp-core.exe --doctor
```

> If `AegisWarp2Service` is currently running from `App\`, stage into `.cache\app-stage` instead (`scripts\build.ps1 -OutputDir .cache\app-stage`, `scripts\package.ps1 -AppDir .cache\app-stage`, `scripts\test.ps1 -AppDir .cache\app-stage`) and apply atomically with `scripts\Update-Install.ps1`. See [Operations Guide](docs/OPERATIONS.md).

## Repository Layout

- `native/wfp/` — Component 1: C++20 MSVC WFP kill-switch DLL (`aegis_wfp.dll`) & planner unit tests
- `core/` — Component 2: Go 1.26+ core daemon, TUN/gVisor netstack, DNS/NetShield, Content Shield, DPI-Bypass, WireGuard/WARP, Smart Router, Actor FSM, Named Pipe IPC, CLI & self-doctor
- `ui/` — Component 3: .NET 8 WPF desktop client (`AegisWarp.exe`) & xUnit UI pipeline tests
- `installer/` — Inno Setup 6 script (`AegisWarp2.iss`), branded Matte Graphite assets (`assets/`), and portable CLI installer (`setup.ps1` / `setup.cmd`)
- `scripts/` — Build, Wintun fetch/verify, installer asset generator, packaging, 7-gate test suite, service install/uninstall, and atomic updater PowerShell 5.1 scripts
- `docs/` — Architecture, Security, Operations, and design/plan documents
- `promo-video/` — Remotion 30-second editorial product commercial (`AegisWarp2Ad`, see [promo-video/README.md](promo-video/README.md))

## Documentation

- [Architecture Specification](docs/ARCHITECTURE.md)
- [Security, WFP Invariants & Outbound Call Ledger](docs/SECURITY.md)
- [Operations, Service Setup & Elevated Kernel Validation](docs/OPERATIONS.md)
- [Windows `.exe` Installer Design Spec](docs/superpowers/specs/2026-12-13-windows-exe-installer-design.md) & [Implementation Plan](docs/superpowers/plans/2026-12-13-windows-exe-installer.md)
- [Promo Video Project](promo-video/README.md)
