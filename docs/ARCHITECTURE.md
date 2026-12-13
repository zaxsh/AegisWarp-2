# AegisWarp-2 Architecture Specification

AegisWarp-2 is a clean-sheet, local-first, zero-telemetry Windows 10/11 (x64) network acceleration, DPI-bypass, and WireGuard/WARP privacy suite built around **three auditable components** and **four staged binaries** (`AegisWarp.exe`, `aegiswarp-core.exe`, `aegis_wfp.dll`, and WHQL-signed `wintun.dll`).

## 1. High-Level Topology

```text
+-----------------------------------------------------------------------------+
|  Component 3: AegisWarp.exe (.NET 8 WPF, single-file, zero WindowsAppSDK)   |
|  - Unprivileged user-session GUI (Overview, Domains, Split Tunnel,          |
|    Diagnostics, Settings) + Native Win32 Tray + Single-instance mutex       |
|  - Communicates ONLY via Named Pipe \\.\pipe\AegisWarp2 (HTTP/1.1 + SSE)    |
+-------------------------------------+---------------------------------------+
                                      | Named Pipe (SDDL-hardened DACL)
                                      v
+-----------------------------------------------------------------------------+
|  Component 2: aegiswarp-core.exe (Go 1.26+ Windows Service / CLI / Doctor)  |
|                                                                             |
|  [Single-Writer Actor FSM] <--- monotonic generation IDs, auto-reconnect,   |
|     |                           3s link telemetry, WG watchdog, power resume|
|     +---> [TUN + gVisor Netstack]  <-- Wintun L3 Adapter (10.64.0.1/24      |
|     |        |    |                    + conditional IPv6 fd64::1/120)      |
|     |        |    +--> *:53 (UDP/TCP) -> [Engine A: Encrypted DNS]          |
|     |        |                           - DoH / DoT / DoQ / UDP + ECH      |
|     |        |                           - 150ms hedged failover + cache    |
|     |        |                             (RFC 8767 Serve-Stale, prefetch) |
|     |        |                           - Bogon anti-poisoning + DDR guard |
|     |        |                           - <1ms CoW Radix NetShield         |
|     |        |                           - 10.64.0.3 Virtual Surrogate IP   |
|     |        |                           - IP -> Domain TTL map             |
|     |        |                                                              |
|     |        +--> All other TCP/UDP flows -> [Engine C: Smart Router]       |
|     |             - Lazy Windows PID -> .exe attribution (Split / Shield)   |
|     |             - SNI / HTTP-Host / RFC 9001 QUIC SNI NetShield & DoH     |
|     |               bypass guard (TCP/853 + known public DoH endpoints)     |
|     |             - Selective Content Shield (YouTube JSON/HTML + Surrogates|
|     |               via uTLS Chrome H2 pool + auto pin-bypass)              |
|     |             - SQLite route cache + Residential-IP catalog + hysteresis|
|     |             - 3 Modes: SmartHybrid / ZeroVpnIp / FullAnycastPrivacy   |
|     |               |                                                       |
|     |               +--> Direct Physical NIC (IP_UNICAST_IF bound)          |
|     |               +--> [Engine A: DPI-Bypass] (TLS SNI split, HTTP, QUIC) |
|     |               +--> [Engine B: wireguard-go netstack + WARP / BYO]     |
|     |                    - Anycast Prober (primary + pre-warmed secondary)  |
|     |                    - ObfuscatedUDP (AmneziaWG bind) / StealthRelay    |
|     |                      (uTLS Chrome TCP/443 H2 + H1.1 CONNECT)          |
|     |                                                                       |
|     +---> [WFP Bridge + NetworkChangeGuard (IP/Route/Unicast callbacks)]    |
+-------------------------------------+---------------------------------------+
                                      | C ABI (__cdecl) via LoadLibraryExW
                                      v
+-----------------------------------------------------------------------------+
|  Component 1: aegis_wfp.dll (C++20 / MSVC x64 / Stock Windows SDK)          |
|  - BFE pre-check (fail-closed if stopped)                                   |
|  - Strict weight hierarchy (16 -> 1)                                        |
|  - Dynamic default (auto-drop on crash) + explicit Permanent teardown       |
+-----------------------------------------------------------------------------+
```

## 2. Strictly Enforced Architectural Boundaries

1. **Zero WinINET Proxy Hacks:** `HKCU\...\Internet Settings` is never read or modified. All system TCP/UDP traffic is transparently captured at Layer 3 via Wintun (`0.0.0.0/1` + `128.0.0.0/1`, plus `::/1` + `8000::/1` when IPv6 is enabled) and gVisor netstack.
2. **Zero NRPT Registry Hacks:** DNS is served directly on the virtual Wintun DNS IP (`10.64.0.2:53`, and `fd64::2:53` when dual-stack IPv6 is enabled) over standard UDP and TCP, with an optional local diagnostic UDP listener on `127.0.0.1:5354`. When the active egress path is IPv4-only or `BlockIPv6Leaks` is enabled, `AAAA` queries receive RFC-compliant empty `NOERROR` responses to prevent IPv6 blackholing.
3. **Selective Local Content Shield (Zero Blanket MITM):** Global ad/tracker/malware blocking enforces strictly at DNS (all port-53 queries captured inside TUN, plus Browser DoH/DDR canary suppression for `use-application-dns.net`, `_dns.resolver.arpa`, `mask.icloud.com`, and `mask-h2.icloud.com`), TLS SNI, HTTP Host, and RFC 9001/9369 QUIC Initial SNI boundaries. A unique per-machine DPAPI-sealed ECDSA P-256 local CA (`AegisWarp Local Content Shield CA`) is used **exclusively** for:
   - First-party YouTube HTML/Innertube JSON ad-stripping (`www.youtube.com`, `m.youtube.com`, `music.youtube.com`, `tv.youtube.com`, `www.youtube-nocookie.com`, `youtubei.googleapis.com`), forwarding upstream via a shared uTLS Chrome-fingerprinted HTTP/2 pool honoring the active routing mode; and
   - Local `10.64.0.3` Stealth Surrogates (`static.doubleclick.net`, `googleads.g.doubleclick.net`, `imasdk.googleapis.com`, `securepubads.g.doubleclick.net`, `www.googletagservices.com`, `pagead2.googlesyndication.com`), returning undetectable local 200/204 stubs with zero outbound packets.
   Automatic certificate-pinning bypass (1-hour per-process/host TTL) protects pinned native apps; banking, authentication (`accounts.google.com`), media CDNs (`*.googlevideo.com`), and general HTTPS sites are never intercepted.
4. **Zero Unsigned Kernel Drivers:** Uses only stock Windows APIs (`fwpuclnt.dll`, `iphlpapi.dll`, `crypt32.dll`, `wintrust.dll`) and upstream WHQL-signed `wintun.dll` — fully compatible with Secure Boot and HVCI.
5. **Anti-Routing-Loop Guarantee:** Every upstream socket created by `aegiswarp-core.exe` (Direct, DPI-Bypass, DoH/DoT/DoQ/UDP, WARP WireGuard UDP, ICMP/TCP Prober, StealthRelay) binds explicitly to the active physical NIC interface index via `IP_UNICAST_IF` / `IPV6_UNICAST_IF`.
6. **Dual-MTU Optimization:** `SmartHybrid` and `ZeroVpnIpAccelerator` configure the outer Wintun L3 adapter at MTU `1500` so Direct and DPI-Bypass flows match the physical NIC without unnecessary segmentation, while `wireguard-go`'s inner netstack independently enforces the WireGuard tunnel MTU (default `1380`, configurable `1280..1420`).

## 3. Data Plane & Operating Modes

| Mode | DNS + NetShield | Residential IP Catalog | Direct Escalation | Default Route | WFP Kill Switch |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **SmartHybrid** (default) | Encrypted + CoW Radix | Always Direct (native IP) | `Direct -> DPI-Bypass -> AnycastTunnel -> Stealth` (with hysteresis, blip suppression, circuit breaker & Tunnel Standby fallback) | Direct (native IP) | Off (permanent filters purged) |
| **ZeroVpnIpAccelerator** | Encrypted + CoW Radix | Always Direct (native IP) | `Direct -> DPI-Bypass` (zero VPN egress) | Direct / DPI-Bypass | Off (permanent filters purged) |
| **FullAnycastPrivacy** | Encrypted + CoW Radix | Follows Split Tunnel rules | WireGuardUDP -> ObfuscatedUDP -> StealthRelay (fails closed if tunnel cannot start) | Engine B (WireGuard/WARP) | Dynamic or Permanent (fail-closed) |

## 4. IPC Contract (`\\.\pipe\AegisWarp2`)

HTTP/1.1 JSON over Windows Named Pipe secured with SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)` and `FILE_PIPE_REJECT_REMOTE_CLIENTS`.

- `GET /v1/status` — Monotonic state snapshot (`generation`, `service_version`, `service_path`, `state`, `mode`, `protocol`, `endpoint`, `secondary_endpoint`, `mtu`, `residential_ip`, `anycast_ip`, `interface_name`, `kill_switch_mode`, `kill_switch_active`, reconnect attempt/countdown, EWMA traffic rates + 120-sample sparkline, rolling RTT/jitter/loss, NetShield counters).
- `POST /v1/connect` / `POST /v1/disconnect` / `POST /v1/mode`
- `GET /v1/settings` / `PUT /v1/settings`
- `GET /v1/domains[?limit=N]` (default `200`, max `1000`) / `POST /v1/domains/override` / `DELETE /v1/domains/cache`
- `POST /v1/netshield/update`
- `GET /v1/logs[?limit=N]` (default `500`, max `2000`) / `DELETE /v1/logs`
- `POST /v1/restore-internet`
- `GET /v1/doctor`
- `GET /v1/events` (Server-Sent Events streaming live `event: status` snapshots + 15s keep-alive pings)

## 5. Single-Writer Actor FSM & Generation Guards

All session mutations (`Connect`, `Disconnect`, `SetMode`, `ApplySettings`, `ReapplyNetworkGuard`, `HandlePowerResume`, `RestoreInternet`) flow through a single actor goroutine managing eight explicit lifecycle states (`Disconnected`, `Probing`, `Connecting`, `Connected`, `Degraded`, `Failover`, `Disconnecting`, `RecoveryRequired`).

- **Generation Isolation:** Every transition bumps a monotonic `generation uint64`. Asynchronous probe, connect, retry, telemetry, and failover callbacks carry their launching generation and are unconditionally discarded if `callbackGen != currentGen`.
- **Resilient Recovery:** Connection failures schedule capped exponential auto-reconnect backoff (`2s, 4s, 8s, ...` capped at `DelaySeconds`, default `15s`, unlimited attempts when `MaxAttempts == 0`). `NetworkChangeGuard` (`NotifyIpInterfaceChange` + `NotifyRouteChange2` + `NotifyUnicastIpAddressChange`, 2s debounce) and Windows `SERVICE_CONTROL_POWEREVENT` (`PBT_APMRESUMESUSPEND` / `PBT_APMRESUMEAUTOMATIC`) wake `Failover` immediately, rebind WireGuard UDP sockets (`BindUpdate`), and flush stale DoH/DoT/DoQ and Content Shield pools.
- **Live Link Telemetry & Watchdog:** While connected, a 3-second telemetry loop records rolling-window (10-sample) RTT/jitter/packet-loss metrics and runs `CheckAndHealTunnel`, automatically failing over to the pre-warmed secondary endpoint (and updating WFP Weight 13 permits) if 3 consecutive probes miss or WireGuard handshakes stall.

## 6. Runtime Data & Installation Layout

- **Service / Elevated Runtime Data:** `%ProgramData%\AegisWarp2\` (`config.json`, `route_cache.db`, `netshield_cache/`, `warp_identity.sealed`, `content_shield_ca.crt`, `content_shield_ca.key.sealed`, `route_journal.json`).
- **Unprivileged / Interactive Runtime Data:** `%LOCALAPPDATA%\AegisWarp2\` (overridable via `AEGISWARP_DATA_DIR`).
- **Installed Binary Directories:** `C:\Program Files\AegisWarp2\` (Machine install) or `%LOCALAPPDATA%\Programs\AegisWarp2\` (Per-User install), preserving `{install}\App\` (exact 4 binaries), `{install}\scripts\`, `{install}\docs\`, and `{install}\README.md` without ever colliding with runtime data directories.
