//go:build windows

package doctor

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/recovery"
	"github.com/aegiswarp/aegiswarp-2/core/internal/shield"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tunnel"
	"github.com/aegiswarp/aegiswarp-2/core/internal/wfp"
	mdns "github.com/miekg/dns"
	"golang.org/x/sys/windows"
)

type CheckStatus string

const (
	StatusPass CheckStatus = "PASS"
	StatusWarn CheckStatus = "WARN"
	StatusFail CheckStatus = "FAIL"
)

type CheckResult struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Status     CheckStatus `json:"status"`
	Detail     string      `json:"detail"`
	DurationMs int64       `json:"duration_ms"`
}

type Report struct {
	GeneratedAtUTC time.Time     `json:"generated_at_utc"`
	Healthy        bool          `json:"healthy"`
	Checks         []CheckResult `json:"checks"`
}

// LiveSessionInfo captures live daemon session state so doctor can verify the real data plane
// (routes, DNS, Tunnel Standby) without producing false positives when Disconnected or Zero-VPN.
type LiveSessionInfo struct {
	Known         bool   `json:"known"`
	State         string `json:"state"`
	Mode          string `json:"mode"`
	Protocol      string `json:"protocol"`
	TunnelStandby bool   `json:"tunnel_standby"`
	StandbyReason string `json:"standby_reason,omitempty"`
	ExpectIPv6    bool   `json:"expect_ipv6"`
}

// InspectDataPlaneFunc allows deterministic unit testing of the live data-plane doctor check.
type InspectDataPlaneFunc func(expectIPv6 bool) (tun.DataPlaneHealth, error)

// EvaluateDataPlaneCheck verifies that when the service claims Connected, the AegisWarp TUN
// adapter is UP with all expected split routes and virtual DNS entries still present.
func EvaluateDataPlaneCheck(session LiveSessionInfo, inspect InspectDataPlaneFunc) (CheckStatus, string) {
	if !session.Known {
		return StatusPass, "Service session unknown/offline (live TUN route/DNS check skipped)"
	}
	if session.State != "Connected" {
		return StatusPass, fmt.Sprintf("Session is %s (live TUN route/DNS check skipped)", session.State)
	}
	if inspect == nil {
		inspect = func(expectIPv6 bool) (tun.DataPlaneHealth, error) {
			h, _, err := tun.InspectAdapterDataPlaneByName(tun.AdapterName, expectIPv6)
			return h, err
		}
	}
	h, err := inspect(session.ExpectIPv6)
	if err != nil {
		return StatusFail, fmt.Sprintf("Failed inspecting %s while Connected: %v", tun.AdapterName, err)
	}
	if !h.Healthy() {
		return StatusFail, fmt.Sprintf("Connected state mismatch — missing on %s: %s", tun.AdapterName, h.MissingSummary())
	}
	if session.ExpectIPv6 {
		return StatusPass, fmt.Sprintf("%s UP; IPv4/IPv6 split routes and DNS (%s, %s) verified", tun.AdapterName, tun.VirtualDNSIP, tun.VirtualDNSIPv6)
	}
	return StatusPass, fmt.Sprintf("%s UP; IPv4 split routes (0.0.0.0/1, 128.0.0.0/1) and DNS (%s) verified", tun.AdapterName, tun.VirtualDNSIP)
}

// EvaluateTunnelStandbyCheck warns clearly when SmartHybrid is stuck in Tunnel Standby
// without raising false alarms when Disconnected, ZeroVpnIpAccelerator, or FullAnycastPrivacy.
func EvaluateTunnelStandbyCheck(session LiveSessionInfo) (CheckStatus, string) {
	if !session.Known || session.State != "Connected" {
		return StatusPass, "Not applicable (session not Connected)"
	}
	if session.Mode != string(config.ModeSmartHybrid) {
		return StatusPass, fmt.Sprintf("Not applicable (mode=%s)", session.Mode)
	}
	if session.TunnelStandby || strings.Contains(session.Protocol, "Tunnel Standby") {
		detail := "SmartHybrid is in DPI-Bypass + Encrypted DNS (Tunnel Standby); background Engine B upgrade active"
		if session.StandbyReason != "" {
			detail += fmt.Sprintf(" (%s)", session.StandbyReason)
		}
		return StatusWarn, detail
	}
	proto := session.Protocol
	if proto == "" {
		proto = "active"
	}
	return StatusPass, fmt.Sprintf("SmartHybrid Engine B active (%s)", proto)
}

// Run executes the complete AegisWarp-2 self-diagnostic suite without live session context.
func Run(ctx context.Context, dataDir string, wfpDLLPath string) Report {
	return RunWithSession(ctx, dataDir, wfpDLLPath, LiveSessionInfo{}, nil)
}

// RunWithSession executes all 11 preflight checks plus live data-plane and Tunnel Standby checks.
func RunWithSession(ctx context.Context, dataDir string, wfpDLLPath string, session LiveSessionInfo, inspect InspectDataPlaneFunc) Report {
	rep := Report{
		GeneratedAtUTC: time.Now().UTC(),
		Healthy:        true,
	}

	add := func(id, name string, fn func() (CheckStatus, string)) {
		start := time.Now()
		st, detail := fn()
		dur := time.Since(start).Milliseconds()
		if st == StatusFail {
			rep.Healthy = false
		}
		rep.Checks = append(rep.Checks, CheckResult{
			ID:         id,
			Name:       name,
			Status:     st,
			Detail:     detail,
			DurationMs: dur,
		})
	}

	// 1. OS Version (Windows 10 19041+ / Windows 11)
	add("os_version", "Windows OS Version", func() (CheckStatus, string) {
		maj, min, build := windows.RtlGetNtVersionNumbers()
		build &= 0xFFFF
		if maj >= 10 && build >= 19041 {
			return StatusPass, fmt.Sprintf("Windows %d.%d (Build %d, x64 supported)", maj, min, build)
		}
		return StatusFail, fmt.Sprintf("Unsupported Windows build %d.%d.%d (require 10.0.19041+)", maj, min, build)
	})

	// 2. Process Elevation
	add("elevation", "Privilege / Elevation", func() (CheckStatus, string) {
		if recovery.IsElevated() {
			return StatusPass, "Running elevated (Administrator / SYSTEM)"
		}
		return StatusWarn, "Running unprivileged (normal for CLI/UI; live Wintun/WFP requires AegisWarp2Service or Admin)"
	})

	// 3. BFE Service Status
	add("bfe_service", "Base Filtering Engine (BFE)", func() (CheckStatus, string) {
		eng, err := wfp.OpenEngine(wfpDLLPath)
		if err != nil {
			// Fall back to direct SCM check if DLL isn't loaded yet.
			return checkBFEDirect()
		}
		defer eng.Close()
		st, err := eng.CheckBFE()
		if err == nil && st == windows.SERVICE_RUNNING {
			return StatusPass, "BFE service is SERVICE_RUNNING"
		}
		return StatusFail, fmt.Sprintf("BFE service state=%d err=%v", st, err)
	})

	// 4. aegis_wfp.dll Load, ABI & Export Integrity
	add("aegis_wfp_dll", "Native WFP Engine (aegis_wfp.dll)", func() (CheckStatus, string) {
		eng, err := wfp.OpenEngine(wfpDLLPath)
		if err != nil {
			return StatusFail, fmt.Sprintf("Load failed: %v", err)
		}
		defer eng.Close()
		rules, dErr := eng.DryRunPolicy(wfp.PolicySpec{
			KillSwitchMode:  config.KillSwitchDynamic,
			AllowLAN:        true,
			BlockIPv6Leaks:  true,
			BlockOutsideDNS: true,
		})
		if dErr != nil {
			return StatusFail, fmt.Sprintf("DryRunPolicy failed: %v", dErr)
		}
		return StatusPass, fmt.Sprintf("Loaded ABI v%d (%d/8 exports verified, planner emitted %d rules)", eng.ABIVersion(), len(wfp.RequiredExports), len(rules))
	})

	// 5. wintun.dll Presence & Authenticode Signature
	add("wintun_dll", "Wintun Driver DLL (wintun.dll)", func() (CheckStatus, string) {
		exe, _ := os.Executable()
		cand := filepath.Join(filepath.Dir(exe), "wintun.dll")
		if _, err := os.Stat(cand); err != nil {
			return StatusFail, fmt.Sprintf("Missing at %s (run scripts/fetch-wintun.ps1)", cand)
		}
		if err := verifyAuthenticodeSignature(cand); err != nil {
			return StatusFail, fmt.Sprintf("Authenticode verification failed: %v", err)
		}
		return StatusPass, fmt.Sprintf("Present and Authenticode-verified (%s)", filepath.Base(cand))
	})

	// 6. Active Physical NIC Detection
	var physicalIdx uint32
	var physicalIP netip.Addr
	add("physical_nic", "Active Physical NIC", func() (CheckStatus, string) {
		nic, err := tun.DiscoverActivePhysicalNIC()
		if err != nil {
			return StatusFail, err.Error()
		}
		physicalIdx = nic.InterfaceIndex
		physicalIP = nic.LocalIPv4
		return StatusPass, fmt.Sprintf("%s (IfIndex=%d, DNS count=%d)", nic.FriendlyName, nic.InterfaceIndex, len(nic.DNSServers))
	})

	boundDialer := tun.NewBoundDialer(func() uint32 { return physicalIdx }, 4*time.Second)

	// 7. DoH Reachability
	add("doh_reachability", "Encrypted DNS (DoH 1.1.1.1)", func() (CheckStatus, string) {
		cfg := config.DefaultSettings().DNS
		res := dns.NewUpstreamResolver(cfg, boundDialer.DialContext)
		q := new(mdns.Msg)
		q.SetQuestion("cloudflare.com.", mdns.TypeA)
		qCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		ans, _, err := res.Resolve(qCtx, q)
		if err != nil {
			return StatusWarn, fmt.Sprintf("DoH query failed (offline or blocked?): %v", err)
		}
		return StatusPass, fmt.Sprintf("DoH resolved %d record(s) via %s", len(ans.Answer), cfg.PrimaryEndpoint)
	})

	// 8. WARP API Reachability
	add("warp_api", "Cloudflare WARP API Reachability", func() (CheckStatus, string) {
		dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		raw, err := boundDialer.DialContext(dialCtx, "tcp", tunnel.DefaultWarpHost+":443")
		if err != nil {
			return StatusWarn, fmt.Sprintf("TCP/443 connect failed: %v", err)
		}
		tlsConn := tls.Client(raw, &tls.Config{ServerName: tunnel.DefaultWarpHost, MinVersion: tls.VersionTLS12})
		defer tlsConn.Close()
		_ = tlsConn.SetDeadline(time.Now().Add(4 * time.Second))
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			return StatusWarn, fmt.Sprintf("TLS handshake failed: %v", err)
		}
		return StatusPass, fmt.Sprintf("TLS %x handshake OK to %s", tlsConn.ConnectionState().Version, tunnel.DefaultWarpHost)
	})

	// 9. Anycast UDP/L3 RTT Probe
	add("anycast_probe", "Cloudflare Anycast Endpoint Probe", func() (CheckStatus, string) {
		prober := tunnel.NewProber(func() uint32 { return physicalIdx })
		prober.GetLocalIPv4 = func() netip.Addr { return physicalIP }
		prober.Samples = 4
		prober.PerProbeTTL = 700 * time.Millisecond
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		sum := prober.ProbeAll(pCtx, []string{
			"162.159.192.1:2408",
			"162.159.193.1:500",
			"188.114.96.1:2408",
		})
		if !sum.Primary.Reachable {
			return StatusWarn, "No Anycast endpoints responded (offline or firewall blocking Anycast)"
		}
		return StatusPass, fmt.Sprintf("Best=%s RTT=%.1fms Jitter=%.1fms Loss=%.0f%%",
			sum.Primary.Endpoint, sum.Primary.RTTMs, sum.Primary.JitterMs, sum.Primary.PacketLoss)
	})

	// 10. Stale Route Journal / WFP Check
	add("stale_state", "Stale Route & WFP State Check", func() (CheckStatus, string) {
		journal := filepath.Join(dataDir, "route_journal.json")
		if _, err := os.Stat(journal); err == nil {
			return StatusWarn, "Orphaned route_journal.json found (run --restore-internet if network is degraded)"
		}
		return StatusPass, "No orphaned route journal or stale recovery state detected"
	})

	// 11. Selective Local Content Shield CA (YouTube & Anti-Adblock Stealth)
	add("content_shield_ca", "Content Shield Local CA", func() (CheckStatus, string) {
		// Check service ProgramData directory first, then fallback to dataDir.
		present, trusted, thumb := shield.InspectInstalledCA(config.DataDir(true))
		if !present && dataDir != "" {
			present, trusted, thumb = shield.InspectInstalledCA(dataDir)
		}
		if present && trusted {
			return StatusPass, fmt.Sprintf("Trusted in LocalMachine\\Root (SHA1=%s)", thumb)
		}
		if present {
			return StatusWarn, fmt.Sprintf("CA generated (SHA1=%s) but not trusted in LocalMachine\\Root; connect via AegisWarp2Service", thumb)
		}
		return StatusWarn, "Not yet initialized (generated and trusted automatically on first elevated Connect)"
	})

	// 12. Live Data Plane Integrity (only enforced when service reports Connected)
	add("data_plane_integrity", "Active Data Plane (Routes & DNS)", func() (CheckStatus, string) {
		return EvaluateDataPlaneCheck(session, inspect)
	})

	// 13. SmartHybrid Tunnel Standby visibility
	add("tunnel_standby", "SmartHybrid Engine B Status", func() (CheckStatus, string) {
		return EvaluateTunnelStandbyCheck(session)
	})

	return rep
}

func checkBFEDirect() (CheckStatus, string) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return StatusFail, fmt.Sprintf("OpenSCManager failed: %v", err)
	}
	defer windows.CloseServiceHandle(scm)
	svc, err := windows.OpenService(scm, windows.StringToUTF16Ptr("BFE"), windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return StatusFail, fmt.Sprintf("OpenService(BFE) failed: %v", err)
	}
	defer windows.CloseServiceHandle(svc)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &st); err != nil {
		return StatusFail, fmt.Sprintf("QueryServiceStatus(BFE) failed: %v", err)
	}
	if st.CurrentState == windows.SERVICE_RUNNING {
		return StatusPass, "BFE service is SERVICE_RUNNING"
	}
	return StatusFail, fmt.Sprintf("BFE service not running (state=%d)", st.CurrentState)
}

// verifyAuthenticodeSignature invokes Windows WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2)
// to confirm wintun.dll carries a valid Authenticode/WHQL digital signature.
func verifyAuthenticodeSignature(filePath string) error {
	modWintrust := windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust := modWintrust.NewProc("WinVerifyTrust")

	// WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
	actionGUID := windows.GUID{
		Data1: 0x00aac56b,
		Data2: 0xcd44,
		Data3: 0x11d0,
		Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee},
	}

	pathUTF16, err := windows.UTF16PtrFromString(filePath)
	if err != nil {
		return err
	}

	type wintrustFileInfo struct {
		cbStruct      uint32
		pcwszFilePath *uint16
		hFile         windows.Handle
		pgKnownSubject *windows.GUID
	}
	type wintrustData struct {
		cbStruct                        uint32
		pPolicyCallbackData             uintptr
		pSIPClientData                  uintptr
		dwUIChoice                      uint32
		fdwRevocationChecks             uint32
		dwUnionChoice                   uint32
		pFile                           *wintrustFileInfo
		dwStateAction                   uint32
		hWVTStateData                   windows.Handle
		pwszURLReference                *uint16
		dwProvFlags                     uint32
		dwUIContext                     uint32
		pSignatureSettings              uintptr
	}

	fileInfo := wintrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(wintrustFileInfo{})),
		pcwszFilePath: pathUTF16,
	}
	data := wintrustData{
		cbStruct:            uint32(unsafe.Sizeof(wintrustData{})),
		dwUIChoice:          2, // WTD_UI_NONE
		fdwRevocationChecks: 0, // WTD_REVOKE_NONE (offline-safe verification)
		dwUnionChoice:       1, // WTD_CHOICE_FILE
		pFile:               &fileInfo,
		dwStateAction:       1, // WTD_STATEACTION_VERIFY
		dwProvFlags:         0x00001000, // WTD_CACHE_ONLY_URL_RETRIEVAL
	}

	const invalidHandle = ^uintptr(0)
	r1, _, _ := procWinVerifyTrust.Call(
		invalidHandle,
		uintptr(unsafe.Pointer(&actionGUID)),
		uintptr(unsafe.Pointer(&data)),
	)

	// Always release WVT state handle.
	data.dwStateAction = 2 // WTD_STATEACTION_CLOSE
	_, _, _ = procWinVerifyTrust.Call(
		invalidHandle,
		uintptr(unsafe.Pointer(&actionGUID)),
		uintptr(unsafe.Pointer(&data)),
	)

	if r1 != 0 {
		return fmt.Errorf("WinVerifyTrust returned 0x%08X", uint32(r1))
	}
	return nil
}

// FormatTable renders a crisp human-readable pass/fail diagnostic table.
func FormatTable(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "AegisWarp-2 Self-Doctor (%s)\n", rep.GeneratedAtUTC.Format(time.RFC3339))
	fmt.Fprintf(&b, "%-6s  %-34s  %-7s  %s\n", "STATUS", "CHECK", "TIME", "DETAIL")
	fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 96))
	for _, c := range rep.Checks {
		fmt.Fprintf(&b, "%-6s  %-34s  %5dms  %s\n", c.Status, c.Name, c.DurationMs, c.Detail)
	}
	fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 96))
	overall := "HEALTHY"
	if !rep.Healthy {
		overall = "ISSUES DETECTED"
	}
	fmt.Fprintf(&b, "Overall: %s\n", overall)
	return b.String()
}

var _ net.Conn
