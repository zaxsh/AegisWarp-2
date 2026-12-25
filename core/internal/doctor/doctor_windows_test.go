//go:build windows

package doctor

import (
	"errors"
	"strings"
	"testing"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
)

func TestEvaluateDataPlaneCheck(t *testing.T) {
	// 1. Disconnected or unknown session -> PASS (zero false positives).
	for _, s := range []LiveSessionInfo{
		{Known: false},
		{Known: true, State: "Disconnected", Mode: string(config.ModeSmartHybrid)},
		{Known: true, State: "Disconnected", Mode: string(config.ModeZeroVpnIpAccelerator)},
	} {
		st, _ := EvaluateDataPlaneCheck(s, func(bool) (tun.DataPlaneHealth, error) {
			t.Fatal("must not inspect adapter when not Connected")
			return tun.DataPlaneHealth{}, nil
		})
		if st != StatusPass {
			t.Fatalf("expected PASS for session %+v, got %s", s, st)
		}
	}

	// 2. Connected with stripped routes & DNS (the exact 2026-12-25 incident) -> FAIL!
	st, detail := EvaluateDataPlaneCheck(
		LiveSessionInfo{Known: true, State: "Connected", Mode: string(config.ModeSmartHybrid)},
		func(bool) (tun.DataPlaneHealth, error) {
			return tun.DataPlaneHealth{
				AdapterPresent: true,
				AdapterUp:      true,
				HasIPv4Route1:  false,
				HasIPv4Route2:  false,
				HasIPv4DNS:     false,
			}, nil
		},
	)
	if st != StatusFail {
		t.Fatalf("expected FAIL when routes/DNS missing while Connected, got %s (%s)", st, detail)
	}
	if !strings.Contains(detail, "0.0.0.0/1") || !strings.Contains(detail, "10.64.0.2") {
		t.Fatalf("expected missing route/DNS details, got %q", detail)
	}

	// 3. Connected with all IPv4 routes/DNS intact -> PASS.
	st, _ = EvaluateDataPlaneCheck(
		LiveSessionInfo{Known: true, State: "Connected", Mode: string(config.ModeZeroVpnIpAccelerator), ExpectIPv6: false},
		func(bool) (tun.DataPlaneHealth, error) {
			return tun.DataPlaneHealth{
				AdapterPresent: true,
				AdapterUp:      true,
				HasIPv4Route1:  true,
				HasIPv4Route2:  true,
				HasIPv4DNS:     true,
			}, nil
		},
	)
	if st != StatusPass {
		t.Fatalf("expected PASS when IPv4 routes/DNS intact, got %s", st)
	}

	// 4. Connected dual-stack with missing IPv6 route -> FAIL.
	st, detail = EvaluateDataPlaneCheck(
		LiveSessionInfo{Known: true, State: "Connected", Mode: string(config.ModeSmartHybrid), ExpectIPv6: true},
		func(expectV6 bool) (tun.DataPlaneHealth, error) {
			return tun.DataPlaneHealth{
				AdapterPresent: true,
				AdapterUp:      true,
				HasIPv4Route1:  true,
				HasIPv4Route2:  true,
				HasIPv4DNS:     true,
				ExpectIPv6:     expectV6,
				HasIPv6Route1:  false,
				HasIPv6Route2:  true,
				HasIPv6DNS:     true,
			}, nil
		},
	)
	if st != StatusFail || !strings.Contains(detail, "::/1") {
		t.Fatalf("expected FAIL for missing ::/1 while ExpectIPv6=true, got %s (%s)", st, detail)
	}

	// 5. Inspection error while Connected -> FAIL.
	st, _ = EvaluateDataPlaneCheck(
		LiveSessionInfo{Known: true, State: "Connected"},
		func(bool) (tun.DataPlaneHealth, error) {
			return tun.DataPlaneHealth{}, errors.New("netlink error")
		},
	)
	if st != StatusFail {
		t.Fatalf("expected FAIL on inspection error while Connected, got %s", st)
	}
}

func TestEvaluateTunnelStandbyCheck(t *testing.T) {
	// SmartHybrid in Tunnel Standby -> WARN.
	st, detail := EvaluateTunnelStandbyCheck(LiveSessionInfo{
		Known:         true,
		State:         "Connected",
		Mode:          string(config.ModeSmartHybrid),
		Protocol:      "DPI-Bypass + Encrypted DNS (Tunnel Standby)",
		TunnelStandby: true,
		StandbyReason: "WG UDP timed out",
	})
	if st != StatusWarn || !strings.Contains(detail, "Tunnel Standby") {
		t.Fatalf("expected WARN for SmartHybrid Tunnel Standby, got %s (%s)", st, detail)
	}

	// SmartHybrid upgraded to WireGuardUDP -> PASS.
	st, _ = EvaluateTunnelStandbyCheck(LiveSessionInfo{
		Known:    true,
		State:    "Connected",
		Mode:     string(config.ModeSmartHybrid),
		Protocol: "WireGuardUDP",
	})
	if st != StatusPass {
		t.Fatalf("expected PASS for active WireGuardUDP, got %s", st)
	}

	// Disconnected or ZeroVpnIpAccelerator -> PASS (no false alarms).
	for _, s := range []LiveSessionInfo{
		{Known: true, State: "Disconnected", Mode: string(config.ModeSmartHybrid), TunnelStandby: true},
		{Known: true, State: "Connected", Mode: string(config.ModeZeroVpnIpAccelerator), Protocol: "DPI-Bypass + Encrypted DNS (Residential IP)"},
	} {
		st, _ = EvaluateTunnelStandbyCheck(s)
		if st != StatusPass {
			t.Fatalf("expected PASS for %+v, got %s", s, st)
		}
	}
}
