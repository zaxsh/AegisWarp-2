//go:build windows

package fsm

import (
	"testing"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
)

func TestShouldEnableTUNIPv6Policy(t *testing.T) {
	v4OnlyNIC := tun.PhysicalNICInfo{InterfaceIndex: 3, IPv6IfIndex: 0, HasGlobalIPv6: false}
	linkLocalOnlyNIC := tun.PhysicalNICInfo{InterfaceIndex: 3, IPv6IfIndex: 3, HasGlobalIPv6: false}
	dualStackNIC := tun.PhysicalNICInfo{InterfaceIndex: 3, IPv6IfIndex: 3, HasGlobalIPv6: true}

	// SmartHybrid & ZeroVpnIpAccelerator: ONLY enable TUN IPv6 when physical NIC has real global IPv6!
	for _, mode := range []config.OperatingMode{config.ModeSmartHybrid, config.ModeZeroVpnIpAccelerator} {
		s := config.DefaultSettings()
		s.Mode = mode
		if shouldEnableTUNIPv6(s, v4OnlyNIC, true) {
			t.Fatalf("mode %s MUST NOT enable TUN IPv6 when physical NIC has IPv6 disabled", mode)
		}
		if shouldEnableTUNIPv6(s, linkLocalOnlyNIC, true) {
			t.Fatalf("mode %s MUST NOT enable TUN IPv6 when physical NIC has only link-local IPv6", mode)
		}
		if !shouldEnableTUNIPv6(s, dualStackNIC, false) {
			t.Fatalf("mode %s SHOULD enable TUN IPv6 when physical NIC has global IPv6", mode)
		}
	}

	// FullAnycastPrivacy with BlockIPv6Leaks=true MUST keep TUN IPv4-only (avoiding dropped IPv6 flows!).
	fullBlock := config.DefaultSettings()
	fullBlock.Mode = config.ModeFullAnycastPrivacy
	fullBlock.BlockIPv6Leaks = true
	if shouldEnableTUNIPv6(fullBlock, dualStackNIC, true) {
		t.Fatal("FullAnycastPrivacy with BlockIPv6Leaks=true MUST NOT advertise IPv6 on TUN")
	}

	// FullAnycastPrivacy with BlockIPv6Leaks=false enables TUN IPv6 ONLY when WireGuard has IPv6.
	fullAllow := fullBlock
	fullAllow.BlockIPv6Leaks = false
	if shouldEnableTUNIPv6(fullAllow, v4OnlyNIC, false) {
		t.Fatal("FullAnycastPrivacy without WireGuard IPv6 MUST NOT advertise IPv6 on TUN")
	}
	if !shouldEnableTUNIPv6(fullAllow, v4OnlyNIC, true) {
		t.Fatal("FullAnycastPrivacy with BlockIPv6Leaks=false and WireGuard IPv6 SHOULD enable TUN IPv6")
	}

	if got := effectiveIPv6IfIndex(linkLocalOnlyNIC); got != 0 {
		t.Fatalf("expected effectiveIPv6IfIndex=0 for link-local-only NIC, got %d", got)
	}
	if got := effectiveIPv6IfIndex(dualStackNIC); got != 3 {
		t.Fatalf("expected effectiveIPv6IfIndex=3 for dual-stack NIC, got %d", got)
	}
}

func TestWireGuardHandshakeStallDetectionIgnoresIdleKeepalives(t *testing.T) {
	now := time.Now().UTC()

	// Normal idle 32-byte PersistentKeepalive 60s after handshake MUST NOT trigger false failover.
	if isWireGuardHandshakeStalled(now, now.Add(-60*time.Second), 1000, 1000, 500, 532) {
		t.Fatal("idle 32-byte keepalive within 120s rekey window must not be flagged as handshake stall")
	}

	// Active outbound payload (>= 256B) with zero Rx >25s after handshake SHOULD flag a stall.
	if !isWireGuardHandshakeStalled(now, now.Add(-40*time.Second), 1000, 1000, 500, 900) {
		t.Fatal("active outbound data with zero Rx should be flagged as handshake stall")
	}

	// Outbound keepalive past WireGuard's 150s rekey window with zero Rx SHOULD flag a stall.
	if !isWireGuardHandshakeStalled(now, now.Add(-160*time.Second), 1000, 1000, 500, 532) {
		t.Fatal("outbound traffic past 150s rekey window with zero Rx should be flagged as stall")
	}

	// Any Rx progress clears stall detection.
	if isWireGuardHandshakeStalled(now, now.Add(-200*time.Second), 1000, 1064, 500, 900) {
		t.Fatal("Rx progress must never be flagged as handshake stall")
	}
}
