//go:build windows

package fsm

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"github.com/aegiswarp/aegiswarp-2/core/internal/router"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
	"github.com/aegiswarp/aegiswarp-2/core/internal/wfp"
)

type fakeWFPController struct {
	mu          sync.Mutex
	applyCalls  int
	lastSpec    wfp.PolicySpec
	removeCalls int
}

func (f *fakeWFPController) CheckBFE() (uint32, error) { return 4, nil }
func (f *fakeWFPController) ApplyPolicy(spec wfp.PolicySpec) (wfp.ApplyResult, error) {
	f.mu.Lock()
	f.applyCalls++
	f.lastSpec = spec
	f.mu.Unlock()
	return wfp.ApplyResult{}, nil
}
func (f *fakeWFPController) RemovePermanentFilters() error { return nil }
func (f *fakeWFPController) RemoveAllObjects() error {
	f.mu.Lock()
	f.removeCalls++
	f.mu.Unlock()
	return nil
}
func (f *fakeWFPController) GetStatus() (wfp.Status, error) { return wfp.Status{}, nil }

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

func TestStartDataPlaneSerializesConcurrentWintunOpenAndHonorsCancel(t *testing.T) {
	logger := logging.NewRingLogger(100)
	s := config.DefaultSettings()
	s.Mode = config.ModeZeroVpnIpAccelerator
	s.ContentShield.Enabled = false

	nsTrie := dns.NewNetShield(s.NetShield)
	dnsSrv := dns.NewServer(s.DNS, nsTrie, dns.NewUpstreamResolver(s.DNS, nil), nil, logger)
	rc, err := router.OpenRouteCache(":memory:")
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	defer rc.Close()
	sr := router.NewSmartRouter(s, dnsSrv, rc, nil, nil, logger)
	drv := NewLiveRuntimeDriver(t.TempDir(), false, logger, dnsSrv, sr, nil)

	var inFlight atomic.Int32
	var maxConcurrent atomic.Int32
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var callNum atomic.Int32

	drv.openWintunFn = func(ctx context.Context, mtu int, journalPath string, enableIPv6 bool) (*tun.WintunDevice, error) {
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		n := callNum.Add(1)
		if n == 1 {
			close(firstEntered)
			<-releaseFirst
			return nil, errors.New("simulated 15s wintun timeout")
		}
		return nil, errors.New("simulated second attempt stop")
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = drv.StartDataPlane(ctx1, s, ConnectOutcome{})
	}()

	<-firstEntered
	// Simulate user switching modes while attempt 1 is blocked inside wintun.CreateAdapter.
	cancel1()
	go func() {
		defer wg.Done()
		_, _ = drv.StartDataPlane(context.Background(), s, ConnectOutcome{})
	}()

	// Give attempt 2 time to hit StartDataPlane — it MUST wait behind startMu rather than racing Wintun!
	time.Sleep(40 * time.Millisecond)
	if got := maxConcurrent.Load(); got != 1 {
		close(releaseFirst)
		t.Fatalf("concurrent Wintun open race detected: maxConcurrent=%d (want 1)", got)
	}
	close(releaseFirst)
	wg.Wait()

	if got := maxConcurrent.Load(); got != 1 {
		t.Fatalf("expected strictly serialized StartDataPlane Wintun open, got maxConcurrent=%d", got)
	}
	if got := callNum.Load(); got != 2 {
		t.Fatalf("expected both serialized attempts to run in order, got %d", got)
	}
}

func TestStopDataPlaneSerializesWithStartDataPlane(t *testing.T) {
	logger := logging.NewRingLogger(100)
	s := config.DefaultSettings()
	s.Mode = config.ModeZeroVpnIpAccelerator
	s.ContentShield.Enabled = false

	nsTrie := dns.NewNetShield(s.NetShield)
	dnsSrv := dns.NewServer(s.DNS, nsTrie, dns.NewUpstreamResolver(s.DNS, nil), nil, logger)
	rc, err := router.OpenRouteCache(":memory:")
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	defer rc.Close()
	sr := router.NewSmartRouter(s, dnsSrv, rc, nil, nil, logger)
	fakeWFP := &fakeWFPController{}
	drv := NewLiveRuntimeDriver(t.TempDir(), false, logger, dnsSrv, sr, fakeWFP)

	entered := make(chan struct{})
	release := make(chan struct{})
	drv.openWintunFn = func(ctx context.Context, mtu int, journalPath string, enableIPv6 bool) (*tun.WintunDevice, error) {
		close(entered)
		<-release
		return nil, errors.New("simulated abort")
	}

	startDone := make(chan struct{})
	go func() {
		defer close(startDone)
		_, _ = drv.StartDataPlane(context.Background(), s, ConnectOutcome{})
	}()

	<-entered
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		_ = drv.StopDataPlane(false)
	}()

	// StopDataPlane MUST block on startMu until StartDataPlane finishes.
	select {
	case <-stopDone:
		close(release)
		<-startDone
		t.Fatal("StopDataPlane returned while StartDataPlane still held startMu")
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	<-startDone
	<-stopDone

	fakeWFP.mu.Lock()
	calls := fakeWFP.applyCalls
	last := fakeWFP.lastSpec
	fakeWFP.mu.Unlock()
	if calls != 1 || last.KillSwitchMode != config.KillSwitchOff || !last.PreservePermanent {
		t.Fatalf("expected single CloseDynamic WFP call after StartDataPlane released startMu, got calls=%d spec=%+v", calls, last)
	}
}
