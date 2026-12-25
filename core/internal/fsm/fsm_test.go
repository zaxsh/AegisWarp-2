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
)

type fakeDriver struct {
	mu               sync.Mutex
	probeFn          func(ctx context.Context, s config.Settings) (ConnectOutcome, error)
	startFn          func(ctx context.Context, s config.Settings, probe ConnectOutcome) (ConnectOutcome, error)
	stopCount        atomic.Int32
	permRemoveCount  atomic.Int32
	rx               atomic.Uint64
	tx               atomic.Uint64
}

func (f *fakeDriver) Probe(ctx context.Context, s config.Settings) (ConnectOutcome, error) {
	if f.probeFn != nil {
		return f.probeFn(ctx, s)
	}
	return ConnectOutcome{Protocol: "WireGuardUDP", Endpoint: "162.159.192.1:2408", MTU: s.MTU}, nil
}

func (f *fakeDriver) StartDataPlane(ctx context.Context, s config.Settings, probe ConnectOutcome) (ConnectOutcome, error) {
	if f.startFn != nil {
		return f.startFn(ctx, s, probe)
	}
	return probe, nil
}

func (f *fakeDriver) StopDataPlane(removePerm bool) error {
	f.stopCount.Add(1)
	if removePerm {
		f.permRemoveCount.Add(1)
	}
	return nil
}

func (f *fakeDriver) ReapplyNetworkGuard(ctx context.Context, s config.Settings) error { return nil }
func (f *fakeDriver) RestoreInternet(ctx context.Context) error {
	f.permRemoveCount.Add(1)
	return nil
}
func (f *fakeDriver) TrafficCounters() (uint64, uint64)      { return f.rx.Load(), f.tx.Load() }
func (f *fakeDriver) NetShieldStats() dns.NetShieldStats     { return dns.NetShieldStats{} }
func (f *fakeDriver) UpdateSettingsLive(s config.Settings)   {}

func waitForState(t *testing.T, actor *Actor, want SessionState, timeout time.Duration) StatusSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snap := actor.Status()
		if snap.State == want {
			return snap
		}
		time.Sleep(15 * time.Millisecond)
	}
	snap := actor.Status()
	t.Fatalf("timed out waiting for state %s (got %s err=%q)", want, snap.State, snap.ErrorMessage)
	return snap
}

func TestFSMFlakyProbeAutoReconnectUnlimitedAndCountdownSnapshot(t *testing.T) {
	var attempts atomic.Int32
	drv := &fakeDriver{
		probeFn: func(ctx context.Context, s config.Settings) (ConnectOutcome, error) {
			// Verify every retry gets a fresh non-cancelled context!
			if ctx.Err() != nil {
				t.Errorf("retry reused cancelled context: %v", ctx.Err())
			}
			n := attempts.Add(1)
			if n <= 2 {
				return ConnectOutcome{}, errors.New("temporary ISP outage")
			}
			return ConnectOutcome{Protocol: "WireGuardUDP", Endpoint: "162.159.192.1:2408", MTU: 1280, RTTMs: 14.2}, nil
		},
	}

	s := config.DefaultSettings()
	s.AutoReconnect.Enabled = true
	s.AutoReconnect.MaxAttempts = 0 // Unlimited!
	s.AutoReconnect.DelaySeconds = 1

	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.0", "test.exe", nil)
	defer actor.Shutdown()

	if err := actor.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Verify Failover snapshot publishes reconnect_attempt >= 1 and non-nil reconnect_next_attempt_utc!
	failSnap := waitForState(t, actor, StateFailover, 2*time.Second)
	if failSnap.ReconnectAttempt < 1 || failSnap.ReconnectNextAttemptUTC == nil {
		t.Fatalf("expected reconnect countdown in snapshot, got %+v", failSnap)
	}

	// Eventually recovers automatically on attempt 3!
	connSnap := waitForState(t, actor, StateConnected, 5*time.Second)
	if connSnap.ReconnectAttempt != 0 || connSnap.ReconnectNextAttemptUTC != nil {
		t.Fatalf("expected reconnect fields cleared on connect, got %+v", connSnap)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
}

func TestFSMManualDisconnectCancelsPendingRetryWithZeroResurrection(t *testing.T) {
	var attempts atomic.Int32
	drv := &fakeDriver{
		probeFn: func(ctx context.Context, s config.Settings) (ConnectOutcome, error) {
			attempts.Add(1)
			return ConnectOutcome{}, errors.New("network down")
		},
	}

	s := config.DefaultSettings()
	s.AutoReconnect.Enabled = true
	s.AutoReconnect.MaxAttempts = 0
	s.AutoReconnect.DelaySeconds = 1

	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.0", "test.exe", nil)
	defer actor.Shutdown()

	_ = actor.Connect()
	waitForState(t, actor, StateFailover, 2*time.Second)

	// Manual disconnect must immediately cancel pending retry timer and set desired=false.
	if err := actor.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	snap := actor.Status()
	if snap.State != StateDisconnected || snap.DesiredConnected || snap.ReconnectNextAttemptUTC != nil {
		t.Fatalf("unexpected state after Disconnect: %+v", snap)
	}

	before := attempts.Load()
	time.Sleep(1500 * time.Millisecond)
	if attempts.Load() != before || actor.Status().State != StateDisconnected {
		t.Fatalf("session resurrected after manual Disconnect! attempts %d -> %d, state=%s",
			before, attempts.Load(), actor.Status().State)
	}
}

func TestFSMModeSwitchGenerationGuardAndPermanentCleanup(t *testing.T) {
	gate := make(chan struct{})
	drv := &fakeDriver{
		probeFn: func(ctx context.Context, s config.Settings) (ConnectOutcome, error) {
			if s.Mode == config.ModeFullAnycastPrivacy {
				// Simulate slow probe that finishes AFTER user switches mode!
				<-gate
				return ConnectOutcome{Protocol: "StaleFullMode"}, nil
			}
			return ConnectOutcome{Protocol: "ZeroVpnMode", MTU: 1280}, nil
		},
	}

	s := config.DefaultSettings()
	s.Mode = config.ModeFullAnycastPrivacy
	s.KillSwitch = config.KillSwitchPermanent
	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.0", "test.exe", nil)
	defer actor.Shutdown()

	_ = actor.Connect()
	time.Sleep(50 * time.Millisecond)

	// Switch away from FullAnycastPrivacy while slow probe is still in-flight!
	if err := actor.SetMode(config.ModeZeroVpnIpAccelerator); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	connSnap := waitForState(t, actor, StateConnected, 2*time.Second)
	if connSnap.Protocol != "ZeroVpnMode" {
		t.Fatalf("expected ZeroVpnMode, got %q", connSnap.Protocol)
	}

	// Unblock stale FullAnycastPrivacy probe callback -> MUST be discarded by generation guard!
	close(gate)
	time.Sleep(100 * time.Millisecond)
	after := actor.Status()
	if after.Protocol != "ZeroVpnMode" || after.Mode != config.ModeZeroVpnIpAccelerator {
		t.Fatalf("stale generation callback corrupted active mode: %+v", after)
	}
	if drv.permRemoveCount.Load() == 0 {
		t.Fatal("expected permanent kill-switch removal when switching away from FullAnycastPrivacy")
	}
}

func TestFSMFirewallApplyFailedForcesDegradedNoSilentFailOpen(t *testing.T) {
	drv := &fakeDriver{
		startFn: func(ctx context.Context, s config.Settings, probe ConnectOutcome) (ConnectOutcome, error) {
			return ConnectOutcome{}, &FirewallApplyError{Cause: errors.New("BFE service stopped")}
		},
	}

	s := config.DefaultSettings()
	s.Mode = config.ModeFullAnycastPrivacy
	s.KillSwitch = config.KillSwitchDynamic
	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.0", "test.exe", nil)
	defer actor.Shutdown()

	_ = actor.Connect()
	snap := waitForState(t, actor, StateDegraded, 2*time.Second)
	if snap.ErrorCode != ErrCodeFirewallApplyFailed {
		t.Fatalf("expected FirewallApplyFailed error code, got %q", snap.ErrorCode)
	}
	if snap.State == StateConnected {
		t.Fatal("CRITICAL: silent fail-open occurred!")
	}
}

func TestStatsTrackerMonotonicRebaseEWMAStaleDecayAnd120Ring(t *testing.T) {
	st := NewStatsTracker()
	t0 := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	st.Record(1000, 500, t0)
	// +1000 bytes in 1s -> inst=1000, EWMA alpha=0.4 -> 400 B/s
	s1 := st.Record(2000, 1500, t0.Add(time.Second))
	if s1.RxBytesPerSec != 400 || s1.TxBytesPerSec != 400 {
		t.Fatalf("expected EWMA 400 B/s, got rx=%v tx=%v", s1.RxBytesPerSec, s1.TxBytesPerSec)
	}

	// Counter reset (rebase on restart) must not underflow!
	sRebase := st.Record(100, 50, t0.Add(2*time.Second))
	if sRebase.RxBytesPerSec != 0 || sRebase.BytesRx != 100 {
		t.Fatalf("expected clean rebase to 0 B/s, got %+v", sRebase)
	}

	// Populate 150 samples and confirm fixed 120-sample ring capacity.
	cur := t0.Add(3 * time.Second)
	for i := 0; i < 150; i++ {
		st.Record(uint64(100+(i+1)*1000), uint64(50+(i+1)*500), cur)
		cur = cur.Add(time.Second)
	}
	sFull := st.Snapshot()
	if len(sFull.Sparkline) != SparklineCapacity {
		t.Fatalf("expected fixed %d sparkline samples, got %d", SparklineCapacity, len(sFull.Sparkline))
	}

	// 5 seconds of zero delta MUST decay rate to exact 0 B/s.
	sStale := st.Record(sFull.BytesRx, sFull.BytesTx, cur.Add(6*time.Second))
	if sStale.RxBytesPerSec != 0 || sStale.TxBytesPerSec != 0 {
		t.Fatalf("expected 5s stale decay to 0 B/s, got rx=%v tx=%v", sStale.RxBytesPerSec, sStale.TxBytesPerSec)
	}
}

func TestLinkQualityTrackerRollingWindowRTTJitterLoss(t *testing.T) {
	tr := NewLinkQualityTracker(5)
	if rtt, jit, loss, ok := tr.Snapshot(); ok || rtt != 0 || jit != 0 || loss != 0 {
		t.Fatalf("expected empty snapshot, got rtt=%v jit=%v loss=%v ok=%v", rtt, jit, loss, ok)
	}

	tr.Record(LinkSample{RTTMs: 10.0, Reachable: true})
	tr.Record(LinkSample{RTTMs: 20.0, Reachable: true})
	tr.Record(LinkSample{Reachable: false})
	tr.Record(LinkSample{RTTMs: 15.0, Reachable: true})
	tr.Record(LinkSample{RTTMs: 15.0, Reachable: true})

	rtt, jit, loss, ok := tr.Snapshot()
	if !ok {
		t.Fatal("expected hasData=true")
	}
	// Reachable RTTs: [10, 20, 15, 15] -> avg = 15.0
	// Consecutive diffs: |20-10|=10, |15-20|=5, |15-15|=0 -> avg = 5.0
	// Loss: 1/5 = 20.0%
	if rtt != 15.0 || jit != 5.0 || loss != 20.0 {
		t.Fatalf("unexpected window snapshot: rtt=%v jit=%v loss=%v", rtt, jit, loss)
	}

	// Push 5 clean samples to roll the failed sample completely out of the 5-sample window.
	for i := 0; i < 5; i++ {
		tr.Record(LinkSample{RTTMs: 12.0, Reachable: true})
	}
	rtt, jit, loss, ok = tr.Snapshot()
	if !ok || rtt != 12.0 || jit != 0.0 || loss != 0.0 {
		t.Fatalf("expected recovered 0%% loss window, got rtt=%v jit=%v loss=%v ok=%v", rtt, jit, loss, ok)
	}

	// Push 5 failed samples -> 100% loss, RTT=0, Jitter=0.
	for i := 0; i < 5; i++ {
		tr.Record(LinkSample{Reachable: false})
	}
	rtt, jit, loss, ok = tr.Snapshot()
	if !ok || rtt != 0.0 || jit != 0.0 || loss != 100.0 {
		t.Fatalf("expected 100%% loss snapshot, got rtt=%v jit=%v loss=%v ok=%v", rtt, jit, loss, ok)
	}
}

type telemetryFakeDriver struct {
	fakeDriver
	probeSampleFn func(ctx context.Context, s config.Settings, active ConnectOutcome) LinkSample
}

func (d *telemetryFakeDriver) ProbeSingleSample(ctx context.Context, s config.Settings, active ConnectOutcome) LinkSample {
	if d.probeSampleFn != nil {
		return d.probeSampleFn(ctx, s, active)
	}
	return LinkSample{RTTMs: 18.0, Reachable: true}
}

func TestActorLiveLinkTelemetryUpdatesAndResetsOnDisconnect(t *testing.T) {
	var seq atomic.Int32
	samples := []LinkSample{
		{RTTMs: 12.0, Reachable: true},
		{RTTMs: 16.0, Reachable: true},
		{Reachable: false},
		{RTTMs: 14.0, Reachable: true},
	}

	drv := &telemetryFakeDriver{
		fakeDriver: fakeDriver{
			probeFn: func(ctx context.Context, s config.Settings) (ConnectOutcome, error) {
				// Simulate initial connect with zero RTT (e.g., transient blip at connect time).
				return ConnectOutcome{
					Protocol:      "DPI-Bypass + Encrypted DNS (Residential IP)",
					MTU:           s.MTU,
					ResidentialIP: "192.168.1.10",
					InterfaceName: "Wi-Fi",
				}, nil
			},
		},
		probeSampleFn: func(ctx context.Context, s config.Settings, active ConnectOutcome) LinkSample {
			i := int(seq.Add(1) - 1)
			if i >= len(samples) {
				return LinkSample{RTTMs: 14.0, Reachable: true}
			}
			return samples[i]
		},
	}

	s := config.DefaultSettings()
	s.Mode = config.ModeZeroVpnIpAccelerator
	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.0", "test.exe", nil)
	actor.SetTelemetryInterval(25 * time.Millisecond)
	defer actor.Shutdown()

	if err := actor.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForState(t, actor, StateConnected, 2*time.Second)

	// Wait until at least 4 live samples have been ingested and reflected in Status().
	deadline := time.Now().Add(2 * time.Second)
	var live StatusSnapshot
	for time.Now().Before(deadline) {
		live = actor.Status()
		if live.RTTMs > 0 && live.JitterMs > 0 && live.PacketLossPct > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if live.RTTMs <= 0 || live.JitterMs <= 0 || live.PacketLossPct <= 0 {
		t.Fatalf("expected live telemetry to populate RTT/Jitter/Loss, got %+v", live)
	}

	// Disconnect must stop live telemetry and clear all metrics back to 0.
	if err := actor.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	countAfterDisc := seq.Load()
	time.Sleep(120 * time.Millisecond)
	disc := actor.Status()
	if disc.RTTMs != 0 || disc.JitterMs != 0 || disc.PacketLossPct != 0 {
		t.Fatalf("expected telemetry cleared after disconnect, got rtt=%v jit=%v loss=%v", disc.RTTMs, disc.JitterMs, disc.PacketLossPct)
	}
	if seq.Load() > countAfterDisc+1 {
		t.Fatalf("telemetry loop kept polling after disconnect: %d -> %d", countAfterDisc, seq.Load())
	}
}

type resilientFakeDriver struct {
	telemetryFakeDriver
	powerResumeCalls atomic.Int32
	healTrigger      atomic.Bool
}

func (d *resilientFakeDriver) HandlePowerResume(ctx context.Context, s config.Settings) error {
	d.powerResumeCalls.Add(1)
	return nil
}

func (d *resilientFakeDriver) CheckAndHealTunnel(ctx context.Context, s config.Settings) EndpointFailoverResult {
	if d.healTrigger.Swap(false) {
		return EndpointFailoverResult{
			Switched:          true,
			Endpoint:          "188.114.96.1:500",
			SecondaryEndpoint: "162.159.192.1:2408",
			Protocol:          "WireGuardUDP",
		}
	}
	return EndpointFailoverResult{}
}

func TestFSMNetworkWakeFromFailoverPowerResumeAndWatchdogFailover(t *testing.T) {
	var probeAttempts atomic.Int32
	drv := &resilientFakeDriver{
		telemetryFakeDriver: telemetryFakeDriver{
			fakeDriver: fakeDriver{
				probeFn: func(ctx context.Context, s config.Settings) (ConnectOutcome, error) {
					if probeAttempts.Add(1) == 1 {
						return ConnectOutcome{}, errors.New("offline before Wi-Fi joins")
					}
					return ConnectOutcome{
						Protocol:          "WireGuardUDP",
						Endpoint:          "162.159.192.1:2408",
						SecondaryEndpoint: "188.114.96.1:500",
						MTU:               s.MTU,
						RTTMs:             15.0,
					}, nil
				},
			},
		},
	}

	s := config.DefaultSettings()
	s.AutoReconnect.Enabled = true
	s.AutoReconnect.DelaySeconds = 15 // Long cap; network wake MUST beat this immediately!
	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.0", "test.exe", nil)
	actor.SetTelemetryInterval(25 * time.Millisecond)
	defer actor.Shutdown()

	_ = actor.Connect()
	failSnap := waitForState(t, actor, StateFailover, 2*time.Second)

	// Verify exponential backoff scheduled first retry in <= 2.5s (not 15s!).
	if failSnap.ReconnectNextAttemptUTC == nil {
		t.Fatal("expected ReconnectNextAttemptUTC populated")
	}
	if until := time.Until(*failSnap.ReconnectNextAttemptUTC); until > 3*time.Second {
		t.Fatalf("expected exponential backoff ~2s for attempt #1, got %v", until)
	}

	// Network change while in Failover MUST wake and reconnect immediately (<1s)!
	startWake := time.Now()
	if err := actor.ReapplyNetworkGuard(); err != nil {
		t.Fatalf("ReapplyNetworkGuard: %v", err)
	}
	connSnap := waitForState(t, actor, StateConnected, 1500*time.Millisecond)
	if time.Since(startWake) > 1200*time.Millisecond {
		t.Fatalf("ReapplyNetworkGuard did not wake Failover immediately (took %v)", time.Since(startWake))
	}
	if connSnap.Endpoint != "162.159.192.1:2408" {
		t.Fatalf("unexpected initial endpoint: %s", connSnap.Endpoint)
	}

	// Power resume while Connected MUST invoke PowerResumeHandler!
	if err := actor.HandlePowerResume(); err != nil {
		t.Fatalf("HandlePowerResume: %v", err)
	}
	if drv.powerResumeCalls.Load() != 1 {
		t.Fatalf("expected 1 HandlePowerResume call, got %d", drv.powerResumeCalls.Load())
	}

	// Watchdog TunnelHealthHealer failover MUST update live StatusSnapshot Endpoint!
	drv.healTrigger.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if actor.Status().Endpoint == "188.114.96.1:500" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := actor.Status().Endpoint; got != "188.114.96.1:500" {
		t.Fatalf("expected watchdog failover endpoint 188.114.96.1:500 in snapshot, got %q", got)
	}
}

type dpMockDriver struct {
	fakeDriver
	healthy     atomic.Bool
	repairCount atomic.Int32
	repairErr   atomic.Value // error
	checkCount  atomic.Int32
}

func (d *dpMockDriver) CheckDataPlaneIntegrity(ctx context.Context, s config.Settings) DataPlaneIntegrityResult {
	d.checkCount.Add(1)
	if d.healthy.Load() {
		return DataPlaneIntegrityResult{Healthy: true}
	}
	return DataPlaneIntegrityResult{Healthy: false, Issue: "route 0.0.0.0/1, DNS 10.64.0.2"}
}

func (d *dpMockDriver) RepairDataPlane(ctx context.Context, s config.Settings) error {
	d.repairCount.Add(1)
	if v := d.repairErr.Load(); v != nil {
		if err, ok := v.(error); ok && err != nil {
			return err
		}
	}
	d.healthy.Store(true)
	return nil
}

func TestFSMDataPlaneSelfHealDebounceAndRecoveryRequiredOnPersistentLoss(t *testing.T) {
	drv := &dpMockDriver{}
	drv.healthy.Store(true)

	s := config.DefaultSettings()
	s.Mode = config.ModeSmartHybrid
	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.1", "test.exe", nil)
	actor.SetTelemetryInterval(20 * time.Millisecond)
	actor.SetDataPlaneHealPolicy(2, 3, 25*time.Millisecond, 60*time.Millisecond)
	defer actor.Shutdown()

	// Must NOT check data plane while Disconnected.
	time.Sleep(60 * time.Millisecond)
	if drv.checkCount.Load() != 0 || drv.repairCount.Load() != 0 {
		t.Fatalf("must not probe/repair while Disconnected: checks=%d repairs=%d", drv.checkCount.Load(), drv.repairCount.Load())
	}

	_ = actor.Connect()
	waitForState(t, actor, StateConnected, 2*time.Second)

	// Single unhealthy event must NOT trigger repair (debounce threshold = 2).
	curGen := actor.Status().Generation
	actor.cmdCh <- evDataPlaneCheck{gen: curGen, res: DataPlaneIntegrityResult{Healthy: false, Issue: "route 0.0.0.0/1"}}
	time.Sleep(30 * time.Millisecond)
	if drv.repairCount.Load() != 0 {
		t.Fatalf("expected debounce to hold off repair after 1 miss, got %d", drv.repairCount.Load())
	}

	// Stale generation check MUST be ignored completely.
	actor.cmdCh <- evDataPlaneCheck{gen: curGen - 1, res: DataPlaneIntegrityResult{Healthy: false, Issue: "stale"}}
	time.Sleep(30 * time.Millisecond)
	if drv.repairCount.Load() != 0 {
		t.Fatalf("stale generation triggered repair!")
	}

	// 2nd consecutive failure -> triggers self-heal and recovers!
	drv.healthy.Store(false)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if drv.repairCount.Load() >= 1 && drv.healthy.Load() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if drv.repairCount.Load() != 1 || actor.Status().State != StateConnected {
		t.Fatalf("expected self-heal repair #1 and remain Connected, got repairs=%d state=%s", drv.repairCount.Load(), actor.Status().State)
	}

	// Persistent loss (repair never makes data plane healthy) -> bounded backoff -> RecoveryRequired!
	drv.repairErr.Store(errors.New("adapter missing"))
	drv.healthy.Store(false)
	recSnap := waitForState(t, actor, StateRecoveryRequired, 3*time.Second)
	if recSnap.ErrorCode != ErrCodeDataPlaneLost {
		t.Fatalf("expected ErrCodeDataPlaneLost, got %q", recSnap.ErrorCode)
	}
	if recSnap.State == StateConnected {
		t.Fatal("CRITICAL: fake Connected state after persistent data-plane loss!")
	}
}

type standbyMockDriver struct {
	fakeDriver
	mu               sync.Mutex
	upgradeCalls     int
	skipStealthFlags []bool
	upgradeFn        func(ctx context.Context, s config.Settings, skipStealth bool) EngineBUpgradeResult
	netGuardCalls    atomic.Int32
}

func (d *standbyMockDriver) ReapplyNetworkGuard(ctx context.Context, s config.Settings) error {
	d.netGuardCalls.Add(1)
	return nil
}

func (d *standbyMockDriver) TryUpgradeEngineB(ctx context.Context, s config.Settings, skipStealth bool) EngineBUpgradeResult {
	d.mu.Lock()
	d.upgradeCalls++
	d.skipStealthFlags = append(d.skipStealthFlags, skipStealth)
	fn := d.upgradeFn
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, s, skipStealth)
	}
	return EngineBUpgradeResult{}
}

func TestFSMSmartHybridTunnelStandbyUpgradesNonDisruptivelyAndHandlesStealthCooldown(t *testing.T) {
	logger := logging.NewRingLogger(100)
	var attempt atomic.Int32
	drv := &standbyMockDriver{
		fakeDriver: fakeDriver{
			startFn: func(ctx context.Context, s config.Settings, probe ConnectOutcome) (ConnectOutcome, error) {
				if s.Mode == config.ModeSmartHybrid {
					return ConnectOutcome{
						Protocol:               "DPI-Bypass + Encrypted DNS (Tunnel Standby)",
						MTU:                    1500,
						TunnelStandby:          true,
						StandbyReason:          "WG timeout; stealth incompatible",
						StandbyStealthIncompat: true,
					}, nil
				}
				return probe, nil
			},
		},
		upgradeFn: func(ctx context.Context, s config.Settings, skipStealth bool) EngineBUpgradeResult {
			n := attempt.Add(1)
			if n == 1 {
				return EngineBUpgradeResult{Err: errors.New("i/o timeout"), StealthIncompatible: true}
			}
			return EngineBUpgradeResult{
				Upgraded: true,
				Outcome: ConnectOutcome{
					Protocol:          "WireGuardUDP",
					Endpoint:          "162.159.192.8:500",
					SecondaryEndpoint: "188.114.96.1:4500",
					AnycastIP:         "172.16.0.2",
					MTU:               1280,
					RTTMs:             16.4,
				},
			}
		},
	}

	s := config.DefaultSettings()
	s.Mode = config.ModeSmartHybrid
	actor := NewActor(s, drv, logger, "2.0.1", "test.exe", nil)
	actor.SetStandbyRetryPolicy(30*time.Millisecond, 120*time.Millisecond, 5*time.Minute)
	defer actor.Shutdown()

	_ = actor.Connect()
	standbySnap := waitForState(t, actor, StateConnected, 2*time.Second)
	if !standbySnap.TunnelStandby {
		t.Fatalf("expected TunnelStandby=true initially, got %+v", standbySnap)
	}

	// Wait until background Engine B upgrade succeeds non-disruptively!
	deadline := time.Now().Add(2 * time.Second)
	var upgraded StatusSnapshot
	for time.Now().Before(deadline) {
		upgraded = actor.Status()
		if !upgraded.TunnelStandby && upgraded.Protocol == "WireGuardUDP" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if upgraded.TunnelStandby || upgraded.Protocol != "WireGuardUDP" || upgraded.Endpoint != "162.159.192.8:500" || upgraded.AnycastIP != "172.16.0.2" {
		t.Fatalf("expected non-disruptive upgrade to WireGuardUDP, got %+v", upgraded)
	}
	if drv.stopCount.Load() != 0 {
		t.Fatalf("Tunnel Standby upgrade must be non-disruptive (StopDataPlane calls=%d, want 0)", drv.stopCount.Load())
	}

	drv.mu.Lock()
	skipFlags := append([]bool(nil), drv.skipStealthFlags...)
	drv.mu.Unlock()
	if len(skipFlags) < 2 || !skipFlags[0] || !skipFlags[1] {
		t.Fatalf("expected skipStealth=true during stealth incompatibility cooldown, got %v", skipFlags)
	}

	// Verify warn-once: incompatible stealth relay warning logged only once.
	warnCount := 0
	for _, entry := range logger.Snapshot(200) {
		if entry.Level == logging.LevelWarn && entry.Component == "tunnel" {
			warnCount++
		}
	}
	if warnCount != 1 {
		t.Fatalf("expected warn-once for incompatible stealth relay, got %d warnings", warnCount)
	}
}

func TestFSMSmartHybridStandbyCancelsOnDisconnectAndZeroVPN(t *testing.T) {
	drv := &standbyMockDriver{
		fakeDriver: fakeDriver{
			startFn: func(ctx context.Context, s config.Settings, probe ConnectOutcome) (ConnectOutcome, error) {
				if s.Mode == config.ModeSmartHybrid {
					return ConnectOutcome{
						Protocol:      "DPI-Bypass + Encrypted DNS (Tunnel Standby)",
						TunnelStandby: true,
						StandbyReason: "temporary timeout",
					}, nil
				}
				return ConnectOutcome{Protocol: "DPI-Bypass + Encrypted DNS (Residential IP)"}, nil
			},
		},
		upgradeFn: func(ctx context.Context, s config.Settings, skipStealth bool) EngineBUpgradeResult {
			return EngineBUpgradeResult{
				Upgraded: true,
				Outcome:  ConnectOutcome{Protocol: "WireGuardUDP", Endpoint: "162.159.192.8:500"},
			}
		},
	}

	s := config.DefaultSettings()
	s.Mode = config.ModeSmartHybrid
	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.1", "test.exe", nil)
	actor.SetStandbyRetryPolicy(250*time.Millisecond, 500*time.Millisecond, 5*time.Minute)
	defer actor.Shutdown()

	// 1. Switch to ZeroVpnIpAccelerator before timer fires -> Engine B upgrade MUST never run!
	_ = actor.Connect()
	waitForState(t, actor, StateConnected, 2*time.Second)
	oldGen := actor.Status().Generation
	_ = actor.SetMode(config.ModeZeroVpnIpAccelerator)
	waitForState(t, actor, StateConnected, 2*time.Second)
	// Inject stale callback from old generation -> MUST be ignored!
	actor.cmdCh <- evStandbyUpgradeResult{
		gen: oldGen,
		res: EngineBUpgradeResult{Upgraded: true, Outcome: ConnectOutcome{Protocol: "StaleWG"}},
	}
	time.Sleep(400 * time.Millisecond)
	drv.mu.Lock()
	calls := drv.upgradeCalls
	drv.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected 0 Engine B upgrade calls in ZeroVpnIpAccelerator, got %d", calls)
	}
	if actor.Status().Protocol == "StaleWG" {
		t.Fatal("stale standby callback corrupted ZeroVpnIpAccelerator state!")
	}

	// 2. Back to SmartHybrid standby, then Disconnect -> pending retry MUST cancel immediately!
	_ = actor.SetMode(config.ModeSmartHybrid)
	waitForState(t, actor, StateConnected, 2*time.Second)
	_ = actor.Disconnect()
	time.Sleep(400 * time.Millisecond)
	drv.mu.Lock()
	calls = drv.upgradeCalls
	drv.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected 0 Engine B upgrade calls after Disconnect, got %d", calls)
	}
}

func TestFSMFullAnycastPrivacyNeverEntersStandbyOnEngineBFailure(t *testing.T) {
	drv := &standbyMockDriver{
		fakeDriver: fakeDriver{
			startFn: func(ctx context.Context, s config.Settings, probe ConnectOutcome) (ConnectOutcome, error) {
				// FullAnycastPrivacy fails closed!
				return ConnectOutcome{}, errors.New("all tunnel transports failed")
			},
		},
	}
	s := config.DefaultSettings()
	s.Mode = config.ModeFullAnycastPrivacy
	s.AutoReconnect.Enabled = false
	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.1", "test.exe", nil)
	defer actor.Shutdown()

	_ = actor.Connect()
	snap := waitForState(t, actor, StateDegraded, 2*time.Second)
	if snap.TunnelStandby || snap.State == StateConnected {
		t.Fatalf("FullAnycastPrivacy MUST fail closed, never standby/connected: %+v", snap)
	}
}

func TestFSMStandbyWakesEarlyOnNetworkChange(t *testing.T) {
	drv := &standbyMockDriver{
		fakeDriver: fakeDriver{
			startFn: func(ctx context.Context, s config.Settings, probe ConnectOutcome) (ConnectOutcome, error) {
				return ConnectOutcome{Protocol: "DPI-Bypass + Encrypted DNS (Tunnel Standby)", TunnelStandby: true}, nil
			},
		},
		upgradeFn: func(ctx context.Context, s config.Settings, skipStealth bool) EngineBUpgradeResult {
			return EngineBUpgradeResult{
				Upgraded: true,
				Outcome:  ConnectOutcome{Protocol: "WireGuardUDP", Endpoint: "162.159.192.8:500"},
			}
		},
	}

	s := config.DefaultSettings()
	s.Mode = config.ModeSmartHybrid
	actor := NewActor(s, drv, logging.NewRingLogger(100), "2.0.1", "test.exe", nil)
	actor.SetStandbyRetryPolicy(30*time.Second, 60*time.Second, 5*time.Minute)
	defer actor.Shutdown()

	_ = actor.Connect()
	waitForState(t, actor, StateConnected, 2*time.Second)

	start := time.Now()
	if err := actor.ReapplyNetworkGuard(); err != nil {
		t.Fatalf("ReapplyNetworkGuard: %v", err)
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !actor.Status().TunnelStandby && actor.Status().Protocol == "WireGuardUDP" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if time.Since(start) > 1500*time.Millisecond || actor.Status().TunnelStandby {
		t.Fatalf("expected network change to wake Tunnel Standby immediately, took %v standby=%v", time.Since(start), actor.Status().TunnelStandby)
	}
}
