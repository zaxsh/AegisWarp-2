package fsm

import (
	"context"
	"math"
	"sync"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
)

const DefaultLinkQualityWindow = 10

// LinkSample represents one live link-quality measurement (RTT in ms or dropped probe).
type LinkSample struct {
	RTTMs     float64
	Reachable bool
}

// LinkTelemetryProber is an optional interface implemented by live DataPlaneDrivers
// to collect periodic single-probe RTT, jitter, and packet-loss samples while connected.
type LinkTelemetryProber interface {
	ProbeSingleSample(ctx context.Context, settings config.Settings, active ConnectOutcome) LinkSample
}

// EndpointFailoverResult describes a live sub-second WireGuard endpoint failover.
type EndpointFailoverResult struct {
	Switched          bool
	Endpoint          string
	SecondaryEndpoint string
	Protocol          string
}

// TunnelHealthHealer is an optional interface implemented by live DataPlaneDrivers
// to monitor live WireGuard handshake & probe health and fail over to the secondary endpoint.
type TunnelHealthHealer interface {
	CheckAndHealTunnel(ctx context.Context, settings config.Settings) EndpointFailoverResult
}

// PowerResumeHandler is an optional interface implemented by live DataPlaneDrivers
// to immediately re-bind sockets and clear stale connection pools after Windows S3/Modern Standby resume.
type PowerResumeHandler interface {
	HandlePowerResume(ctx context.Context, settings config.Settings) error
}

// DataPlaneIntegrityResult reports whether the active TUN adapter, split default routes,
// and virtual DNS server are intact in the OS network stack.
type DataPlaneIntegrityResult struct {
	Healthy bool
	Issue   string
}

// DataPlaneIntegrityChecker is an optional interface implemented by live DataPlaneDrivers
// so the Actor FSM detects silent route/DNS removal (e.g. external recovery tool or NIC reset)
// and triggers bounded self-healing instead of reporting a fake Connected state.
type DataPlaneIntegrityChecker interface {
	CheckDataPlaneIntegrity(ctx context.Context, settings config.Settings) DataPlaneIntegrityResult
	RepairDataPlane(ctx context.Context, settings config.Settings) error
}

// EngineBUpgradeResult reports the outcome of a non-disruptive background Engine B retry
// while SmartHybrid is operating in Tunnel Standby.
type EngineBUpgradeResult struct {
	Upgraded            bool
	Outcome             ConnectOutcome
	Err                 error
	StealthIncompatible bool
}

// StandbyUpgrader is an optional interface implemented by live DataPlaneDrivers
// to upgrade SmartHybrid from Tunnel Standby to WireGuardUDP/ObfuscatedUDP/StealthRelay
// without interrupting active Direct, DPI-Bypass, or Encrypted DNS traffic.
type StandbyUpgrader interface {
	TryUpgradeEngineB(ctx context.Context, settings config.Settings, skipStealth bool) EngineBUpgradeResult
}

// LinkQualityTracker computes rolling-window RTT, mean consecutive jitter, and packet loss
// across the most recent N probe samples.
type LinkQualityTracker struct {
	mu    sync.Mutex
	cap   int
	ring  []LinkSample
	head  int
	count int
}

func NewLinkQualityTracker(capacity int) *LinkQualityTracker {
	if capacity <= 0 {
		capacity = DefaultLinkQualityWindow
	}
	return &LinkQualityTracker{
		cap:  capacity,
		ring: make([]LinkSample, capacity),
	}
}

func (t *LinkQualityTracker) Record(sample LinkSample) {
	t.mu.Lock()
	if t.count < t.cap {
		idx := (t.head + t.count) % t.cap
		t.ring[idx] = sample
		t.count++
	} else {
		t.ring[t.head] = sample
		t.head = (t.head + 1) % t.cap
	}
	t.mu.Unlock()
}

func (t *LinkQualityTracker) Reset() {
	t.mu.Lock()
	t.head = 0
	t.count = 0
	t.mu.Unlock()
}

// Snapshot returns rolling average RTT (ms), consecutive-difference jitter (ms),
// packet loss (0..100%), and whether at least one sample has been recorded.
func (t *LinkQualityTracker) Snapshot() (rttMs, jitterMs, packetLossPct float64, hasData bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.count == 0 {
		return 0, 0, 0, false
	}

	rtts := make([]float64, 0, t.count)
	for i := 0; i < t.count; i++ {
		s := t.ring[(t.head+i)%t.cap]
		if s.Reachable && s.RTTMs > 0 {
			rtts = append(rtts, s.RTTMs)
		}
	}

	loss := float64(t.count-len(rtts)) / float64(t.count) * 100.0
	loss = math.Round(loss*10) / 10

	if len(rtts) == 0 {
		return 0, 0, loss, true
	}

	var sum float64
	for _, v := range rtts {
		sum += v
	}
	avg := sum / float64(len(rtts))

	var jitter float64
	if len(rtts) > 1 {
		var diffSum float64
		for i := 1; i < len(rtts); i++ {
			diffSum += math.Abs(rtts[i] - rtts[i-1])
		}
		jitter = diffSum / float64(len(rtts)-1)
	}

	return math.Round(avg*100) / 100, math.Round(jitter*100) / 100, loss, true
}
