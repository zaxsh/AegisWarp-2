package fsm

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
)

// SessionState enumerates all valid FSM lifecycle states.
type SessionState string

const (
	StateDisconnected     SessionState = "Disconnected"
	StateProbing          SessionState = "Probing"
	StateConnecting       SessionState = "Connecting"
	StateConnected        SessionState = "Connected"
	StateDegraded         SessionState = "Degraded"
	StateFailover         SessionState = "Failover"
	StateDisconnecting    SessionState = "Disconnecting"
	StateRecoveryRequired SessionState = "RecoveryRequired"
)

// Structured error codes surfaced to UI and CLI.
const (
	ErrCodeNone                = ""
	ErrCodeFirewallApplyFailed = "FirewallApplyFailed"
	ErrCodeProbeFailed         = "ProbeFailed"
	ErrCodeConnectFailed       = "ConnectFailed"
	ErrCodeElevationRequired   = "ElevationRequired"
	ErrCodeDataPlaneLost       = "DataPlaneLost"
)

// FirewallApplyError marks a mandatory WFP kill-switch failure so the FSM fails closed -> Degraded.
type FirewallApplyError struct {
	Cause error
}

func (e *FirewallApplyError) Error() string {
	return fmt.Sprintf("FirewallApplyFailed: %v", e.Cause)
}

func (e *FirewallApplyError) Unwrap() error { return e.Cause }

// ConnectOutcome carries live telemetry returned by the data plane upon establishing a session.
type ConnectOutcome struct {
	Protocol          string
	Endpoint          string
	SecondaryEndpoint string
	MTU               int
	ResidentialIP     string
	AnycastIP         string
	InterfaceName     string
	RTTMs             float64
	JitterMs          float64
	PacketLossPct     float64
	InitialSamples    []LinkSample
	KillSwitchActive          bool
	PermanentKSActive         bool
	TunnelStandby             bool
	StandbyReason             string
	StandbyStealthIncompat    bool
}

// DataPlaneDriver decouples the Actor FSM from Windows kernel/network drivers for deterministic testing.
type DataPlaneDriver interface {
	Probe(ctx context.Context, settings config.Settings) (ConnectOutcome, error)
	StartDataPlane(ctx context.Context, settings config.Settings, probe ConnectOutcome) (ConnectOutcome, error)
	StopDataPlane(removePermanentKS bool) error
	ReapplyNetworkGuard(ctx context.Context, settings config.Settings) error
	RestoreInternet(ctx context.Context) error
	TrafficCounters() (bytesRx, bytesTx uint64)
	NetShieldStats() dns.NetShieldStats
	UpdateSettingsLive(settings config.Settings)
}

// StatusSnapshot is the immutable JSON snapshot broadcast over /v1/status and /v1/events (SSE).
type StatusSnapshot struct {
	ServiceVersion          string              `json:"service_version"`
	ServicePath             string              `json:"service_path"`
	State                   SessionState        `json:"state"`
	Generation              uint64              `json:"generation"`
	Mode                    config.OperatingMode `json:"mode"`
	DesiredConnected        bool                `json:"desired_connected"`
	Protocol                string              `json:"protocol"`
	Endpoint                string              `json:"endpoint"`
	SecondaryEndpoint       string              `json:"secondary_endpoint,omitempty"`
	MTU                     int                 `json:"mtu"`
	ResidentialIP           string              `json:"residential_ip"`
	AnycastIP               string              `json:"anycast_ip"`
	InterfaceName           string              `json:"interface_name"`
	RTTMs                   float64             `json:"rtt_ms"`
	JitterMs                float64             `json:"jitter_ms"`
	PacketLossPct           float64             `json:"packet_loss_pct"`
	KillSwitchMode          config.KillSwitchMode `json:"kill_switch_mode"`
	KillSwitchActive        bool                `json:"kill_switch_active"`
	TunnelStandby           bool                `json:"tunnel_standby,omitempty"`
	StandbyReason           string              `json:"standby_reason,omitempty"`
	StandbyRetryCount       int                 `json:"standby_retry_count,omitempty"`
	ReconnectAttempt        int                 `json:"reconnect_attempt"`
	ReconnectMaxAttempts    int                 `json:"reconnect_max_attempts"`
	ReconnectNextAttemptUTC *time.Time          `json:"reconnect_next_attempt_utc,omitempty"`
	ErrorCode               string              `json:"error_code,omitempty"`
	ErrorMessage            string              `json:"error_message,omitempty"`
	ConnectedSinceUTC       *time.Time          `json:"connected_since_utc,omitempty"`
	Traffic                 TrafficSnapshot     `json:"traffic"`
	NetShield               dns.NetShieldStats  `json:"netshield"`
	TimestampUTC            time.Time           `json:"timestamp_utc"`
}

type actorCommand interface {
	isActorCommand()
}

type cmdConnect struct{ reply chan error }
type cmdDisconnect struct{ reply chan error }
type cmdSetMode struct {
	mode  config.OperatingMode
	reply chan error
}
type cmdApplySettings struct {
	settings config.Settings
	reply    chan error
}
type cmdReapplyNetGuard struct{ reply chan error }
type cmdPowerResume struct{ reply chan error }
type cmdRestoreInternet struct{ reply chan error }
type cmdQueryStatus struct{ reply chan StatusSnapshot }
type cmdStopActor struct{ reply chan struct{} }

type evConnectFinished struct {
	gen     uint64
	outcome ConnectOutcome
	err     error
}

type evRetryFire struct {
	gen uint64
}

type evLinkSample struct {
	gen    uint64
	sample LinkSample
}

type evEndpointFailover struct {
	gen uint64
	res EndpointFailoverResult
}

type evDataPlaneCheck struct {
	gen uint64
	res DataPlaneIntegrityResult
}

type evDataPlaneRepairDone struct {
	gen uint64
	err error
}

type evStandbyRetryFire struct {
	gen uint64
}

type evStandbyUpgradeResult struct {
	gen uint64
	res EngineBUpgradeResult
}

func (cmdConnect) isActorCommand()             {}
func (cmdDisconnect) isActorCommand()          {}
func (cmdSetMode) isActorCommand()             {}
func (cmdApplySettings) isActorCommand()       {}
func (cmdReapplyNetGuard) isActorCommand()     {}
func (cmdPowerResume) isActorCommand()         {}
func (cmdRestoreInternet) isActorCommand()     {}
func (cmdQueryStatus) isActorCommand()         {}
func (cmdStopActor) isActorCommand()           {}
func (evConnectFinished) isActorCommand()      {}
func (evRetryFire) isActorCommand()            {}
func (evLinkSample) isActorCommand()           {}
func (evEndpointFailover) isActorCommand()     {}
func (evDataPlaneCheck) isActorCommand()       {}
func (evDataPlaneRepairDone) isActorCommand()  {}
func (evStandbyRetryFire) isActorCommand()     {}
func (evStandbyUpgradeResult) isActorCommand() {}

// Actor owns all mutable session state inside a single goroutine with monotonic generation IDs.
type Actor struct {
	cmdCh       chan actorCommand
	driver            DataPlaneDriver
	logger            *logging.RingLogger
	stats             *StatsTracker
	linkQuality       *LinkQualityTracker
	telemetryInterval atomic.Int64
	dpFailThreshold   atomic.Int32
	dpMaxHealAttempts atomic.Int32
	dpHealBaseDelay   atomic.Int64
	dpHealMaxDelay    atomic.Int64
	standbyBaseDelay  atomic.Int64
	standbyMaxDelay   atomic.Int64
	standbyStealthCD  atomic.Int64
	serviceVer        string
	servicePath       string
	saveCfgFn         func(config.Settings) error

	// Actor-owned mutable state (ONLY touched inside runLoop goroutine!).
	state                   SessionState
	generation              uint64
	desiredConnected        bool
	settings                config.Settings
	outcome                 ConnectOutcome
	connectedSince          *time.Time
	errorCode               string
	errorMessage            string
	reconnectAttempt        int
	reconnectNextAttemptUTC *time.Time
	attemptCancel           context.CancelFunc
	telemetryCancel         context.CancelFunc
	retryTimer              *time.Timer

	// Data-plane integrity self-heal state (actor-owned).
	dpFailCount    int
	dpHealAttempts int
	dpHealInFlight bool
	dpNextHealAt   time.Time
	dpRepairCancel context.CancelFunc

	// SmartHybrid Tunnel Standby background Engine B upgrade state (actor-owned).
	standbyAttempt          int
	standbyRetryInFlight    bool
	standbyTimer            *time.Timer
	standbyCancel           context.CancelFunc
	standbyStealthIncompat  time.Time
	standbyStealthWarned    bool

	// SSE subscriber registry.
	subMu       sync.RWMutex
	subscribers map[chan StatusSnapshot]struct{}
	done        chan struct{}
	stopOnce    sync.Once
}

func NewActor(
	initial config.Settings,
	driver DataPlaneDriver,
	logger *logging.RingLogger,
	serviceVersion string,
	servicePath string,
	saveCfgFn func(config.Settings) error,
) *Actor {
	_ = initial.ValidateAndNormalize()
	a := &Actor{
		cmdCh:       make(chan actorCommand, 64),
		driver:      driver,
		logger:      logger,
		stats:       NewStatsTracker(),
		linkQuality: NewLinkQualityTracker(DefaultLinkQualityWindow),
		serviceVer:  serviceVersion,
		servicePath: servicePath,
		saveCfgFn:   saveCfgFn,
		state:       StateDisconnected,
		settings:    initial,
		subscribers: make(map[chan StatusSnapshot]struct{}),
		done:        make(chan struct{}),
	}
	a.telemetryInterval.Store(int64(3 * time.Second))
	a.dpFailThreshold.Store(2)
	a.dpMaxHealAttempts.Store(5)
	a.dpHealBaseDelay.Store(int64(2 * time.Second))
	a.dpHealMaxDelay.Store(int64(60 * time.Second))
	a.standbyBaseDelay.Store(int64(5 * time.Second))
	a.standbyMaxDelay.Store(int64(5 * time.Minute))
	a.standbyStealthCD.Store(int64(15 * time.Minute))
	go a.runLoop()
	return a
}

// SetTelemetryInterval configures the periodic live link-quality probe cadence.
func (a *Actor) SetTelemetryInterval(d time.Duration) {
	if d > 0 {
		a.telemetryInterval.Store(int64(d))
	}
}

// SetDataPlaneHealPolicy configures debounce threshold, max repair attempts, and backoff bounds.
func (a *Actor) SetDataPlaneHealPolicy(failThreshold, maxAttempts int, baseDelay, maxDelay time.Duration) {
	if failThreshold > 0 {
		a.dpFailThreshold.Store(int32(failThreshold))
	}
	if maxAttempts > 0 {
		a.dpMaxHealAttempts.Store(int32(maxAttempts))
	}
	if baseDelay > 0 {
		a.dpHealBaseDelay.Store(int64(baseDelay))
	}
	if maxDelay > 0 {
		a.dpHealMaxDelay.Store(int64(maxDelay))
	}
}

// SetStandbyRetryPolicy configures SmartHybrid Tunnel Standby background Engine B retry backoff bounds.
func (a *Actor) SetStandbyRetryPolicy(baseDelay, maxDelay, stealthCooldown time.Duration) {
	if baseDelay > 0 {
		a.standbyBaseDelay.Store(int64(baseDelay))
	}
	if maxDelay > 0 {
		a.standbyMaxDelay.Store(int64(maxDelay))
	}
	if stealthCooldown > 0 {
		a.standbyStealthCD.Store(int64(stealthCooldown))
	}
}

func backoffWithJitter(attempt int, base, max time.Duration) time.Duration {
	if base <= 0 {
		base = time.Second
	}
	if max < base {
		max = base
	}
	if attempt < 1 {
		attempt = 1
	}
	d := base
	for i := 1; i < attempt; i++ {
		if d >= max/2 {
			d = max
			break
		}
		d *= 2
	}
	if d > max {
		d = max
	}
	// Apply +/- 20% jitter so retries never synchronize.
	spread := float64(d) * 0.2
	jittered := float64(d) + (rand.Float64()*2-1)*spread
	if jittered < float64(base)*0.5 {
		jittered = float64(base) * 0.5
	}
	if jittered > float64(max) {
		jittered = float64(max)
	}
	return time.Duration(jittered)
}

// Public serialized command API (race-free from any goroutine).
func (a *Actor) Connect() error {
	ch := make(chan error, 1)
	a.cmdCh <- cmdConnect{reply: ch}
	return <-ch
}

func (a *Actor) Disconnect() error {
	ch := make(chan error, 1)
	a.cmdCh <- cmdDisconnect{reply: ch}
	return <-ch
}

func (a *Actor) SetMode(mode config.OperatingMode) error {
	ch := make(chan error, 1)
	a.cmdCh <- cmdSetMode{mode: mode, reply: ch}
	return <-ch
}

func (a *Actor) ApplySettings(s config.Settings) error {
	if err := s.ValidateAndNormalize(); err != nil {
		return err
	}
	ch := make(chan error, 1)
	a.cmdCh <- cmdApplySettings{settings: s, reply: ch}
	return <-ch
}

func (a *Actor) ReapplyNetworkGuard() error {
	ch := make(chan error, 1)
	a.cmdCh <- cmdReapplyNetGuard{reply: ch}
	return <-ch
}

// HandlePowerResume immediately re-binds sockets after Windows sleep/Modern Standby resume
// and wakes any stalled failover countdown immediately.
func (a *Actor) HandlePowerResume() error {
	ch := make(chan error, 1)
	a.cmdCh <- cmdPowerResume{reply: ch}
	return <-ch
}

func (a *Actor) RestoreInternet() error {
	ch := make(chan error, 1)
	a.cmdCh <- cmdRestoreInternet{reply: ch}
	return <-ch
}

func (a *Actor) Status() StatusSnapshot {
	ch := make(chan StatusSnapshot, 1)
	a.cmdCh <- cmdQueryStatus{reply: ch}
	return <-ch
}

func (a *Actor) Settings() config.Settings {
	// Query via status path or snapshot? Let's keep a synchronous settings query cleanly via Status/copy:
	// Wait: let's add a lightweight cmdGetSettings for exact thread-safety!
	ch := make(chan config.Settings, 1)
	a.cmdCh <- cmdGetSettings{reply: ch}
	return <-ch
}

type cmdGetSettings struct{ reply chan config.Settings }

func (cmdGetSettings) isActorCommand() {}

// Subscribe registers a non-blocking SSE snapshot channel.
func (a *Actor) Subscribe() (<-chan StatusSnapshot, func()) {
	ch := make(chan StatusSnapshot, 16)
	a.subMu.Lock()
	a.subscribers[ch] = struct{}{}
	a.subMu.Unlock()

	// Seed immediately with current state.
	snap := a.Status()
	select {
	case ch <- snap:
	default:
	}

	unsub := func() {
		a.subMu.Lock()
		delete(a.subscribers, ch)
		a.subMu.Unlock()
	}
	return ch, unsub
}

func (a *Actor) Shutdown() {
	a.stopOnce.Do(func() {
		ch := make(chan struct{})
		a.cmdCh <- cmdStopActor{reply: ch}
		<-ch
		<-a.done
	})
}

func (a *Actor) runLoop() {
	defer close(a.done)

	statsTicker := time.NewTicker(1 * time.Second)
	defer statsTicker.Stop()

	for {
		select {
		case raw := <-a.cmdCh:
			switch msg := raw.(type) {
			case cmdConnect:
				a.handleConnect()
				msg.reply <- nil

			case cmdDisconnect:
				err := a.handleDisconnect(true)
				msg.reply <- err

			case cmdSetMode:
				err := a.handleSetMode(msg.mode)
				msg.reply <- err

			case cmdApplySettings:
				err := a.handleApplySettings(msg.settings)
				msg.reply <- err

			case cmdReapplyNetGuard:
				err := a.handleReapplyNetGuard()
				msg.reply <- err

			case cmdPowerResume:
				err := a.handlePowerResume()
				msg.reply <- err

			case cmdRestoreInternet:
				err := a.handleRestoreInternet()
				msg.reply <- err

			case cmdQueryStatus:
				msg.reply <- a.buildSnapshotLocked()

			case cmdGetSettings:
				msg.reply <- a.settings

			case evConnectFinished:
				a.handleConnectFinished(msg)

			case evRetryFire:
				a.handleRetryFire(msg)

			case evLinkSample:
				a.handleLinkSample(msg)

			case evEndpointFailover:
				a.handleEndpointFailover(msg)

			case evDataPlaneCheck:
				a.handleDataPlaneCheck(msg)

			case evDataPlaneRepairDone:
				a.handleDataPlaneRepairDone(msg)

			case evStandbyRetryFire:
				a.handleStandbyRetryFire(msg)

			case evStandbyUpgradeResult:
				a.handleStandbyUpgradeResult(msg)

			case cmdStopActor:
				_ = a.handleDisconnect(false)
				close(msg.reply)
				return
			}

		case now := <-statsTicker.C:
			if a.state == StateDisconnected {
				// Skip redundant 1s SSE broadcasts while idle/disconnected.
				continue
			}
			if a.driver != nil {
				rx, tx := a.driver.TrafficCounters()
				a.stats.Record(rx, tx, now)
			}
			a.broadcastLocked()
		}
	}
}

func (a *Actor) bumpGenerationLocked() uint64 {
	a.generation++
	if a.attemptCancel != nil {
		a.attemptCancel()
		a.attemptCancel = nil
	}
	if a.telemetryCancel != nil {
		a.telemetryCancel()
		a.telemetryCancel = nil
	}
	if a.retryTimer != nil {
		a.retryTimer.Stop()
		a.retryTimer = nil
	}
	if a.dpRepairCancel != nil {
		a.dpRepairCancel()
		a.dpRepairCancel = nil
	}
	a.dpFailCount = 0
	a.dpHealInFlight = false
	if a.standbyCancel != nil {
		a.standbyCancel()
		a.standbyCancel = nil
	}
	if a.standbyTimer != nil {
		a.standbyTimer.Stop()
		a.standbyTimer = nil
	}
	a.standbyRetryInFlight = false
	return a.generation
}

func (a *Actor) handleConnect() {
	// Idempotent no-op if already healthy & connected (avoids colliding on an open Wintun adapter).
	if a.state == StateConnected && a.desiredConnected {
		return
	}

	a.desiredConnected = true
	a.reconnectAttempt = 0
	a.reconnectNextAttemptUTC = nil
	a.dpHealAttempts = 0
	a.dpNextHealAt = time.Time{}
	a.standbyAttempt = 0
	a.errorCode = ErrCodeNone
	a.errorMessage = ""

	gen := a.bumpGenerationLocked()
	if a.driver != nil && a.state != StateDisconnected {
		_ = a.driver.StopDataPlane(false)
	}
	a.launchAttemptLocked(gen)
}

func (a *Actor) launchAttemptLocked(gen uint64) {
	a.state = StateProbing
	a.reconnectNextAttemptUTC = nil
	a.broadcastLocked()

	// Fresh context per attempt — NEVER reuse a cancelled context!
	attemptCtx, cancel := context.WithCancel(context.Background())
	a.attemptCancel = cancel
	settingsCopy := a.settings
	driver := a.driver

	go func(myGen uint64, ctx context.Context, cfg config.Settings) {
		var outcome ConnectOutcome
		var err error
		if driver != nil {
			var probe ConnectOutcome
			probe, err = driver.Probe(ctx, cfg)
			if err == nil {
				if ctx.Err() != nil {
					return
				}
				outcome, err = driver.StartDataPlane(ctx, cfg, probe)
			}
		}
		select {
		case a.cmdCh <- evConnectFinished{gen: myGen, outcome: outcome, err: err}:
		case <-a.done:
		}
	}(gen, attemptCtx, settingsCopy)
}

func (a *Actor) handleConnectFinished(ev evConnectFinished) {
	// Strict generation guard: deterministically drop stale callbacks!
	if ev.gen != a.generation {
		return
	}
	if a.attemptCancel != nil {
		a.attemptCancel()
		a.attemptCancel = nil
	}

	if ev.err == nil {
		now := time.Now().UTC()
		a.state = StateConnected
		a.outcome = ev.outcome
		a.linkQuality.Reset()
		if len(ev.outcome.InitialSamples) > 0 {
			for _, s := range ev.outcome.InitialSamples {
				a.linkQuality.Record(s)
			}
			if rtt, jitter, loss, ok := a.linkQuality.Snapshot(); ok {
				a.outcome.RTTMs = rtt
				a.outcome.JitterMs = jitter
				a.outcome.PacketLossPct = loss
			}
		} else if ev.outcome.RTTMs > 0 {
			a.linkQuality.Record(LinkSample{RTTMs: ev.outcome.RTTMs, Reachable: true})
		}
		a.connectedSince = &now
		a.reconnectAttempt = 0
		a.reconnectNextAttemptUTC = nil
		a.dpFailCount = 0
		a.dpHealInFlight = false
		a.errorCode = ErrCodeNone
		a.errorMessage = ""
		if a.logger != nil {
			a.logger.Info("fsm", "session connected (mode=%s protocol=%s gen=%d)", a.settings.Mode, ev.outcome.Protocol, ev.gen)
		}
		a.startTelemetryLocked(ev.gen)
		if a.settings.Mode == config.ModeSmartHybrid && a.outcome.TunnelStandby {
			if a.outcome.StandbyStealthIncompat {
				a.recordStealthIncompatibleLocked(a.outcome.StandbyReason)
			}
			a.scheduleStandbyRetryLocked(ev.gen, false)
		} else {
			a.standbyAttempt = 0
		}
		a.broadcastLocked()
		return
	}

	// Fail-Closed WFP Rule: FirewallApplyFailed MUST transition to Degraded, NEVER healthy Connected.
	var fwErr *FirewallApplyError
	if errors.As(ev.err, &fwErr) {
		a.state = StateDegraded
		a.outcome = ev.outcome
		a.errorCode = ErrCodeFirewallApplyFailed
		a.errorMessage = ev.err.Error()
		a.reconnectNextAttemptUTC = nil
		if a.logger != nil {
			a.logger.Error("fsm", "fail-closed transition to Degraded: %v", ev.err)
		}
		a.broadcastLocked()
		return
	}

	// Regular connection / probe error -> evaluate Auto-Reconnect semantics.
	a.errorCode = ErrCodeConnectFailed
	a.errorMessage = ev.err.Error()
	a.state = StateDegraded

	if !a.desiredConnected || !a.settings.AutoReconnect.Enabled {
		a.reconnectNextAttemptUTC = nil
		a.broadcastLocked()
		return
	}

	maxAtt := a.settings.AutoReconnect.MaxAttempts // 0 = unlimited!
	if maxAtt > 0 && a.reconnectAttempt >= maxAtt {
		a.reconnectNextAttemptUTC = nil
		if a.logger != nil {
			a.logger.Warn("fsm", "auto-reconnect exhausted after %d/%d attempts", a.reconnectAttempt, maxAtt)
		}
		a.broadcastLocked()
		return
	}

	a.reconnectAttempt++
	maxDelay := time.Duration(a.settings.AutoReconnect.DelaySeconds) * time.Second
	var delay time.Duration
	if maxDelay > 0 {
		// Capped exponential backoff (2s, 4s, 8s, ... capped at DelaySeconds):
		// recovers 7.5x faster on transient Wi-Fi drops while honoring DelaySeconds bounds.
		shift := a.reconnectAttempt - 1
		if shift > 4 {
			shift = 4
		}
		delay = (2 * time.Second) << shift
		if delay > maxDelay {
			delay = maxDelay
		}
	}
	nextAt := time.Now().UTC().Add(delay)
	a.reconnectNextAttemptUTC = &nextAt
	a.state = StateFailover
	if a.logger != nil {
		a.logger.Warn("fsm", "connect failed (%v); scheduling Retry #%d in %s", ev.err, a.reconnectAttempt, delay)
	}
	a.broadcastLocked()

	myGen := a.generation
	a.retryTimer = time.AfterFunc(delay, func() {
		select {
		case a.cmdCh <- evRetryFire{gen: myGen}:
		case <-a.done:
		}
	})
}

func (a *Actor) handleRetryFire(ev evRetryFire) {
	// Guard against stale retries or manual disconnect.
	if ev.gen != a.generation || !a.desiredConnected {
		return
	}
	a.retryTimer = nil
	a.launchAttemptLocked(ev.gen)
}

func (a *Actor) startTelemetryLocked(gen uint64) {
	if a.telemetryCancel != nil {
		a.telemetryCancel()
		a.telemetryCancel = nil
	}
	prober, hasProber := a.driver.(LinkTelemetryProber)
	healer, hasHealer := a.driver.(TunnelHealthHealer)
	dpChecker, hasDP := a.driver.(DataPlaneIntegrityChecker)
	if (!hasProber || prober == nil) && (!hasHealer || healer == nil) && (!hasDP || dpChecker == nil) {
		return
	}

	tCtx, cancel := context.WithCancel(context.Background())
	a.telemetryCancel = cancel

	settingsCopy := a.settings
	outcomeCopy := a.outcome
	needImmediate := a.outcome.RTTMs <= 0
	interval := time.Duration(a.telemetryInterval.Load())
	if interval <= 0 {
		interval = 3 * time.Second
	}

	go func(myGen uint64, ctx context.Context, cfg config.Settings, active ConnectOutcome, immediate bool, iv time.Duration) {
		sendSample := func() bool {
			if hasDP && dpChecker != nil {
				dCtx, dCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				dpRes := dpChecker.CheckDataPlaneIntegrity(dCtx, cfg)
				dCancel()
				if ctx.Err() == nil {
					select {
					case a.cmdCh <- evDataPlaneCheck{gen: myGen, res: dpRes}:
					case <-ctx.Done():
						return false
					case <-a.done:
						return false
					}
				}
			}
			if hasProber && prober != nil {
				pCtx, pCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				sample := prober.ProbeSingleSample(pCtx, cfg, active)
				pCancel()
				if ctx.Err() != nil {
					return false
				}
				select {
				case a.cmdCh <- evLinkSample{gen: myGen, sample: sample}:
				case <-ctx.Done():
					return false
				case <-a.done:
					return false
				}
			}
			if hasHealer && healer != nil {
				hCtx, hCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				res := healer.CheckAndHealTunnel(hCtx, cfg)
				hCancel()
				if res.Switched && ctx.Err() == nil {
					active.Endpoint = res.Endpoint
					active.SecondaryEndpoint = res.SecondaryEndpoint
					if res.Protocol != "" {
						active.Protocol = res.Protocol
					}
					select {
					case a.cmdCh <- evEndpointFailover{gen: myGen, res: res}:
					case <-ctx.Done():
						return false
					case <-a.done:
						return false
					}
				}
			}
			return true
		}

		if immediate {
			if !sendSample() {
				return
			}
		}

		ticker := time.NewTicker(iv)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-a.done:
				return
			case <-ticker.C:
				if !sendSample() {
					return
				}
			}
		}
	}(gen, tCtx, settingsCopy, outcomeCopy, needImmediate, interval)
}

func (a *Actor) handleLinkSample(ev evLinkSample) {
	if ev.gen != a.generation || a.state != StateConnected {
		return
	}
	hadRTT := a.outcome.RTTMs > 0
	a.linkQuality.Record(ev.sample)
	if rtt, jitter, loss, ok := a.linkQuality.Snapshot(); ok {
		a.outcome.RTTMs = rtt
		a.outcome.JitterMs = jitter
		a.outcome.PacketLossPct = loss
		if !hadRTT && rtt > 0 {
			a.broadcastLocked()
		}
	}
}

func (a *Actor) handleEndpointFailover(ev evEndpointFailover) {
	if ev.gen != a.generation || a.state != StateConnected || !ev.res.Switched {
		return
	}
	a.outcome.Endpoint = ev.res.Endpoint
	a.outcome.SecondaryEndpoint = ev.res.SecondaryEndpoint
	if ev.res.Protocol != "" {
		a.outcome.Protocol = ev.res.Protocol
	}
	a.linkQuality.Reset()
	a.broadcastLocked()
}

func (a *Actor) handleDataPlaneCheck(ev evDataPlaneCheck) {
	if ev.gen != a.generation || a.state != StateConnected || !a.desiredConnected {
		return
	}
	if ev.res.Healthy {
		if a.dpFailCount > 0 || a.dpHealAttempts > 0 {
			a.dpFailCount = 0
			a.dpHealAttempts = 0
			a.dpNextHealAt = time.Time{}
		}
		return
	}

	a.dpFailCount++
	threshold := int(a.dpFailThreshold.Load())
	if threshold <= 0 {
		threshold = 2
	}
	if a.dpFailCount < threshold || a.dpHealInFlight {
		return
	}
	now := time.Now()
	if !a.dpNextHealAt.IsZero() && now.Before(a.dpNextHealAt) {
		return
	}

	maxAttempts := int(a.dpMaxHealAttempts.Load())
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if a.dpHealAttempts >= maxAttempts {
		issue := ev.res.Issue
		if issue == "" {
			issue = "TUN routes or DNS missing"
		}
		if a.logger != nil {
			a.logger.Error("selfheal", "data-plane integrity lost after %d repair attempts (%s); transitioning to RecoveryRequired", a.dpHealAttempts, issue)
		}
		a.bumpGenerationLocked()
		a.state = StateRecoveryRequired
		a.errorCode = ErrCodeDataPlaneLost
		a.errorMessage = fmt.Sprintf("Data plane integrity lost after %d repair attempts: %s", a.dpHealAttempts, issue)
		a.broadcastLocked()
		return
	}

	dpChecker, ok := a.driver.(DataPlaneIntegrityChecker)
	if !ok || dpChecker == nil {
		return
	}

	a.dpHealAttempts++
	delay := backoffWithJitter(a.dpHealAttempts, time.Duration(a.dpHealBaseDelay.Load()), time.Duration(a.dpHealMaxDelay.Load()))
	a.dpNextHealAt = now.Add(delay)
	a.dpHealInFlight = true
	if a.logger != nil {
		a.logger.Warn("selfheal", "data-plane integrity check failed (%s); repair attempt %d/%d", ev.res.Issue, a.dpHealAttempts, maxAttempts)
	}

	rCtx, cancel := context.WithCancel(context.Background())
	a.dpRepairCancel = cancel
	settingsCopy := a.settings
	myGen := a.generation

	go func() {
		err := dpChecker.RepairDataPlane(rCtx, settingsCopy)
		if rCtx.Err() != nil {
			return
		}
		select {
		case a.cmdCh <- evDataPlaneRepairDone{gen: myGen, err: err}:
		case <-a.done:
		}
	}()
}

func (a *Actor) handleDataPlaneRepairDone(ev evDataPlaneRepairDone) {
	if ev.gen != a.generation || a.state != StateConnected || !a.desiredConnected {
		return
	}
	if a.dpRepairCancel != nil {
		a.dpRepairCancel()
		a.dpRepairCancel = nil
	}
	a.dpHealInFlight = false
	if ev.err == nil {
		a.dpFailCount = 0
		if a.logger != nil {
			a.logger.Info("selfheal", "data-plane routes and DNS re-applied cleanly (attempt %d)", a.dpHealAttempts)
		}
		a.broadcastLocked()
		return
	}

	// Repair in place failed (e.g. adapter disappeared after driver reset) -> trigger full reconnect
	// under a new generation while preserving dpHealAttempts so repeated failures stay bounded!
	if a.logger != nil {
		a.logger.Warn("selfheal", "in-place data-plane repair failed (%v); triggering reconnect", ev.err)
	}
	gen := a.bumpGenerationLocked()
	if a.driver != nil {
		_ = a.driver.StopDataPlane(false)
	}
	a.launchAttemptLocked(gen)
}

func (a *Actor) recordStealthIncompatibleLocked(reason string) {
	a.standbyStealthIncompat = time.Now()
	if !a.standbyStealthWarned {
		a.standbyStealthWarned = true
		if a.logger != nil {
			a.logger.Warn("tunnel", "stealth relay endpoint is incompatible with CONNECT tunneling (%s); skipping it for cooldown period and retrying UDP transports", reason)
		}
	}
}

func (a *Actor) shouldSkipStealthLocked() bool {
	if a.standbyStealthIncompat.IsZero() {
		return false
	}
	cd := time.Duration(a.standbyStealthCD.Load())
	if cd <= 0 {
		cd = 15 * time.Minute
	}
	return time.Since(a.standbyStealthIncompat) < cd
}

func (a *Actor) scheduleStandbyRetryLocked(gen uint64, immediate bool) {
	if a.settings.Mode != config.ModeSmartHybrid || !a.outcome.TunnelStandby || !a.desiredConnected || a.state != StateConnected {
		return
	}
	upgrader, ok := a.driver.(StandbyUpgrader)
	if !ok || upgrader == nil {
		return
	}
	if a.standbyRetryInFlight {
		return
	}
	if a.standbyTimer != nil {
		a.standbyTimer.Stop()
		a.standbyTimer = nil
	}
	if immediate {
		a.launchStandbyUpgradeLocked(gen)
		return
	}
	delay := backoffWithJitter(a.standbyAttempt+1, time.Duration(a.standbyBaseDelay.Load()), time.Duration(a.standbyMaxDelay.Load()))
	myGen := gen
	a.standbyTimer = time.AfterFunc(delay, func() {
		select {
		case a.cmdCh <- evStandbyRetryFire{gen: myGen}:
		case <-a.done:
		}
	})
}

func (a *Actor) handleStandbyRetryFire(ev evStandbyRetryFire) {
	if ev.gen != a.generation || a.state != StateConnected || !a.desiredConnected || a.settings.Mode != config.ModeSmartHybrid || !a.outcome.TunnelStandby {
		return
	}
	a.standbyTimer = nil
	if a.standbyRetryInFlight {
		return
	}
	a.launchStandbyUpgradeLocked(ev.gen)
}

func (a *Actor) launchStandbyUpgradeLocked(gen uint64) {
	upgrader, ok := a.driver.(StandbyUpgrader)
	if !ok || upgrader == nil {
		return
	}
	a.standbyRetryInFlight = true
	a.standbyAttempt++

	sCtx, cancel := context.WithCancel(context.Background())
	a.standbyCancel = cancel
	cfgCopy := a.settings
	skipStealth := a.shouldSkipStealthLocked()

	go func(myGen uint64, ctx context.Context, cfg config.Settings, skip bool) {
		res := upgrader.TryUpgradeEngineB(ctx, cfg, skip)
		if ctx.Err() != nil {
			return
		}
		select {
		case a.cmdCh <- evStandbyUpgradeResult{gen: myGen, res: res}:
		case <-a.done:
		}
	}(gen, sCtx, cfgCopy, skipStealth)
}

func (a *Actor) handleStandbyUpgradeResult(ev evStandbyUpgradeResult) {
	if ev.gen != a.generation || a.state != StateConnected || !a.desiredConnected || a.settings.Mode != config.ModeSmartHybrid || !a.outcome.TunnelStandby {
		return
	}
	if a.standbyCancel != nil {
		a.standbyCancel()
		a.standbyCancel = nil
	}
	a.standbyRetryInFlight = false

	if ev.res.Upgraded {
		a.outcome.Protocol = ev.res.Outcome.Protocol
		a.outcome.Endpoint = ev.res.Outcome.Endpoint
		a.outcome.SecondaryEndpoint = ev.res.Outcome.SecondaryEndpoint
		a.outcome.AnycastIP = ev.res.Outcome.AnycastIP
		if ev.res.Outcome.MTU > 0 {
			a.outcome.MTU = ev.res.Outcome.MTU
		}
		a.outcome.TunnelStandby = false
		a.outcome.StandbyReason = ""
		a.outcome.StandbyStealthIncompat = false
		a.standbyAttempt = 0
		a.standbyStealthIncompat = time.Time{}
		a.standbyStealthWarned = false
		a.linkQuality.Reset()
		if len(ev.res.Outcome.InitialSamples) > 0 {
			for _, s := range ev.res.Outcome.InitialSamples {
				a.linkQuality.Record(s)
			}
			if rtt, jit, loss, ok := a.linkQuality.Snapshot(); ok {
				a.outcome.RTTMs = rtt
				a.outcome.JitterMs = jit
				a.outcome.PacketLossPct = loss
			}
		} else if ev.res.Outcome.RTTMs > 0 {
			a.linkQuality.Record(LinkSample{RTTMs: ev.res.Outcome.RTTMs, Reachable: true})
			a.outcome.RTTMs = ev.res.Outcome.RTTMs
			a.outcome.JitterMs = ev.res.Outcome.JitterMs
			a.outcome.PacketLossPct = ev.res.Outcome.PacketLossPct
		}
		if a.logger != nil {
			a.logger.Info("tunnel", "upgraded from Tunnel Standby to %s (%s) non-disruptively", a.outcome.Protocol, a.outcome.Endpoint)
		}
		a.broadcastLocked()
		return
	}

	if ev.res.StealthIncompatible {
		reason := ""
		if ev.res.Err != nil {
			reason = ev.res.Err.Error()
		}
		a.recordStealthIncompatibleLocked(reason)
	}
	if ev.res.Err != nil {
		a.outcome.StandbyReason = ev.res.Err.Error()
	}
	a.scheduleStandbyRetryLocked(ev.gen, false)
	a.broadcastLocked()
}

func (a *Actor) handleDisconnect(removePermanent bool) error {
	// Immediately cancel pending retries & set desired=false so session NEVER resurrects.
	a.desiredConnected = false
	a.reconnectAttempt = 0
	a.reconnectNextAttemptUTC = nil
	a.dpHealAttempts = 0
	a.dpNextHealAt = time.Time{}
	a.standbyAttempt = 0
	a.bumpGenerationLocked()

	a.state = StateDisconnecting
	a.broadcastLocked()

	var stopErr error
	if a.driver != nil {
		stopErr = a.driver.StopDataPlane(removePermanent)
	}
	a.state = StateDisconnected
	a.outcome = ConnectOutcome{}
	a.connectedSince = nil
	a.errorCode = ErrCodeNone
	a.errorMessage = ""
	a.stats.Reset()
	a.linkQuality.Reset()
	a.broadcastLocked()
	return stopErr
}

func (a *Actor) handleSetMode(newMode config.OperatingMode) error {
	s := a.settings
	s.Mode = newMode
	if err := s.ValidateAndNormalize(); err != nil {
		return err
	}
	return a.handleApplySettings(s)
}

func (a *Actor) handleApplySettings(newSettings config.Settings) error {
	oldSettings := a.settings
	a.settings = newSettings
	if a.saveCfgFn != nil {
		_ = a.saveCfgFn(newSettings)
	}
	if a.driver != nil {
		a.driver.UpdateSettingsLive(newSettings)
	}

	// Detect whether active data plane / kill switch needs clean teardown & re-establishment.
	modeChanged := oldSettings.Mode != newSettings.Mode
	ksChanged := oldSettings.KillSwitch != newSettings.KillSwitch ||
		oldSettings.BlockIPv6Leaks != newSettings.BlockIPv6Leaks ||
		oldSettings.AllowLAN != newSettings.AllowLAN
	profileChanged := oldSettings.ActiveProfileID != newSettings.ActiveProfileID ||
		oldSettings.MTU != newSettings.MTU ||
		oldSettings.PreferObfuscatedUDP != newSettings.PreferObfuscatedUDP
	if oldSettings.StealthRelayEndpoint != newSettings.StealthRelayEndpoint {
		a.standbyStealthIncompat = time.Time{}
		a.standbyStealthWarned = false
	}

	// Explicit permanent kill switch cleanup whenever leaving FullAnycastPrivacy or turning KS off.
	leavingPermanent := (oldSettings.KillSwitch == config.KillSwitchPermanent && newSettings.KillSwitch != config.KillSwitchPermanent) ||
		(oldSettings.Mode == config.ModeFullAnycastPrivacy && newSettings.Mode != config.ModeFullAnycastPrivacy)

	if a.desiredConnected && (modeChanged || ksChanged || profileChanged) {
		gen := a.bumpGenerationLocked()
		a.reconnectAttempt = 0
		a.reconnectNextAttemptUTC = nil
		a.dpHealAttempts = 0
		a.dpNextHealAt = time.Time{}
		a.standbyAttempt = 0
		a.errorCode = ErrCodeNone
		a.errorMessage = ""
		if a.driver != nil {
			_ = a.driver.StopDataPlane(leavingPermanent || newSettings.KillSwitch != config.KillSwitchPermanent)
		}
		a.launchAttemptLocked(gen)
		return nil
	}

	if !a.desiredConnected && leavingPermanent && a.driver != nil {
		_ = a.driver.StopDataPlane(true)
	}
	a.broadcastLocked()
	return nil
}

func (a *Actor) handleReapplyNetGuard() error {
	if !a.desiredConnected || a.driver == nil {
		return nil
	}
	// If waiting in Failover countdown when a new network interface/route appears, wake immediately!
	if a.state == StateFailover {
		if a.logger != nil {
			a.logger.Info("fsm", "network change detected during Failover; waking reconnect immediately")
		}
		gen := a.bumpGenerationLocked()
		a.launchAttemptLocked(gen)
		return nil
	}
	if a.state != StateConnected {
		return nil
	}
	if err := a.driver.ReapplyNetworkGuard(context.Background(), a.settings); err != nil {
		var fwErr *FirewallApplyError
		if errors.As(err, &fwErr) {
			a.state = StateDegraded
			a.errorCode = ErrCodeFirewallApplyFailed
			a.errorMessage = err.Error()
			a.broadcastLocked()
		}
		return err
	}
	// Reset Tunnel Standby backoff on network changes and wake Engine B upgrade immediately!
	if a.settings.Mode == config.ModeSmartHybrid && a.outcome.TunnelStandby {
		a.standbyAttempt = 0
		if a.logger != nil {
			a.logger.Info("tunnel", "network change detected in Tunnel Standby; waking Engine B upgrade retry immediately")
		}
		a.scheduleStandbyRetryLocked(a.generation, true)
	}
	return nil
}

func (a *Actor) handlePowerResume() error {
	if !a.desiredConnected || a.driver == nil {
		return nil
	}
	if a.state == StateFailover || (a.state == StateDegraded && a.errorCode != ErrCodeFirewallApplyFailed) {
		if a.logger != nil {
			a.logger.Info("fsm", "power resume detected in %s; launching immediate reconnect", a.state)
		}
		gen := a.bumpGenerationLocked()
		a.launchAttemptLocked(gen)
		return nil
	}
	if a.state != StateConnected {
		return nil
	}
	var err error
	if prh, ok := a.driver.(PowerResumeHandler); ok && prh != nil {
		err = prh.HandlePowerResume(context.Background(), a.settings)
	} else {
		err = a.driver.ReapplyNetworkGuard(context.Background(), a.settings)
	}
	if err != nil {
		var fwErr *FirewallApplyError
		if errors.As(err, &fwErr) {
			a.state = StateDegraded
			a.errorCode = ErrCodeFirewallApplyFailed
			a.errorMessage = err.Error()
			a.broadcastLocked()
		}
		return err
	}
	if a.settings.Mode == config.ModeSmartHybrid && a.outcome.TunnelStandby {
		a.standbyAttempt = 0
		a.scheduleStandbyRetryLocked(a.generation, true)
	}
	return nil
}

func (a *Actor) handleRestoreInternet() error {
	a.desiredConnected = false
	a.reconnectAttempt = 0
	a.reconnectNextAttemptUTC = nil
	a.dpHealAttempts = 0
	a.dpNextHealAt = time.Time{}
	a.standbyAttempt = 0
	a.bumpGenerationLocked()

	a.state = StateDisconnecting
	a.broadcastLocked()

	var err error
	if a.driver != nil {
		err = a.driver.RestoreInternet(context.Background())
	}
	a.state = StateDisconnected
	a.outcome = ConnectOutcome{}
	a.connectedSince = nil
	if err != nil {
		a.state = StateRecoveryRequired
		a.errorCode = ErrCodeElevationRequired
		a.errorMessage = err.Error()
	} else {
		a.errorCode = ErrCodeNone
		a.errorMessage = ""
	}
	a.stats.Reset()
	a.linkQuality.Reset()
	a.broadcastLocked()
	return err
}

func (a *Actor) buildSnapshotLocked() StatusSnapshot {
	var nsStats dns.NetShieldStats
	if a.driver != nil {
		nsStats = a.driver.NetShieldStats()
	}
	var nextCopy *time.Time
	if a.reconnectNextAttemptUTC != nil {
		t := *a.reconnectNextAttemptUTC
		nextCopy = &t
	}
	var sinceCopy *time.Time
	if a.connectedSince != nil {
		t := *a.connectedSince
		sinceCopy = &t
	}
	return StatusSnapshot{
		ServiceVersion:          a.serviceVer,
		ServicePath:             a.servicePath,
		State:                   a.state,
		Generation:              a.generation,
		Mode:                    a.settings.Mode,
		DesiredConnected:        a.desiredConnected,
		Protocol:                a.outcome.Protocol,
		Endpoint:                a.outcome.Endpoint,
		SecondaryEndpoint:       a.outcome.SecondaryEndpoint,
		MTU:                     a.outcome.MTU,
		ResidentialIP:           a.outcome.ResidentialIP,
		AnycastIP:               a.outcome.AnycastIP,
		InterfaceName:           a.outcome.InterfaceName,
		RTTMs:                   a.outcome.RTTMs,
		JitterMs:                a.outcome.JitterMs,
		PacketLossPct:           a.outcome.PacketLossPct,
		KillSwitchMode:          a.settings.KillSwitch,
		KillSwitchActive:        a.outcome.KillSwitchActive,
		TunnelStandby:           a.outcome.TunnelStandby,
		StandbyReason:           a.outcome.StandbyReason,
		StandbyRetryCount:       a.standbyAttempt,
		ReconnectAttempt:        a.reconnectAttempt,
		ReconnectMaxAttempts:    a.settings.AutoReconnect.MaxAttempts,
		ReconnectNextAttemptUTC: nextCopy,
		ErrorCode:               a.errorCode,
		ErrorMessage:            a.errorMessage,
		ConnectedSinceUTC:       sinceCopy,
		Traffic:                 a.stats.Snapshot(),
		NetShield:               nsStats,
		TimestampUTC:            time.Now().UTC(),
	}
}

func (a *Actor) broadcastLocked() {
	snap := a.buildSnapshotLocked()
	a.subMu.RLock()
	for ch := range a.subscribers {
		select {
		case ch <- snap:
		default:
			// Drop oldest unread snapshot so slow UI consumers never stall the actor!
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- snap:
			default:
			}
		}
	}
	a.subMu.RUnlock()
}
