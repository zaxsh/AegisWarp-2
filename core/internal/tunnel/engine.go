//go:build windows

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"golang.zx2c4.com/wireguard/device"
)

type TransportKind string

const (
	TransportWireGuardUDP  TransportKind = "WireGuardUDP"
	TransportObfuscatedUDP TransportKind = "ObfuscatedUDP"
	TransportStealthRelay  TransportKind = "StealthRelay"
)

// ActiveInfo describes the live Engine B tunnel transport.
type ActiveInfo struct {
	Transport         TransportKind `json:"transport"`
	Endpoint          string        `json:"endpoint"`
	SecondaryEndpoint string        `json:"secondary_endpoint,omitempty"`
	TunnelIPv4        string        `json:"tunnel_ipv4"`
	MTU               int           `json:"mtu"`
	RTTMs             float64       `json:"rtt_ms"`
	JitterMs          float64       `json:"jitter_ms"`
	PacketLossPct     float64       `json:"packet_loss_pct"`
}

// Engine runs an in-process wireguard-go device over netstack.CreateNetTUN so Engine C can dial
// selected flows (SmartHybrid) or all flows (FullAnycastPrivacy) directly through the encrypted
// WireGuard/WARP tunnel with zero OS routing conflicts.
type Engine struct {
	mu           sync.RWMutex
	dev          *device.Device
	tnet         *tunedNetTUN
	bind         *ObfuscatedUDPBind
	stealth      *StealthRelay
	active       ActiveInfo
	wgCfg        WireGuardConfig
	getIfIndex   func() uint32
	listenPacket dns.PacketListenerFunc
	logger       *logging.RingLogger
	running      bool
}

func NewEngine(getIfIndex func() uint32, logger *logging.RingLogger) *Engine {
	return &Engine{
		getIfIndex: getIfIndex,
		logger:     logger,
	}
}

// SetPacketListener injects a physical-NIC-bound PacketConn factory for StealthRelay MASQUE/H3.
func (e *Engine) SetPacketListener(fn dns.PacketListenerFunc) {
	e.mu.Lock()
	e.listenPacket = fn
	if e.stealth != nil {
		e.stealth.SetPacketListener(fn)
	}
	e.mu.Unlock()
}

// Start brings up the real wireguard-go + netstack data plane with automatic transport fallback:
// WireGuardUDP -> ObfuscatedUDP -> StealthRelay.
func (e *Engine) Start(
	ctx context.Context,
	cfg WireGuardConfig,
	endpointOverride string,
	secondaryEndpoint string,
	metrics EndpointMetrics,
	preferObfuscated bool,
	stealthURL string,
	dialPhysical func(ctx context.Context, network, addr string) (net.Conn, error),
) (ActiveInfo, error) {
	return e.StartWithOptions(ctx, cfg, endpointOverride, secondaryEndpoint, metrics, preferObfuscated, stealthURL, dialPhysical, false)
}

// StartWithOptions is identical to Start, allowing callers (e.g. Tunnel Standby background retries)
// to skip probing a stealth relay endpoint already known to be permanently incompatible.
func (e *Engine) StartWithOptions(
	ctx context.Context,
	cfg WireGuardConfig,
	endpointOverride string,
	secondaryEndpoint string,
	metrics EndpointMetrics,
	preferObfuscated bool,
	stealthURL string,
	dialPhysical func(ctx context.Context, network, addr string) (net.Conn, error),
	skipStealth bool,
) (ActiveInfo, error) {
	if err := cfg.Validate(); err != nil {
		return ActiveInfo{}, err
	}

	e.Stop()

	ep := endpointOverride
	if ep == "" {
		ep = cfg.Endpoint
	}

	localAddrs := make([]netip.Addr, 0, len(cfg.Addresses))
	var v4Str string
	for _, pfx := range cfg.Addresses {
		addr := pfx.Addr().Unmap()
		localAddrs = append(localAddrs, addr)
		if addr.Is4() && v4Str == "" {
			v4Str = addr.String()
		}
	}
	if len(localAddrs) == 0 {
		localAddrs = []netip.Addr{netip.MustParseAddr("172.16.0.2")}
		v4Str = "172.16.0.2"
	}

	dnsAddrs := cfg.DNS
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}

	obfCfg := cfg.Obfuscation
	kind := TransportWireGuardUDP
	if preferObfuscated || obfCfg.Enabled {
		if !obfCfg.Enabled {
			obfCfg = DefaultObfuscationConfig()
		}
		kind = TransportObfuscatedUDP
	}

	e.mu.RLock()
	lp := e.listenPacket
	e.mu.RUnlock()

	makeRelay := func() *StealthRelay {
		r := NewStealthRelay(stealthURL, dialPhysical)
		r.SetPacketListener(lp)
		return r
	}

	shouldVerify := shouldVerifyEndpointHandshake(ep)
	candidates := buildHandshakeCandidates(ep, secondaryEndpoint)

	var (
		dev  *device.Device
		tnet *tunedNetTUN
		bind *ObfuscatedUDPBind
		err  error
	)

	if shouldVerify {
		dev, tnet, bind, ep, err = e.startAndVerifyWireGuard(ctx, cfg, localAddrs, dnsAddrs, candidates, obfCfg, 2000*time.Millisecond, 1500*time.Millisecond)
		if err != nil && kind == TransportWireGuardUDP {
			// Fallback step 2: try ObfuscatedUDP (AmneziaWG junk burst) across up to 2 diverse endpoints/ports.
			obfCfg = DefaultObfuscationConfig()
			kind = TransportObfuscatedUDP
			obfCands := candidates
			if len(obfCands) > 2 {
				obfCands = obfCands[:2]
			}
			dev, tnet, bind, ep, err = e.startAndVerifyWireGuard(ctx, cfg, localAddrs, dnsAddrs, obfCands, obfCfg, 1800*time.Millisecond, 1500*time.Millisecond)
		}
		if err == nil {
			secondaryEndpoint = pickAlternateSecondary(ep, secondaryEndpoint, candidates)
		}
	} else {
		dev, tnet, bind, err = e.startWireGuardNetstack(cfg, localAddrs, dnsAddrs, ep, obfCfg)
		if err != nil && kind == TransportWireGuardUDP {
			obfCfg = DefaultObfuscationConfig()
			kind = TransportObfuscatedUDP
			dev, tnet, bind, err = e.startWireGuardNetstack(cfg, localAddrs, dnsAddrs, ep, obfCfg)
		}
	}

	if err != nil {
		if skipStealth {
			return ActiveInfo{}, fmt.Errorf("WireGuard UDP transports failed (stealth relay skipped during cooldown): %w", err)
		}
		// Fallback step 3: StealthRelay (only activates if the configured relay actually accepts CONNECT!).
		relay := makeRelay()
		rtt, protoName, sErr := relay.ProbeReachability(ctx)
		if sErr != nil {
			return ActiveInfo{}, fmt.Errorf("all tunnel transports failed (WG: %v; Stealth: %w)", err, sErr)
		}
		info := ActiveInfo{
			Transport:         TransportStealthRelay,
			Endpoint:          stealthURL,
			SecondaryEndpoint: secondaryEndpoint,
			TunnelIPv4:        v4Str,
			MTU:               cfg.MTU,
			RTTMs:             float64(rtt.Microseconds()) / 1000.0,
		}
		e.mu.Lock()
		e.stealth = relay
		e.active = info
		e.wgCfg = cfg
		e.running = true
		e.mu.Unlock()
		if e.logger != nil {
			e.logger.Warn("tunnel", "UDP blocked; active fallback transport: %s", protoName)
		}
		return info, nil
	}

	info := ActiveInfo{
		Transport:         kind,
		Endpoint:          ep,
		SecondaryEndpoint: secondaryEndpoint,
		TunnelIPv4:        v4Str,
		MTU:               cfg.MTU,
		RTTMs:             metrics.RTTMs,
		JitterMs:          metrics.JitterMs,
		PacketLossPct:     metrics.PacketLoss,
	}

	e.mu.Lock()
	e.dev = dev
	e.tnet = tnet
	e.bind = bind
	e.stealth = makeRelay()
	e.active = info
	e.wgCfg = cfg
	e.running = true
	e.mu.Unlock()

	if e.logger != nil {
		e.logger.Info("tunnel", "Engine B started (%s, endpoint %s, MTU %d)", kind, ep, cfg.MTU)
	}
	return info, nil
}

func shouldVerifyEndpointHandshake(endpoint string) bool {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}

// buildHandshakeCandidates builds up to 4 diverse UDP endpoints (primary, secondary, plus
// alternate Cloudflare Anycast ports/subnets such as 500, 4500, 1701, 2408 when using WARP)
// so an ISP blocking a single UDP port (commonly 2408) never forces a false UDP failure.
func buildHandshakeCandidates(primary, secondary string) []string {
	var out []string
	seenEP := make(map[string]struct{}, 6)
	seenPort := make(map[uint16]struct{}, 6)
	isAnycast := false

	add := func(raw string) {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			return
		}
		if _, dup := seenEP[ep]; dup {
			return
		}
		seenEP[ep] = struct{}{}
		out = append(out, ep)
		if ap, err := netip.ParseAddrPort(ep); err == nil {
			seenPort[ap.Port()] = struct{}{}
			if isCloudflareAnycast(ap.Addr().Unmap()) {
				isAnycast = true
			}
		}
	}

	add(primary)
	add(secondary)

	if isAnycast {
		fallbackPool := []string{
			"162.159.192.8:500",
			"188.114.96.1:4500",
			"162.159.193.1:1701",
			"162.159.195.1:2408",
			"188.114.97.1:500",
			"188.114.98.1:1701",
		}
		// Pass 1: prioritize untested UDP ports first!
		for _, cand := range fallbackPool {
			if len(out) >= 4 {
				break
			}
			if ap, err := netip.ParseAddrPort(cand); err == nil {
				if _, usedPort := seenPort[ap.Port()]; !usedPort {
					add(cand)
				}
			}
		}
		// Pass 2: fill remaining slots with diverse Anycast subnets if still < 4.
		for _, cand := range fallbackPool {
			if len(out) >= 4 {
				break
			}
			add(cand)
		}
	}
	return out
}

func pickAlternateSecondary(activeEP, originalSecondary string, candidates []string) string {
	if originalSecondary != "" && originalSecondary != activeEP {
		return originalSecondary
	}
	for _, c := range candidates {
		if c != "" && c != activeEP {
			return c
		}
	}
	return originalSecondary
}

// startAndVerifyWireGuard attempts each candidate endpoint using a fresh WireGuard netstack
// instance (and fresh ephemeral UDP port) so every fallback sends a Handshake Initiation
// immediately at t=0ms instead of stalling behind wireguard-go's 5s RekeyTimeout timer.
func (e *Engine) startAndVerifyWireGuard(
	ctx context.Context,
	cfg WireGuardConfig,
	localAddrs, dnsAddrs []netip.Addr,
	candidates []string,
	obf AmneziaObfuscationConfig,
	firstTimeout, fallbackTimeout time.Duration,
) (*device.Device, *tunedNetTUN, *ObfuscatedUDPBind, string, error) {
	if len(candidates) == 0 {
		return nil, nil, nil, "", errors.New("no WireGuard endpoint candidates")
	}
	var lastErr error
	for i, cand := range candidates {
		if ctx.Err() != nil {
			return nil, nil, nil, "", ctx.Err()
		}
		dev, tnet, bind, err := e.startWireGuardNetstack(cfg, localAddrs, dnsAddrs, cand, obf)
		if err != nil {
			lastErr = err
			continue
		}
		wait := firstTimeout
		if i > 0 {
			wait = fallbackTimeout
		}
		if verifyWireGuardHandshake(ctx, dev, wait) {
			if i > 0 && e.logger != nil {
				e.logger.Info("tunnel", "primary UDP handshake timed out; connected via fallback endpoint %s", cand)
			}
			return dev, tnet, bind, cand, nil
		}
		dev.Close()
		lastErr = fmt.Errorf("WireGuard UDP handshake timed out on %s", cand)
	}
	if lastErr == nil {
		lastErr = errors.New("WireGuard UDP handshake timed out on all endpoints")
	}
	return nil, nil, nil, "", lastErr
}

func verifyWireGuardHandshake(ctx context.Context, dev *device.Device, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		if hs, _, _, ok := parseDeviceHealth(dev); ok && !hs.IsZero() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func parseDeviceHealth(dev *device.Device) (lastHandshake time.Time, rxBytes, txBytes uint64, ok bool) {
	if dev == nil {
		return time.Time{}, 0, 0, false
	}
	raw, err := dev.IpcGet()
	if err != nil {
		return time.Time{}, 0, 0, false
	}
	var sec int64
	for _, line := range strings.Split(raw, "\n") {
		if v, cut := strings.CutPrefix(line, "last_handshake_time_sec="); cut {
			sec, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		} else if v, cut := strings.CutPrefix(line, "rx_bytes="); cut {
			rxBytes, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		} else if v, cut := strings.CutPrefix(line, "tx_bytes="); cut {
			txBytes, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	if sec > 0 {
		lastHandshake = time.Unix(sec, 0).UTC()
	}
	return lastHandshake, rxBytes, txBytes, true
}

func (e *Engine) startWireGuardNetstack(
	cfg WireGuardConfig,
	localAddrs, dnsAddrs []netip.Addr,
	endpoint string,
	obf AmneziaObfuscationConfig,
) (*device.Device, *tunedNetTUN, *ObfuscatedUDPBind, error) {
	tnet, err := createTunedNetTUN(localAddrs, dnsAddrs, cfg.MTU)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("createTunedNetTUN: %w", err)
	}

	bind := NewObfuscatedUDPBind(e.getIfIndex, cfg.Reserved, obf)
	wgLogger := &device.Logger{
		Verbosef: func(format string, args ...any) {},
		Errorf: func(format string, args ...any) {
			if e.logger != nil {
				e.logger.Warn("wireguard", format, args...)
			}
		},
	}
	dev := device.NewDevice(tnet, bind, wgLogger)

	uapi, err := cfg.ToWireGuardUAPI(endpoint)
	if err != nil {
		dev.Close()
		return nil, nil, nil, err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, nil, nil, fmt.Errorf("wireguard IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, nil, fmt.Errorf("wireguard Up: %w", err)
	}
	return dev, tnet, bind, nil
}

// DialContext opens a TCP or UDP connection directly through the live encrypted WireGuard netstack
// (falling back to StealthRelay CONNECT if running in StealthRelay mode).
func (e *Engine) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	e.mu.RLock()
	tnet := e.tnet
	stealth := e.stealth
	transport := e.active.Transport
	running := e.running
	e.mu.RUnlock()

	if !running {
		return nil, errors.New("Engine B tunnel is not active")
	}
	if transport == TransportStealthRelay && stealth != nil {
		return stealth.DialConnectTunnel(ctx, addr)
	}
	if tnet == nil {
		return nil, errors.New("WireGuard netstack is not initialized")
	}
	return tnet.DialContext(ctx, network, addr)
}

// Rebind re-opens the underlying WireGuard UDP socket bound to the current active physical NIC
// (called on Wi-Fi/Ethernet roaming or sleep/wake resume so tunnels recover in <300ms).
func (e *Engine) Rebind() error {
	e.mu.RLock()
	dev := e.dev
	running := e.running
	e.mu.RUnlock()
	if !running || dev == nil {
		return nil
	}
	if err := dev.BindUpdate(); err != nil {
		return fmt.Errorf("wireguard BindUpdate: %w", err)
	}
	if e.logger != nil {
		e.logger.Info("tunnel", "re-bound WireGuard UDP socket to active physical NIC")
	}
	return nil
}

// HandshakeHealth returns live WireGuard handshake timestamp and encrypted transport byte counters.
func (e *Engine) HandshakeHealth() (lastHandshake time.Time, rxBytes, txBytes uint64, ok bool) {
	e.mu.RLock()
	dev := e.dev
	running := e.running
	e.mu.RUnlock()
	if !running || dev == nil {
		return time.Time{}, 0, 0, false
	}
	return parseDeviceHealth(dev)
}

// SwitchEndpoint updates the active WireGuard peer endpoint in place without tearing down session keys.
func (e *Engine) SwitchEndpoint(nextEP string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running || e.dev == nil {
		return errors.New("WireGuard engine is not running")
	}
	nextEP = strings.TrimSpace(nextEP)
	if nextEP == "" {
		return errors.New("empty failover endpoint")
	}
	uapi, err := e.wgCfg.ToPeerEndpointUAPI(nextEP)
	if err != nil {
		return err
	}
	if err := e.dev.IpcSet(uapi); err != nil {
		return err
	}
	prev := e.active.Endpoint
	if prev != "" && prev != nextEP {
		e.active.SecondaryEndpoint = prev
	}
	e.active.Endpoint = nextEP
	if e.logger != nil {
		e.logger.Info("tunnel", "sub-second failover completed to endpoint %s", nextEP)
	}
	return nil
}

// FailoverToSecondary rapidly switches the live WireGuard peer endpoint to the pre-warmed secondary.
func (e *Engine) FailoverToSecondary() error {
	e.mu.RLock()
	nextEP := e.active.SecondaryEndpoint
	running := e.running
	hasDev := e.dev != nil
	e.mu.RUnlock()
	if !running || !hasDev || nextEP == "" {
		return errors.New("no secondary endpoint available for failover")
	}
	return e.SwitchEndpoint(nextEP)
}

func (e *Engine) ActiveInfo() ActiveInfo {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.active
}

func (e *Engine) IsRunning() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.running
}

func (e *Engine) Stop() {
	e.mu.Lock()
	dev := e.dev
	e.dev = nil
	e.tnet = nil
	e.bind = nil
	e.stealth = nil
	e.running = false
	e.active = ActiveInfo{}
	e.mu.Unlock()

	if dev != nil {
		dev.Close()
	}
}
