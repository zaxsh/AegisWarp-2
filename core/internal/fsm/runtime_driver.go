//go:build windows

package fsm

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"github.com/aegiswarp/aegiswarp-2/core/internal/router"
	"github.com/aegiswarp/aegiswarp-2/core/internal/shield"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tunnel"
	"github.com/aegiswarp/aegiswarp-2/core/internal/wfp"
)

// LiveRuntimeDriver wires together Wintun + gVisor Netstack + Engine A (DNS/DPI) +
// Engine B (WireGuard/WARP) + Engine C (Smart Router) + Component 1 (aegis_wfp.dll).
type LiveRuntimeDriver struct {
	mu           sync.Mutex
	startMu      sync.Mutex
	dataDir      string
	serviceMode  bool
	logger       *logging.RingLogger
	dnsServer    *dns.Server
	smartRouter  *router.SmartRouter
	shieldEngine *shield.Engine
	tunnelEngine *tunnel.Engine
	wfpEngine    wfp.Controller
	openWintunFn func(ctx context.Context, mtu int, journalPath string, enableIPv6 bool) (*tun.WintunDevice, error)

	activeIfIdx  atomic.Uint32
	activeIfIdx6 atomic.Uint32
	hasAppSplit  atomic.Bool
	shieldActive atomic.Bool

	nicInfo           tun.PhysicalNICInfo
	wintunDev         *tun.WintunDevice
	netstack          *tun.Netstack
	activeEP          netip.AddrPort
	secondaryEP       netip.AddrPort
	activeProto       uint8
	lastGoodEP        string
	lastGoodSecondary string
	prefetchedWG      *tunnel.WireGuardConfig
	prefetchedWGKey   string
	telemetryTarget   string
	telemetryMethod   tunnel.ProbeMethod
	telemetryFails    int
	lastWGCheckRx     uint64
	lastWGCheckTx     uint64
	wgStallCount      int
	lastFailoverAt    time.Time
	wgHasIPv6         bool
	tunEnableIPv6     bool
	upgradeMu         sync.Mutex
}

func effectiveIPv6IfIndex(nic tun.PhysicalNICInfo) uint32 {
	if nic.HasGlobalIPv6 && nic.IPv6IfIndex != 0 {
		return nic.IPv6IfIndex
	}
	return 0
}

func shouldEnableTUNIPv6(settings config.Settings, nic tun.PhysicalNICInfo, wgHasIPv6 bool) bool {
	if settings.Mode == config.ModeFullAnycastPrivacy {
		if settings.BlockIPv6Leaks {
			return false
		}
		return wgHasIPv6
	}
	// SmartHybrid and ZeroVpnIpAccelerator send Direct / DPI-Bypass traffic out the physical NIC:
	// only advertise IPv6 on Wintun when the physical NIC genuinely has global IPv6 connectivity.
	return nic.HasGlobalIPv6
}

func NewLiveRuntimeDriver(
	dataDir string,
	serviceMode bool,
	logger *logging.RingLogger,
	dnsServer *dns.Server,
	smartRouter *router.SmartRouter,
	wfpEngine wfp.Controller,
) *LiveRuntimeDriver {
	d := &LiveRuntimeDriver{
		dataDir:     dataDir,
		serviceMode: serviceMode,
		logger:      logger,
		dnsServer:   dnsServer,
		smartRouter: smartRouter,
		wfpEngine:   wfpEngine,
	}
	boundPacket := tun.NewBoundPacketConn(d.activeIfIdx.Load, d.activeIfIdx6.Load)
	if dnsServer != nil && dnsServer.Upstream() != nil {
		dnsServer.Upstream().SetPacketListener(boundPacket)
	}
	d.tunnelEngine = tunnel.NewEngine(d.activeIfIdx.Load, logger)
	d.tunnelEngine.SetPacketListener(boundPacket)
	return d
}

// SetContentShield binds the local HTTPS Content Shield engine to the live runtime lifecycle.
func (d *LiveRuntimeDriver) SetContentShield(eng *shield.Engine) {
	d.mu.Lock()
	d.shieldEngine = eng
	d.mu.Unlock()
}

func (d *LiveRuntimeDriver) PhysicalInterfaceIndex() uint32 {
	return d.activeIfIdx.Load()
}

func (d *LiveRuntimeDriver) PhysicalIPv6InterfaceIndex() uint32 {
	return d.activeIfIdx6.Load()
}

func (d *LiveRuntimeDriver) PhysicalLocalIPv4() netip.Addr {
	d.mu.Lock()
	ip := d.nicInfo.LocalIPv4
	d.mu.Unlock()
	return ip
}

// NetShieldDialContext returns a dialer for NetShield blocklist feed updates that strictly honors
// FullAnycastPrivacy (routing through the active WireGuard tunnel when connected so zero ISP leak
// occurs) and uses the physical NIC bound dialer in all other modes.
func (d *LiveRuntimeDriver) NetShieldDialContext(settings config.Settings) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if settings.Mode == config.ModeFullAnycastPrivacy && d.tunnelEngine != nil && d.tunnelEngine.IsRunning() {
		return d.tunnelEngine.DialContext
	}
	return tun.NewBoundDialerDualStack(d.activeIfIdx.Load, d.activeIfIdx6.Load, 10*time.Second).DialContext
}

func (d *LiveRuntimeDriver) updateProcLookupFlags(settings config.Settings) {
	d.hasAppSplit.Store(settings.SplitTunnel.Mode != config.SplitTunnelDisabled && len(settings.SplitTunnel.Apps) > 0)
	d.shieldActive.Store(settings.ContentShield.Enabled && settings.NetShield != config.NetShieldOff)
}

func (d *LiveRuntimeDriver) shouldLookupProcess(proto string, dstPort uint16) bool {
	// Only perform upfront Win32 socket-table lookups when per-app Split Tunneling is active;
	// Content Shield resolves owning PID lazily ONLY for matched YouTube/Surrogate hosts.
	return d.hasAppSplit.Load()
}

func (d *LiveRuntimeDriver) Probe(ctx context.Context, settings config.Settings) (ConnectOutcome, error) {
	nic, err := tun.DiscoverActivePhysicalNIC()
	if err != nil {
		return ConnectOutcome{}, fmt.Errorf("physical NIC discovery failed: %w", err)
	}
	d.mu.Lock()
	d.nicInfo = nic
	sh := d.shieldEngine
	lastGood := d.lastGoodEP
	lastSec := d.lastGoodSecondary
	d.mu.Unlock()
	d.activeIfIdx.Store(nic.InterfaceIndex)
	d.activeIfIdx6.Store(effectiveIPv6IfIndex(nic))
	d.updateProcLookupFlags(settings)
	d.smartRouter.SetPhysicalIPv6(nic.HasGlobalIPv6)

	// Refresh bound dual-stack dialer so DNS & WARP bootstrap never loop back into Wintun.
	boundDialer := tun.NewBoundDialerDualStack(d.activeIfIdx.Load, d.activeIfIdx6.Load, 6*time.Second)
	d.dnsServer.UpdateConfig(settings.DNS, settings.NetShield, boundDialer.DialContext)
	d.smartRouter.SetDialers(boundDialer.DialContext, d.tunnelEngine.DialContext)

	// Parallelize Content Shield CA preparation and WARP identity loading with endpoint probing
	// to shave 200-500ms off connect time!
	var auxWG sync.WaitGroup
	if sh != nil && settings.ContentShield.Enabled && settings.NetShield != config.NetShieldOff {
		auxWG.Add(1)
		go func() {
			defer auxWG.Done()
			_ = sh.EnsureCA(d.dataDir, d.serviceMode)
		}()
	}
	if settings.Mode != config.ModeZeroVpnIpAccelerator {
		auxWG.Add(1)
		go func() {
			defer auxWG.Done()
			if wgCfg, wErr := d.resolveWireGuardConfig(ctx, settings, boundDialer.DialContext); wErr == nil {
				key := wgPrefetchKey(settings)
				d.mu.Lock()
				cfgCopy := wgCfg
				d.prefetchedWG = &cfgCopy
				d.prefetchedWGKey = key
				d.mu.Unlock()
			}
		}()
	}

	out := ConnectOutcome{
		MTU:           settings.MTU,
		ResidentialIP: nic.LocalIPv4.String(),
		InterfaceName: nic.FriendlyName,
	}

	if settings.Mode == config.ModeZeroVpnIpAccelerator {
		out.Protocol = "DPI-Bypass + Encrypted DNS (Residential IP)"
		prober := d.newProber()
		targets := dnsProbeTargets(settings.DNS)
		sum := prober.ProbePathAll(ctx, targets)
		if sum.Primary.Reachable {
			out.RTTMs = sum.Primary.RTTMs
			out.JitterMs = sum.Primary.JitterMs
			out.PacketLossPct = sum.Primary.PacketLoss
			out.InitialSamples = toLinkSamples(sum.Primary.Samples)
			d.setTelemetryState(sum.Primary.Endpoint, sum.Primary.Method)
		} else if len(targets) > 0 {
			d.setTelemetryState(targets[0], "")
		}
		auxWG.Wait()
		return out, nil
	}

	// Check if active profile is BYO WireGuard .conf or Accountless WARP.
	activeProf := findActiveProfile(settings)
	if activeProf.Type == "wireguard" && activeProf.RawConfigPath != "" {
		wgCfg, err := tunnel.ParseWireGuardConfFile(activeProf.RawConfigPath)
		if err != nil {
			auxWG.Wait()
			return ConnectOutcome{}, fmt.Errorf("BYO WireGuard profile error: %w", err)
		}
		prober := d.newProber()
		sum := prober.ProbeAll(ctx, []string{wgCfg.Endpoint})
		out.Endpoint = wgCfg.Endpoint
		out.MTU = wgCfg.MTU
		if sum.Primary.Reachable {
			out.RTTMs = sum.Primary.RTTMs
			out.JitterMs = sum.Primary.JitterMs
			out.PacketLossPct = sum.Primary.PacketLoss
			out.InitialSamples = toLinkSamples(sum.Primary.Samples)
			d.setTelemetryState(wgCfg.Endpoint, sum.Primary.Method)
		} else {
			d.setTelemetryState(wgCfg.Endpoint, "")
		}
		auxWG.Wait()
		return out, nil
	}

	// Accountless WARP: probe curated Anycast CIDR/port endpoints concurrently (deduplicated per IP).
	prober := d.newProber()
	candidates := tunnel.DefaultAnycastCandidates()
	if lastGood != "" {
		// Prioritize previously known-good endpoint at front of candidate list.
		candidates = append([]string{lastGood}, candidates...)
	}
	sum := prober.ProbeAll(ctx, candidates)
	auxWG.Wait()
	if !sum.Primary.Reachable {
		// Still allow fallback to cached/default Anycast endpoint or StealthRelay during StartDataPlane.
		if lastGood != "" {
			out.Endpoint = lastGood
		} else {
			out.Endpoint = "162.159.192.1:2408"
		}
		if lastSec != "" && lastSec != out.Endpoint {
			out.SecondaryEndpoint = lastSec
		} else {
			out.SecondaryEndpoint = "188.114.96.1:500"
		}
		d.setTelemetryState(out.Endpoint, "")
		return out, nil
	}
	out.Endpoint = sum.Primary.Endpoint
	if sum.Secondary != nil {
		out.SecondaryEndpoint = sum.Secondary.Endpoint
	}
	out.RTTMs = sum.Primary.RTTMs
	out.JitterMs = sum.Primary.JitterMs
	out.PacketLossPct = sum.Primary.PacketLoss
	out.InitialSamples = toLinkSamples(sum.Primary.Samples)
	d.setTelemetryState(sum.Primary.Endpoint, sum.Primary.Method)
	return out, nil
}

func wgPrefetchKey(s config.Settings) string {
	return fmt.Sprintf("%s|%d|%v", s.ActiveProfileID, s.MTU, s.PreferObfuscatedUDP)
}

func (d *LiveRuntimeDriver) StartDataPlane(ctx context.Context, settings config.Settings, probe ConnectOutcome) (ConnectOutcome, error) {
	// Strictly serialize data-plane bring-up so overlapping mode switches / reconnects
	// never call Wintun CreateAdapter or tunnelEngine.Start concurrently.
	d.startMu.Lock()
	defer d.startMu.Unlock()

	if err := ctx.Err(); err != nil {
		return probe, err
	}

	// Ensure any lingering previous TUN / netstack is cleanly torn down before bringing up a new one.
	d.mu.Lock()
	staleNS := d.netstack
	staleDev := d.wintunDev
	d.netstack = nil
	d.wintunDev = nil
	nic := d.nicInfo
	sh := d.shieldEngine
	prefetched := d.prefetchedWG
	prefetchedKey := d.prefetchedWGKey
	d.prefetchedWG = nil
	d.prefetchedWGKey = ""
	openWintun := d.openWintunFn
	d.mu.Unlock()

	if staleNS != nil {
		staleNS.Close()
	}
	if staleDev != nil {
		_ = staleDev.Close()
	}
	if openWintun == nil {
		openWintun = tun.OpenWintunDeviceContext
	}

	d.updateProcLookupFlags(settings)

	boundDialer := tun.NewBoundDialerDualStack(d.activeIfIdx.Load, d.activeIfIdx6.Load, 6*time.Second)
	d.dnsServer.UpdateConfig(settings.DNS, settings.NetShield, boundDialer.DialContext)
	d.dnsServer.UpdateContentShield(settings.ContentShield)
	d.smartRouter.UpdateSettings(settings)

	if sh != nil {
		sh.ResetPool()
		sh.UpdateSettings(settings.ContentShield)
		if settings.ContentShield.Enabled && settings.NetShield != config.NetShieldOff {
			_ = sh.EnsureCA(d.dataDir, d.serviceMode)
		}
	}

	out := probe
	out.MTU = settings.MTU
	out.InterfaceName = nic.FriendlyName
	out.ResidentialIP = nic.LocalIPv4.String()

	// 1. Start Engine B (WireGuard/WARP) unless in ZeroVpnIpAccelerator mode.
	wgHasIPv6 := false
	if settings.Mode != config.ModeZeroVpnIpAccelerator {
		var wgCfg tunnel.WireGuardConfig
		var err error
		if prefetched != nil && prefetchedKey == wgPrefetchKey(settings) {
			wgCfg = *prefetched
		} else {
			wgCfg, err = d.resolveWireGuardConfig(ctx, settings, boundDialer.DialContext)
			if err != nil {
				return out, err
			}
		}
		activeInfo, err := d.tunnelEngine.Start(
			ctx,
			wgCfg,
			probe.Endpoint,
			probe.SecondaryEndpoint,
			tunnel.EndpointMetrics{
				RTTMs:      probe.RTTMs,
				JitterMs:   probe.JitterMs,
				PacketLoss: probe.PacketLossPct,
			},
			settings.PreferObfuscatedUDP,
			settings.StealthRelayEndpoint,
			boundDialer.DialContext,
		)
		if err != nil {
			// FullAnycastPrivacy MUST fail closed if Engine B cannot establish a working tunnel.
			// SmartHybrid can still provide Encrypted DNS, NetShield, DPI-Bypass, and Content Shield
			// over the residential NIC if all WireGuard UDP ports are firewalled!
			if settings.Mode == config.ModeFullAnycastPrivacy {
				return out, err
			}
			if d.logger != nil {
				d.logger.Warn("tunnel", "Engine B unavailable in SmartHybrid (%v); continuing with DPI-Bypass + Encrypted DNS", err)
			}
			out.Protocol = "DPI-Bypass + Encrypted DNS (Tunnel Standby)"
			out.AnycastIP = ""
			out.TunnelStandby = true
			out.StandbyReason = err.Error()
			out.StandbyStealthIncompat = tunnel.IsStealthRelayIncompatible(err)
			d.mu.Lock()
			d.activeEP = netip.AddrPort{}
			d.secondaryEP = netip.AddrPort{}
			d.wgHasIPv6 = false
			d.mu.Unlock()
			d.smartRouter.SetDialers(boundDialer.DialContext, nil)
		} else {
			if activeInfo.Transport != tunnel.TransportStealthRelay {
				for _, pfx := range wgCfg.Addresses {
					if pfx.Addr().Unmap().Is6() {
						wgHasIPv6 = true
						break
					}
				}
			}
			out.Protocol = string(activeInfo.Transport)
			out.Endpoint = activeInfo.Endpoint
			out.SecondaryEndpoint = activeInfo.SecondaryEndpoint
			out.AnycastIP = activeInfo.TunnelIPv4
			out.MTU = activeInfo.MTU

			proto := uint8(wfp.ProtoUDP)
			if activeInfo.Transport == tunnel.TransportStealthRelay {
				proto = wfp.ProtoTCP
				d.setTelemetryState(activeInfo.Endpoint, tunnel.ProbeMethodTCP)
				if activeInfo.RTTMs > 0 {
					out.RTTMs = activeInfo.RTTMs
					out.JitterMs = activeInfo.JitterMs
					out.PacketLossPct = activeInfo.PacketLossPct
					out.InitialSamples = []LinkSample{{RTTMs: activeInfo.RTTMs, Reachable: true}}
				}
			} else if out.RTTMs <= 0 && activeInfo.RTTMs > 0 {
				out.RTTMs = activeInfo.RTTMs
				out.JitterMs = activeInfo.JitterMs
				out.PacketLossPct = activeInfo.PacketLossPct
				out.InitialSamples = []LinkSample{{RTTMs: activeInfo.RTTMs, Reachable: true}}
			}

			d.mu.Lock()
			d.activeProto = proto
			d.activeEP = parseAddrPortOrZero(activeInfo.Endpoint)
			d.secondaryEP = parseAddrPortOrZero(activeInfo.SecondaryEndpoint)
			if activeInfo.Transport != tunnel.TransportStealthRelay && activeInfo.Endpoint != "" {
				d.lastGoodEP = activeInfo.Endpoint
				d.lastGoodSecondary = activeInfo.SecondaryEndpoint
			}
			d.lastWGCheckRx = 0
			d.lastWGCheckTx = 0
			d.wgStallCount = 0
			d.wgHasIPv6 = wgHasIPv6
			d.mu.Unlock()
			d.smartRouter.SetDialers(boundDialer.DialContext, d.tunnelEngine.DialContext)
		}
	} else {
		d.tunnelEngine.Stop()
		out.Protocol = "DPI-Bypass + Encrypted DNS (Residential IP)"
		out.AnycastIP = ""
		d.mu.Lock()
		d.activeEP = netip.AddrPort{}
		d.secondaryEP = netip.AddrPort{}
		d.wgHasIPv6 = false
		d.mu.Unlock()
		d.smartRouter.SetDialers(boundDialer.DialContext, nil)
	}

	// 2. Open Wintun L3 adapter & attach gVisor TCP/IP netstack.
	//    Both SmartHybrid and ZeroVpnIpAccelerator terminate TCP at gVisor Netstack #1 and
	//    send Direct/DPI traffic over the 1500-byte physical NIC (while WireGuard's inner
	//    netstack independently enforces its own WireGuard MTU for tunneled flows).
	tunMTU := out.MTU
	if settings.Mode == config.ModeZeroVpnIpAccelerator || settings.Mode == config.ModeSmartHybrid {
		tunMTU = 1500
		if settings.Mode == config.ModeZeroVpnIpAccelerator {
			out.MTU = 1500
		}
	}
	enableTUNIPv6 := shouldEnableTUNIPv6(settings, nic, wgHasIPv6)
	d.dnsServer.SetDisableAAAA(!enableTUNIPv6)
	d.smartRouter.SetPhysicalIPv6(nic.HasGlobalIPv6)
	if !enableTUNIPv6 && d.logger != nil {
		d.logger.Info("tun", "Wintun configured IPv4-only (physical IPv6=%v, mode=%s, block_ipv6_leaks=%v)", nic.HasGlobalIPv6, settings.Mode, settings.BlockIPv6Leaks)
	}

	if err := ctx.Err(); err != nil {
		d.tunnelEngine.Stop()
		return out, err
	}

	journalPath := filepath.Join(d.dataDir, "route_journal.json")
	dev, err := openWintun(ctx, tunMTU, journalPath, enableTUNIPv6)
	if err != nil {
		d.tunnelEngine.Stop()
		return out, fmt.Errorf("Wintun L3 bring-up failed: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = dev.Close()
		d.tunnelEngine.Stop()
		return out, err
	}
	ns, err := tun.NewNetstack(tunMTU, d.smartRouter, d.logger)
	if err != nil {
		_ = dev.Close()
		d.tunnelEngine.Stop()
		return out, fmt.Errorf("gVisor netstack failed: %w", err)
	}
	ns.SetProcessLookupPredicate(d.shouldLookupProcess)
	ns.AttachDevice(context.Background(), dev)

	d.mu.Lock()
	if err := ctx.Err(); err != nil {
		d.mu.Unlock()
		ns.Close()
		_ = dev.Close()
		d.tunnelEngine.Stop()
		return out, err
	}
	d.wintunDev = dev
	d.netstack = ns
	d.tunEnableIPv6 = enableTUNIPv6
	d.mu.Unlock()

	// 3. Apply WFP Kill Switch (FullAnycastPrivacy only; purge permanent filters in other modes).
	// Re-check ctx.Err() immediately before touching WFP so a cancellation racing with Disconnect()
	// or SetMode() cannot arm permanent filters after StopDataPlane has begun.
	if err := ctx.Err(); err != nil {
		_ = d.stopDataPlaneLocked(false)
		return out, err
	}
	if err := d.applyFirewallPolicyLocked(settings, dev.LUID(), nic); err != nil {
		// Fail-closed: keep TUN torn down if kill switch could not be applied cleanly.
		_ = d.stopDataPlaneLocked(false)
		return out, &FirewallApplyError{Cause: err}
	}
	if err := ctx.Err(); err != nil {
		_ = d.stopDataPlaneLocked(false)
		return out, err
	}

	if settings.Mode == config.ModeFullAnycastPrivacy && settings.KillSwitch != config.KillSwitchOff {
		out.KillSwitchActive = true
		out.PermanentKSActive = (settings.KillSwitch == config.KillSwitchPermanent)
	}

	// Flush Windows DNS cache immediately so pre-connect ad/YouTube IPs are invalidated and
	// every browser/app resolves cleanly through NetShield + Content Shield!
	dns.FlushWindowsDNSCache()
	return out, nil
}

func parseAddrPortOrZero(raw string) netip.AddrPort {
	if ap, err := netip.ParseAddrPort(strings.TrimSpace(raw)); err == nil {
		return ap
	}
	return netip.AddrPort{}
}

func (d *LiveRuntimeDriver) resolveWireGuardConfig(
	ctx context.Context,
	settings config.Settings,
	dialPhysical dns.DialContextFunc,
) (tunnel.WireGuardConfig, error) {
	prof := findActiveProfile(settings)
	if prof.Type == "wireguard" && prof.RawConfigPath != "" {
		cfg, err := tunnel.ParseWireGuardConfFile(prof.RawConfigPath)
		if err != nil {
			return tunnel.WireGuardConfig{}, err
		}
		if settings.PreferObfuscatedUDP && !cfg.Obfuscation.Enabled {
			cfg.Obfuscation = tunnel.DefaultObfuscationConfig()
		}
		return cfg, nil
	}

	reg := tunnel.NewWarpRegistrar(d.dataDir, d.serviceMode, dialPhysical, d.dnsServer.Upstream())
	id, err := reg.LoadOrRegister(ctx)
	if err != nil {
		return tunnel.WireGuardConfig{}, err
	}
	return id.ToWireGuardConfig(settings.MTU, settings.PreferObfuscatedUDP)
}

func (d *LiveRuntimeDriver) applyFirewallPolicyLocked(settings config.Settings, tunLUID uint64, nic tun.PhysicalNICInfo) error {
	if d.wfpEngine == nil {
		if settings.Mode == config.ModeFullAnycastPrivacy && settings.KillSwitch != config.KillSwitchOff {
			return wfp.ErrDLLNotFound
		}
		return nil
	}

	// Non-FullAnycastPrivacy or KillSwitchOff: explicitly remove any lingering permanent filters.
	if settings.Mode != config.ModeFullAnycastPrivacy || settings.KillSwitch == config.KillSwitchOff {
		_ = d.wfpEngine.RemovePermanentFilters()
		return nil
	}

	exePath, _ := os.Executable()
	var eps []wfp.Endpoint
	d.mu.Lock()
	ap := d.activeEP
	secAP := d.secondaryEP
	proto := d.activeProto
	d.mu.Unlock()
	if proto == 0 {
		proto = wfp.ProtoUDP
	}
	if ap.IsValid() {
		eps = append(eps, wfp.Endpoint{
			Addr:     ap.Addr(),
			Port:     ap.Port(),
			Protocol: proto,
		})
	}
	// Pre-authorize SecondaryEndpoint at Weight 13 so sub-second failover never drops packets!
	if secAP.IsValid() && secAP != ap {
		eps = append(eps, wfp.Endpoint{
			Addr:     secAP.Addr(),
			Port:     secAP.Port(),
			Protocol: proto,
		})
	}

	// Strict zero-DNS-leak Weight 10 permits:
	// - NEVER permit physical-NIC ISP DNS servers globally (daemon already has Weight 16!).
	// - Only permit explicitly configured plain-UDP port-53 DNS endpoints when Protocol == UDP.
	var resolvers []wfp.Resolver
	if settings.DNS.Protocol == config.DnsProtocolUDP {
		for _, rawEP := range []string{settings.DNS.PrimaryEndpoint, settings.DNS.SecondaryEndpoint} {
			if ip := extractIPFromEndpoint(rawEP); ip.IsValid() {
				bits := 32
				if ip.Is6() {
					bits = 128
				}
				resolvers = append(resolvers, wfp.Resolver{Prefix: netip.PrefixFrom(ip, bits)})
			}
		}
	}

	// Filter SplitAppPaths to existing absolute paths (prevents stale/uninstalled entries from
	// failing FwpmGetAppIdFromFileName0; C++ engine also skips stale paths gracefully).
	var validSplitApps []string
	for _, app := range settings.SplitTunnel.Apps {
		p := strings.TrimSpace(app)
		if p != "" && filepath.IsAbs(p) {
			if st, statErr := os.Stat(p); statErr == nil && !st.IsDir() {
				validSplitApps = append(validSplitApps, p)
			}
		}
	}

	spec := wfp.PolicySpec{
		KillSwitchMode:   settings.KillSwitch,
		AllowLAN:         settings.AllowLAN,
		BlockIPv6Leaks:   settings.BlockIPv6Leaks,
		BlockOutsideDNS:  true,
		SplitTunnelMode:  settings.SplitTunnel.Mode,
		TunInterfaceLUID: tunLUID,
		DaemonAppPath:    exePath,
		TunnelEndpoints:  eps,
		DNSResolvers:     resolvers,
		SplitAppPaths:    validSplitApps,
	}

	_, err := d.wfpEngine.ApplyPolicy(spec)
	return err
}

func (d *LiveRuntimeDriver) StopDataPlane(removePermanentKS bool) error {
	// Serialize teardown with StartDataPlane so a cancelled bring-up cannot apply WFP filters
	// after StopDataPlane returns (and accidentally strand permanent kill-switch filters).
	d.startMu.Lock()
	defer d.startMu.Unlock()
	return d.stopDataPlaneLocked(removePermanentKS)
}

func (d *LiveRuntimeDriver) stopDataPlaneLocked(removePermanentKS bool) error {
	d.mu.Lock()
	ns := d.netstack
	dev := d.wintunDev
	sh := d.shieldEngine
	d.netstack = nil
	d.wintunDev = nil
	d.tunEnableIPv6 = false
	d.telemetryTarget = ""
	d.telemetryMethod = ""
	d.telemetryFails = 0
	d.wgStallCount = 0
	d.mu.Unlock()

	if sh != nil {
		sh.ResetPool()
	}

	if ns != nil {
		ns.Close()
	}
	if dev != nil {
		_ = dev.Close()
	}
	d.tunnelEngine.Stop()

	if d.wfpEngine != nil {
		if removePermanentKS {
			_ = d.wfpEngine.RemoveAllObjects()
		} else {
			// Close ONLY the dynamic WFP session so any armed Permanent Kill Switch stays
			// strictly active across reconnects, mode restarts, and service shutdowns!
			_, _ = d.wfpEngine.ApplyPolicy(wfp.PolicySpec{
				KillSwitchMode:    config.KillSwitchOff,
				PreservePermanent: true,
			})
		}
	}
	// Clear any cached virtual 10.64.0.3 surrogate DNS records on disconnect.
	dns.FlushWindowsDNSCache()
	return nil
}

func (d *LiveRuntimeDriver) ReapplyNetworkGuard(ctx context.Context, settings config.Settings) error {
	return d.refreshNetworkBindings(ctx, settings, false)
}

// HandlePowerResume forces an immediate post-sleep NIC refresh, WireGuard socket rebind,
// and connection pool flush so Windows S3/Modern Standby wakes recover in <1s.
func (d *LiveRuntimeDriver) HandlePowerResume(ctx context.Context, settings config.Settings) error {
	if d.logger != nil {
		d.logger.Info("netguard", "Windows power resume detected; rebinding WireGuard socket and refreshing pools")
	}
	return d.refreshNetworkBindings(ctx, settings, true)
}

func (d *LiveRuntimeDriver) refreshNetworkBindings(ctx context.Context, settings config.Settings, force bool) error {
	nic, err := tun.DiscoverActivePhysicalNIC()
	if err != nil {
		return err
	}
	d.mu.Lock()
	prev := d.nicInfo
	dev := d.wintunDev
	sh := d.shieldEngine
	wgHasIPv6 := d.wgHasIPv6
	unchanged := !force &&
		prev.InterfaceIndex == nic.InterfaceIndex &&
		prev.IPv6IfIndex == nic.IPv6IfIndex &&
		prev.LocalIPv4 == nic.LocalIPv4 &&
		prev.LocalIPv6 == nic.LocalIPv6 &&
		prev.HasGlobalIPv6 == nic.HasGlobalIPv6 &&
		prev.GatewayIPv4 == nic.GatewayIPv4 &&
		sameAddrSlice(prev.DNSServers, nic.DNSServers)
	if !unchanged {
		d.nicInfo = nic
		d.telemetryMethod = ""
		d.telemetryFails = 0
		d.wgStallCount = 0
	}
	d.mu.Unlock()

	if unchanged {
		// Ignore noisy Windows virtual interface notifications when the physical NIC is unchanged
		// so active DoH and Content Shield HTTP/2 connection pools are never disrupted mid-flight.
		return nil
	}

	if d.logger != nil {
		d.logger.Info("netguard", "refreshing network bindings (%s IfIndex=%d force=%v)", nic.FriendlyName, nic.InterfaceIndex, force)
	}
	d.activeIfIdx.Store(nic.InterfaceIndex)
	d.activeIfIdx6.Store(effectiveIPv6IfIndex(nic))
	d.smartRouter.SetPhysicalIPv6(nic.HasGlobalIPv6)
	if d.dnsServer != nil {
		d.dnsServer.SetDisableAAAA(!shouldEnableTUNIPv6(settings, nic, wgHasIPv6))
	}

	// Re-bind live WireGuard UDP socket to new physical interface and purge stale DNS/TLS pools!
	if d.tunnelEngine != nil && d.tunnelEngine.IsRunning() {
		if rErr := d.tunnelEngine.Rebind(); rErr != nil && d.logger != nil {
			d.logger.Warn("netguard", "WireGuard Rebind warning: %v", rErr)
		}
	}
	if sh != nil {
		sh.ResetPool()
	}
	if d.dnsServer != nil {
		if d.dnsServer.Upstream() != nil {
			d.dnsServer.Upstream().ResetPools()
		}
		d.dnsServer.FlushCache()
	}

	boundDialer := tun.NewBoundDialerDualStack(d.activeIfIdx.Load, d.activeIfIdx6.Load, 6*time.Second)
	d.dnsServer.UpdateConfig(settings.DNS, settings.NetShield, boundDialer.DialContext)
	d.smartRouter.SetDialers(boundDialer.DialContext, d.tunnelEngine.DialContext)

	if dev != nil {
		d.startMu.Lock()
		d.mu.Lock()
		curDev := d.wintunDev
		curNIC := d.nicInfo
		d.mu.Unlock()
		var fwErr error
		if curDev != nil {
			// Verify and restore any routes/DNS lost during transient NIC resets (e.g. Netwtw14 5002/5005).
			if h, hErr := curDev.InspectDataPlane(); hErr == nil && !h.Healthy() {
				if d.logger != nil {
					d.logger.Warn("netguard", "missing data-plane state after network change (%s); re-applying routes/DNS", h.MissingSummary())
				}
				if rErr := curDev.EnsureRoutesAndDNS(); rErr != nil && d.logger != nil {
					d.logger.Warn("netguard", "route/DNS re-apply warning: %v", rErr)
				} else {
					dns.FlushWindowsDNSCache()
				}
			}
			fwErr = d.applyFirewallPolicyLocked(settings, curDev.LUID(), curNIC)
		}
		d.startMu.Unlock()
		if fwErr != nil {
			return &FirewallApplyError{Cause: fwErr}
		}
	}
	return nil
}

// ExpectsTUNIPv6 reports whether the active Wintun adapter expects dual-stack IPv6 routes and DNS.
func (d *LiveRuntimeDriver) ExpectsTUNIPv6() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tunEnableIPv6
}

// CheckDataPlaneIntegrity implements DataPlaneIntegrityChecker to detect silently stripped
// Wintun routes (0.0.0.0/1, 128.0.0.0/1, IPv6 split routes) or virtual DNS (10.64.0.2).
func (d *LiveRuntimeDriver) CheckDataPlaneIntegrity(ctx context.Context, settings config.Settings) DataPlaneIntegrityResult {
	d.mu.Lock()
	dev := d.wintunDev
	d.mu.Unlock()
	if dev == nil {
		return DataPlaneIntegrityResult{Healthy: false, Issue: "AegisWarp TUN device handle missing"}
	}
	h, err := dev.InspectDataPlane()
	if err != nil {
		return DataPlaneIntegrityResult{Healthy: false, Issue: fmt.Sprintf("adapter inspection failed: %v", err)}
	}
	if !h.Healthy() {
		return DataPlaneIntegrityResult{Healthy: false, Issue: h.MissingSummary()}
	}
	return DataPlaneIntegrityResult{Healthy: true}
}

// RepairDataPlane implements DataPlaneIntegrityChecker to idempotently restore missing
// routes and virtual DNS entries on the active Wintun adapter without dropping the session.
func (d *LiveRuntimeDriver) RepairDataPlane(ctx context.Context, settings config.Settings) error {
	d.startMu.Lock()
	defer d.startMu.Unlock()
	d.mu.Lock()
	dev := d.wintunDev
	nic := d.nicInfo
	d.mu.Unlock()
	if dev == nil {
		return fmt.Errorf("AegisWarp TUN adapter is not open")
	}
	if err := dev.EnsureRoutesAndDNS(); err != nil {
		return err
	}
	if settings.Mode == config.ModeFullAnycastPrivacy && settings.KillSwitch != config.KillSwitchOff {
		if err := d.applyFirewallPolicyLocked(settings, dev.LUID(), nic); err != nil {
			return &FirewallApplyError{Cause: err}
		}
	}
	dns.FlushWindowsDNSCache()
	return nil
}

// TryUpgradeEngineB implements StandbyUpgrader to upgrade SmartHybrid from Tunnel Standby
// to WireGuardUDP / ObfuscatedUDP / StealthRelay non-disruptively using physical-NIC-bound sockets.
func (d *LiveRuntimeDriver) TryUpgradeEngineB(ctx context.Context, settings config.Settings, skipStealth bool) EngineBUpgradeResult {
	if settings.Mode != config.ModeSmartHybrid {
		return EngineBUpgradeResult{}
	}
	d.upgradeMu.Lock()
	defer d.upgradeMu.Unlock()

	if err := ctx.Err(); err != nil {
		return EngineBUpgradeResult{Err: err}
	}
	if d.tunnelEngine == nil || d.tunnelEngine.IsRunning() {
		return EngineBUpgradeResult{}
	}
	d.mu.Lock()
	startDev := d.wintunDev
	d.mu.Unlock()
	if startDev == nil {
		return EngineBUpgradeResult{}
	}

	// Ensure physical NIC binding is fresh so retry sockets never loop into AegisWarp TUN.
	if nic, nErr := tun.DiscoverActivePhysicalNIC(); nErr == nil {
		d.mu.Lock()
		d.nicInfo = nic
		d.mu.Unlock()
		d.activeIfIdx.Store(nic.InterfaceIndex)
		d.activeIfIdx6.Store(effectiveIPv6IfIndex(nic))
		d.smartRouter.SetPhysicalIPv6(nic.HasGlobalIPv6)
	}
	boundDialer := tun.NewBoundDialerDualStack(d.activeIfIdx.Load, d.activeIfIdx6.Load, 6*time.Second)

	wgCfg, err := d.resolveWireGuardConfig(ctx, settings, boundDialer.DialContext)
	if err != nil {
		return EngineBUpgradeResult{Err: err}
	}

	d.mu.Lock()
	lastGood := d.lastGoodEP
	lastSec := d.lastGoodSecondary
	d.mu.Unlock()

	candidates := tunnel.DefaultAnycastCandidates()
	if lastGood != "" {
		candidates = append([]string{lastGood}, candidates...)
	}
	ep := "162.159.192.1:2408"
	secEP := "188.114.96.1:500"
	var metrics tunnel.EndpointMetrics
	var initSamples []LinkSample
	prober := d.newProber()
	activeProf := findActiveProfile(settings)
	if activeProf.Type == "wireguard" && activeProf.RawConfigPath != "" {
		ep = wgCfg.Endpoint
		secEP = ""
		sum := prober.ProbeAll(ctx, []string{ep})
		if sum.Primary.Reachable {
			metrics = tunnel.EndpointMetrics{RTTMs: sum.Primary.RTTMs, JitterMs: sum.Primary.JitterMs, PacketLoss: sum.Primary.PacketLoss}
			initSamples = toLinkSamples(sum.Primary.Samples)
		}
	} else {
		sum := prober.ProbeAll(ctx, candidates)
		if sum.Primary.Reachable {
			ep = sum.Primary.Endpoint
			if sum.Secondary != nil {
				secEP = sum.Secondary.Endpoint
			}
			metrics = tunnel.EndpointMetrics{RTTMs: sum.Primary.RTTMs, JitterMs: sum.Primary.JitterMs, PacketLoss: sum.Primary.PacketLoss}
			initSamples = toLinkSamples(sum.Primary.Samples)
		} else {
			if lastGood != "" {
				ep = lastGood
			}
			if lastSec != "" && lastSec != ep {
				secEP = lastSec
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return EngineBUpgradeResult{Err: err}
	}

	activeInfo, err := d.tunnelEngine.StartWithOptions(
		ctx,
		wgCfg,
		ep,
		secEP,
		metrics,
		settings.PreferObfuscatedUDP,
		settings.StealthRelayEndpoint,
		boundDialer.DialContext,
		skipStealth,
	)
	if err != nil {
		return EngineBUpgradeResult{
			Err:                 err,
			StealthIncompatible: tunnel.IsStealthRelayIncompatible(err),
		}
	}

	// Re-check cancellation and live Wintun handle identity before publishing the upgraded tunnel.
	d.mu.Lock()
	if ctx.Err() != nil || d.wintunDev == nil || d.wintunDev != startDev {
		sameDev := d.wintunDev == startDev || d.wintunDev == nil
		d.mu.Unlock()
		if sameDev {
			d.tunnelEngine.Stop()
		}
		return EngineBUpgradeResult{Err: context.Canceled}
	}
	wgHasIPv6 := false
	if activeInfo.Transport != tunnel.TransportStealthRelay {
		for _, pfx := range wgCfg.Addresses {
			if pfx.Addr().Unmap().Is6() {
				wgHasIPv6 = true
				break
			}
		}
	}
	proto := uint8(wfp.ProtoUDP)
	if activeInfo.Transport == tunnel.TransportStealthRelay {
		proto = wfp.ProtoTCP
		d.telemetryTarget = activeInfo.Endpoint
		d.telemetryMethod = tunnel.ProbeMethodTCP
	} else {
		d.telemetryTarget = activeInfo.Endpoint
		d.telemetryMethod = ""
		if activeInfo.Endpoint != "" {
			d.lastGoodEP = activeInfo.Endpoint
			d.lastGoodSecondary = activeInfo.SecondaryEndpoint
		}
	}
	d.activeProto = proto
	d.activeEP = parseAddrPortOrZero(activeInfo.Endpoint)
	d.secondaryEP = parseAddrPortOrZero(activeInfo.SecondaryEndpoint)
	d.lastWGCheckRx = 0
	d.lastWGCheckTx = 0
	d.wgStallCount = 0
	d.telemetryFails = 0
	d.wgHasIPv6 = wgHasIPv6
	d.mu.Unlock()

	d.smartRouter.SetDialers(boundDialer.DialContext, d.tunnelEngine.DialContext)

	outcome := ConnectOutcome{
		Protocol:          string(activeInfo.Transport),
		Endpoint:          activeInfo.Endpoint,
		SecondaryEndpoint: activeInfo.SecondaryEndpoint,
		AnycastIP:         activeInfo.TunnelIPv4,
		MTU:               activeInfo.MTU,
		RTTMs:             activeInfo.RTTMs,
		JitterMs:          activeInfo.JitterMs,
		PacketLossPct:     activeInfo.PacketLossPct,
		InitialSamples:    initSamples,
	}
	return EngineBUpgradeResult{Upgraded: true, Outcome: outcome}
}

// CheckAndHealTunnel implements TunnelHealthHealer: detects blackholed/stalled WireGuard tunnels
// (3 consecutive probe misses OR WireGuard outbound traffic with zero Rx progress and stale handshake)
// and triggers live sub-second failover to the pre-warmed secondary endpoint + WFP sync.
func (d *LiveRuntimeDriver) CheckAndHealTunnel(ctx context.Context, settings config.Settings) EndpointFailoverResult {
	if settings.Mode == config.ModeZeroVpnIpAccelerator || d.tunnelEngine == nil || !d.tunnelEngine.IsRunning() {
		return EndpointFailoverResult{}
	}
	info := d.tunnelEngine.ActiveInfo()
	if info.Transport == tunnel.TransportStealthRelay || info.SecondaryEndpoint == "" {
		return EndpointFailoverResult{}
	}

	now := time.Now()
	d.mu.Lock()
	fails := d.telemetryFails
	lastFailover := d.lastFailoverAt
	prevRx := d.lastWGCheckRx
	prevTx := d.lastWGCheckTx
	stallCount := d.wgStallCount
	d.mu.Unlock()

	// Cooldown between failovers (12s) so we never thrash endpoints during total internet loss.
	if !lastFailover.IsZero() && now.Sub(lastFailover) < 12*time.Second {
		return EndpointFailoverResult{}
	}

	hsStalled := false
	if lastHS, rx, tx, ok := d.tunnelEngine.HandshakeHealth(); ok {
		if isWireGuardHandshakeStalled(now, lastHS, prevRx, rx, prevTx, tx) {
			stallCount++
		} else if rx > prevRx {
			stallCount = 0
		}
		d.mu.Lock()
		d.lastWGCheckRx = rx
		d.lastWGCheckTx = tx
		d.wgStallCount = stallCount
		d.mu.Unlock()
		hsStalled = stallCount >= 2
	}

	if fails < 3 && !hsStalled {
		return EndpointFailoverResult{}
	}

	if err := d.tunnelEngine.FailoverToSecondary(); err != nil {
		return EndpointFailoverResult{}
	}

	newInfo := d.tunnelEngine.ActiveInfo()
	d.mu.Lock()
	d.activeEP = parseAddrPortOrZero(newInfo.Endpoint)
	d.secondaryEP = parseAddrPortOrZero(newInfo.SecondaryEndpoint)
	d.lastGoodEP = newInfo.Endpoint
	d.lastGoodSecondary = newInfo.SecondaryEndpoint
	d.telemetryTarget = newInfo.Endpoint
	d.telemetryMethod = ""
	d.telemetryFails = 0
	d.wgStallCount = 0
	d.lastFailoverAt = now
	dev := d.wintunDev
	d.mu.Unlock()

	if dev != nil && settings.Mode == config.ModeFullAnycastPrivacy {
		d.startMu.Lock()
		d.mu.Lock()
		curDev := d.wintunDev
		curNIC := d.nicInfo
		d.mu.Unlock()
		if curDev != nil {
			_ = d.applyFirewallPolicyLocked(settings, curDev.LUID(), curNIC)
		}
		d.startMu.Unlock()
	}
	if d.logger != nil {
		reason := "probe-loss"
		if hsStalled {
			reason = "handshake-stall"
		}
		d.logger.Warn("watchdog", "live tunnel %s detected; failed over to secondary endpoint %s", reason, newInfo.Endpoint)
	}
	return EndpointFailoverResult{
		Switched:          true,
		Endpoint:          newInfo.Endpoint,
		SecondaryEndpoint: newInfo.SecondaryEndpoint,
		Protocol:          string(newInfo.Transport),
	}
}

// isWireGuardHandshakeStalled distinguishes genuine WireGuard tunnel stalls from normal idle
// 32-byte PersistentKeepalive packets (which peers do not reply to inside the 120s rekey window).
func isWireGuardHandshakeStalled(now, lastHS time.Time, prevRx, rx, prevTx, tx uint64) bool {
	if rx > prevRx || tx <= prevTx {
		return false
	}
	txDelta := tx - prevTx
	if lastHS.IsZero() {
		return true
	}
	sinceHS := now.Sub(lastHS)
	if sinceHS > 150*time.Second {
		return true
	}
	return txDelta >= 256 && sinceHS > 25*time.Second
}

func sameAddrSlice(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (d *LiveRuntimeDriver) RestoreInternet(ctx context.Context) error {
	_ = d.StopDataPlane(true)
	journalPath := filepath.Join(d.dataDir, "route_journal.json")
	_, _ = tun.CleanupOrphanedAdapterAndJournal(journalPath)
	if d.wfpEngine != nil {
		return d.wfpEngine.RemoveAllObjects()
	}
	return nil
}

func (d *LiveRuntimeDriver) TrafficCounters() (uint64, uint64) {
	d.mu.Lock()
	ns := d.netstack
	d.mu.Unlock()
	if ns == nil {
		return 0, 0
	}
	return ns.TrafficCounters()
}

func (d *LiveRuntimeDriver) NetShieldStats() dns.NetShieldStats {
	if d.dnsServer == nil {
		return dns.NetShieldStats{}
	}
	return d.dnsServer.NetShield().Stats()
}

func (d *LiveRuntimeDriver) UpdateSettingsLive(settings config.Settings) {
	d.updateProcLookupFlags(settings)
	d.dnsServer.UpdateConfig(settings.DNS, settings.NetShield, nil)
	d.dnsServer.UpdateContentShield(settings.ContentShield)
	d.smartRouter.UpdateSettings(settings)

	d.mu.Lock()
	sh := d.shieldEngine
	d.mu.Unlock()
	if sh != nil {
		sh.UpdateSettings(settings.ContentShield)
		if settings.ContentShield.Enabled && settings.NetShield != config.NetShieldOff {
			go func() { _ = sh.EnsureCA(d.dataDir, d.serviceMode) }()
		}
	}
	dns.FlushWindowsDNSCache()

	if settings.Mode == config.ModeZeroVpnIpAccelerator {
		targets := dnsProbeTargets(settings.DNS)
		d.mu.Lock()
		matched := false
		for _, t := range targets {
			if t == d.telemetryTarget {
				matched = true
				break
			}
		}
		if !matched && len(targets) > 0 {
			d.telemetryTarget = targets[0]
			d.telemetryMethod = ""
			d.telemetryFails = 0
		}
		d.mu.Unlock()
	}
}

func (d *LiveRuntimeDriver) newProber() *tunnel.Prober {
	p := tunnel.NewProber(d.activeIfIdx.Load)
	p.GetLocalIPv4 = d.PhysicalLocalIPv4
	p.Samples = 4
	p.PerProbeTTL = 700 * time.Millisecond
	p.SampleDelay = 25 * time.Millisecond
	return p
}

func (d *LiveRuntimeDriver) setTelemetryState(target string, method tunnel.ProbeMethod) {
	d.mu.Lock()
	d.telemetryTarget = target
	d.telemetryMethod = method
	d.telemetryFails = 0
	d.mu.Unlock()
}

// ProbeSingleSample implements LinkTelemetryProber so the Actor FSM continuously refreshes
// Ping, Jitter, and Packet loss while connected in all three operating modes.
func (d *LiveRuntimeDriver) ProbeSingleSample(ctx context.Context, settings config.Settings, active ConnectOutcome) LinkSample {
	d.mu.Lock()
	target := d.telemetryTarget
	method := d.telemetryMethod
	fails := d.telemetryFails
	d.mu.Unlock()

	if settings.Mode != config.ModeZeroVpnIpAccelerator {
		if liveEP := d.tunnelEngine.ActiveInfo().Endpoint; liveEP != "" {
			if liveEP != target {
				target = liveEP
				method = ""
			}
		} else if active.Endpoint != "" && target == "" {
			target = active.Endpoint
		}
	} else if target == "" {
		targets := dnsProbeTargets(settings.DNS)
		if len(targets) > 0 {
			target = targets[0]
		}
	}
	if target == "" {
		return LinkSample{}
	}

	probeMethod := method
	if fails >= 3 {
		// Re-evaluate ICMP vs TCP (and secondary DNS target in Zero-VPN mode) after repeated misses.
		probeMethod = ""
		if settings.Mode == config.ModeZeroVpnIpAccelerator {
			targets := dnsProbeTargets(settings.DNS)
			for _, cand := range targets {
				if cand != target {
					target = cand
					break
				}
			}
		}
	}

	prober := d.newProber()
	sample, usedMethod := prober.ProbeSingle(ctx, target, probeMethod, 1200*time.Millisecond)

	d.mu.Lock()
	d.telemetryTarget = target
	if sample.Reachable {
		d.telemetryMethod = usedMethod
		d.telemetryFails = 0
	} else {
		d.telemetryFails++
	}
	d.mu.Unlock()

	return LinkSample{
		RTTMs:     sample.RTTMs,
		Reachable: sample.Reachable,
	}
}

func toLinkSamples(in []tunnel.ProbeSample) []LinkSample {
	if len(in) == 0 {
		return nil
	}
	out := make([]LinkSample, len(in))
	for i, s := range in {
		out[i] = LinkSample{RTTMs: s.RTTMs, Reachable: s.Reachable}
	}
	return out
}

func dnsProbeTargets(dnsCfg config.DnsConfig) []string {
	seen := make(map[string]struct{}, 4)
	out := make([]string, 0, 2)
	add := func(raw string) {
		host, port, err := tunnel.ParseProbeTarget(raw)
		if err != nil || host == "" {
			return
		}
		target := fmt.Sprintf("%s:%d", host, port)
		if strings.Contains(host, ":") {
			target = fmt.Sprintf("[%s]:%d", host, port)
		}
		if _, dup := seen[target]; !dup {
			seen[target] = struct{}{}
			out = append(out, target)
		}
	}
	add(dnsCfg.PrimaryEndpoint)
	add(dnsCfg.SecondaryEndpoint)
	if len(out) == 0 {
		out = []string{"1.1.1.1:443", "9.9.9.9:443"}
	}
	return out
}

func findActiveProfile(s config.Settings) config.WireGuardProfile {
	for _, p := range s.Profiles {
		if p.ID == s.ActiveProfileID {
			return p
		}
	}
	if len(s.Profiles) > 0 {
		return s.Profiles[0]
	}
	return config.WireGuardProfile{ID: "warp-default", Type: "warp", MTU: s.MTU}
}

func extractIPFromEndpoint(raw string) netip.Addr {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "tls://")
	s = strings.TrimPrefix(s, "quic://")
	s = strings.TrimPrefix(s, "udp://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := strings.Cut(s, ":"); err && !strings.Contains(s, "]") {
		s = host
	}
	ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}
