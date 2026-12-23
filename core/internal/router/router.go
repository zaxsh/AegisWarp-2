//go:build windows

package router

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dpi"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"github.com/aegiswarp/aegiswarp-2/core/internal/shield"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
)

var (
	virtualSurrogateIP = netip.MustParseAddr(tun.VirtualSurrogateIP)

	// Pooled 64 KiB relay buffers eliminate per-flow heap allocations and GC pressure
	// across hundreds of concurrent TCP and UDP flows.
	tcpRelayBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024)
			return &b
		},
	}
	udpRelayBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65535)
			return &b
		},
	}
)

// compiledSplitTunnel holds pre-parsed CIDRs, exact IPs, and normalized domains so
// DecideRoute performs zero string allocations or prefix parses on the per-flow hot path.
type compiledSplitTunnel struct {
	mode     config.SplitTunnelMode
	apps     []string
	prefixes []netip.Prefix
	addrs    []netip.Addr
	domains  []string
}

func compileSplitTunnel(st config.SplitTunnelConfig) compiledSplitTunnel {
	out := compiledSplitTunnel{
		mode: st.Mode,
		apps: st.Apps,
	}
	if st.Mode == config.SplitTunnelDisabled {
		return out
	}
	for _, raw := range st.CIDRs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(s); err == nil {
			out.prefixes = append(out.prefixes, pfx)
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			out.addrs = append(out.addrs, ip)
		}
	}
	for _, raw := range st.Domains {
		if rd := dns.NormalizeDomain(raw); rd != "" {
			out.domains = append(out.domains, rd)
		}
	}
	return out
}

func (c *compiledSplitTunnel) match(domain string, meta tun.FlowMeta) bool {
	if c.mode == config.SplitTunnelDisabled {
		return false
	}
	if len(c.apps) > 0 && tun.MatchAppRule(meta.ProcessPath, c.apps) {
		return true
	}
	if meta.DstIP.IsValid() {
		for _, pfx := range c.prefixes {
			if pfx.Contains(meta.DstIP) {
				return true
			}
		}
		for _, ip := range c.addrs {
			if ip == meta.DstIP {
				return true
			}
		}
	}
	if domain != "" && len(c.domains) > 0 {
		norm := dns.NormalizeDomain(domain)
		for _, rd := range c.domains {
			if norm == rd || strings.HasSuffix(norm, "."+rd) {
				return true
			}
		}
	}
	return false
}

// DialFunc matches net.Dialer.DialContext and tunnel.Engine.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type failStreak struct {
	count  int
	lastAt time.Time
}

type dialTimeoutEvent struct {
	at     time.Time
	domain string
}

const (
	directOKTTL            = 30 * time.Minute
	escalationStreakWindow = 90 * time.Second
	networkBlipWindow      = 10 * time.Second
	dpiAutoCacheTTL        = 45 * time.Minute
	tunnelAutoCacheTTL     = 15 * time.Minute
)

// SmartRouter implements Engine C (Self-Healing Smart Router + 3 Operating Modes + Split Tunneling)
// and directly implements tun.FlowHandler for the gVisor TUN netstack.
type SmartRouter struct {
	mu            sync.RWMutex
	settings      config.Settings
	compiledSplit compiledSplitTunnel
	dnsServer     *dns.Server
	contentShield *shield.Engine
	cache         *RouteCache
	catalog       *ResidentialCatalog
	dialDirect    DialFunc
	dialTunnel    DialFunc
	logger        *logging.RingLogger

	// Tunnel health circuit breaker for SmartHybrid with single-probe half-open state:
	// avoids trapping flows on a dead WireGuard UDP endpoint when Direct / DPI-Bypass works.
	tunHealthMu        sync.Mutex
	tunConsecFails     int
	tunCircuitOpenTil  time.Time
	tunHalfOpenProbing bool
	physicalIPv6       atomic.Bool

	// Bounded per-domain Direct health & escalation hysteresis + global blip detector:
	// prevents transient TCP SYN drops or slow handshakes from falsely promoting healthy
	// uncensored domains onto Cloudflare WARP (AnycastTunnel) and triggering VPN blocks.
	healthMu           sync.Mutex
	directOK           map[string]time.Time
	escalateFailures   map[string]failStreak
	recentDialTimeouts []dialTimeoutEvent

	// Bounded in-memory recent domain activity ring (fast UI inspection even for non-cached Direct hits).
	recentMu    sync.RWMutex
	recentOrder []string
	recentMap   map[string]DomainRecord
	recentLimit int
}

func NewSmartRouter(
	settings config.Settings,
	dnsServer *dns.Server,
	cache *RouteCache,
	dialDirect DialFunc,
	dialTunnel DialFunc,
	logger *logging.RingLogger,
) *SmartRouter {
	if dialDirect == nil {
		d := &net.Dialer{Timeout: 6 * time.Second}
		dialDirect = d.DialContext
	}
	sr := &SmartRouter{
		settings:         settings,
		compiledSplit:    compileSplitTunnel(settings.SplitTunnel),
		dnsServer:        dnsServer,
		cache:            cache,
		catalog:          NewResidentialCatalog(settings.CustomDirectDomains),
		dialDirect:       dialDirect,
		dialTunnel:       dialTunnel,
		logger:           logger,
		directOK:         make(map[string]time.Time, 256),
		escalateFailures: make(map[string]failStreak, 64),
		recentMap:        make(map[string]DomainRecord, 256),
		recentLimit:      500,
	}
	sr.physicalIPv6.Store(true)
	if dnsServer != nil {
		dnsServer.SetOnBlocked(func(domain string, cat dns.Category) {
			sr.recordRecent(domain, RouteBlocked, false, "netshield:"+cat.String())
		})
	}
	return sr
}

func (r *SmartRouter) UpdateSettings(s config.Settings) {
	compiled := compileSplitTunnel(s.SplitTunnel)
	r.mu.Lock()
	r.settings = s
	r.compiledSplit = compiled
	r.mu.Unlock()
	r.catalog.SetCustomDomains(s.CustomDirectDomains)
}

func (r *SmartRouter) SetDialers(dialDirect, dialTunnel DialFunc) {
	r.mu.Lock()
	if dialDirect != nil {
		r.dialDirect = dialDirect
	}
	r.dialTunnel = dialTunnel
	r.mu.Unlock()
	// Reset stale tunnel circuit-breaker state whenever a fresh session/transport is bound
	// so prior failures (e.g. a failed StealthRelay or dead endpoint) never poison a healthy tunnel.
	r.recordTunnelSuccess()
}

// SetPhysicalIPv6 records whether the active physical NIC supports global IPv6 egress so
// IPv6 flows arriving from cached browser AAAA records immediately prioritize correlated IPv4.
func (r *SmartRouter) SetPhysicalIPv6(hasIPv6 bool) {
	r.physicalIPv6.Store(hasIPv6)
}

// SetContentShield attaches the local selective HTTPS Content Shield (YouTube + Surrogates)
// and registers DNS hooks so surrogate hosts resolve to 10.64.0.3 and YouTube SVCB/ECH hints
// stay on TCP/443 HTTP/2 when Content Shield is ready.
func (r *SmartRouter) SetContentShield(eng *shield.Engine) {
	r.mu.Lock()
	r.contentShield = eng
	r.mu.Unlock()
	if r.dnsServer != nil && eng != nil {
		r.dnsServer.SetContentShieldHooks(eng.IsReady, shield.IsSurrogateHost, shield.IsYouTubeFilteredHost)
	}
}

func (r *SmartRouter) Cache() *RouteCache { return r.cache }

// HandleDNSUDP implements tun.FlowHandler for virtual 10.64.0.2:53 UDP queries.
func (r *SmartRouter) HandleDNSUDP(ctx context.Context, query []byte) ([]byte, error) {
	if r.dnsServer == nil {
		return nil, errors.New("DNS server not initialized")
	}
	return r.dnsServer.HandleWireQuery(ctx, query)
}

// HandleDNSTCP implements tun.FlowHandler for virtual 10.64.0.2:53 TCP queries.
func (r *SmartRouter) HandleDNSTCP(ctx context.Context, conn net.Conn) {
	if r.dnsServer == nil {
		_ = conn.Close()
		return
	}
	r.dnsServer.HandleTCPConn(ctx, conn)
}

// HandleTCP transparently routes a captured TUN TCP flow through Content Shield, NetShield,
// Direct, DPI-Bypass, or Engine B with automatic Self-Healing escalation on ISP interference.
func (r *SmartRouter) HandleTCP(ctx context.Context, clientConn net.Conn, meta tun.FlowMeta) {
	defer clientConn.Close()

	r.mu.RLock()
	settings := r.settings
	splitRules := r.compiledSplit
	directFn := r.dialDirect
	tunnelFn := r.dialTunnel
	shieldEng := r.contentShield
	r.mu.RUnlock()

	// Block IPv6 flows when FullAnycastPrivacy + BlockIPv6Leaks is active (IPv4-only WARP egress).
	if meta.DstIP.Is6() && settings.Mode == config.ModeFullAnycastPrivacy && settings.BlockIPv6Leaks {
		return
	}

	// Peek initial client payload with port-aware timeout and full TLS 1.3 record reassembly
	// (handles multi-segment PQ ML-KEM ClientHellos cleanly without truncating SNI).
	initialPayload, clientClosed := peekInitialPayloadForPort(clientConn, meta.DstPort)
	if clientClosed {
		return
	}

	netShieldActive := r.dnsServer != nil && settings.NetShield != config.NetShieldOff

	// Preconnect / delayed-ClientHello guard for Content Shield & Surrogate port-443 flows:
	// Browsers open speculative TCP/443 sockets to Google/YouTube IPs and often wait >250ms
	// before sending TLS ClientHello. Port 443 on these IPs is strictly client-speaks-first HTTPS,
	// so wait cleanly for the ClientHello (or EOF/cancel) instead of falling through with isTLS=false
	// and leaking an unfiltered Direct bypass to www.youtube.com while NetShield blocks ad hosts!
	if len(initialPayload) == 0 && meta.DstPort == 443 && netShieldActive && shieldEng != nil && shieldEng.IsReady() &&
		(meta.DstIP == virtualSurrogateIP || r.isContentShieldCandidateIP(meta.DstIP, settings)) {
		waitPayload, waitClosed := peekInitialPayloadWithContext(ctx, clientConn, 15*time.Second)
		if waitClosed || len(waitPayload) == 0 {
			return
		}
		initialPayload = waitPayload
	}

	domain := ""
	isTLS := false
	if info, err := dpi.ParseClientHello(initialPayload); err == nil {
		isTLS = true
		if info.ServerName != "" {
			domain = dns.NormalizeDomain(info.ServerName)
			// Backfill DNS CorrelationTable from TLS SNI so browsers with pre-cached DNS IPs
			// (e.g. Chrome kept open across a service restart) still correlate this IP for
			// HandleUDP QUIC-to-TCP fallback and delayed-preconnect guards!
			if r.dnsServer != nil && meta.DstIP.IsValid() && meta.DstIP != virtualSurrogateIP {
				r.dnsServer.Correlation().Record(meta.DstIP, domain, 5*time.Minute, false)
			}
		}
	} else if host := dpi.ExtractHTTPHost(initialPayload); host != "" {
		domain = dns.NormalizeDomain(host)
	} else if r.dnsServer != nil && meta.DstIP.IsValid() && meta.DstIP != virtualSurrogateIP {
		if d, ok := r.dnsServer.Correlation().LookupIP(meta.DstIP); ok {
			domain = d
		}
	}

	targetAddr := net.JoinHostPort(meta.DstIP.String(), strconv.Itoa(int(meta.DstPort)))

	// Single O(1) RAM cache lookup per flow (replaces up to 3 redundant queries).
	var cachedRec DomainRecord
	var hasCached bool
	if domain != "" && r.cache != nil {
		cachedRec, hasCached = r.cache.Get(domain)
	}

	pinnedDirect := hasCached && cachedRec.Pinned && cachedRec.Route == RouteDirect

	// 1. Virtual Surrogate Sinkhole (10.64.0.3) or Surrogate host caught via SNI (even if DNS bypassed):
	//    Respond locally with undetectable 200 OK script surrogates (0 upstream bytes!).
	if meta.DstIP == virtualSurrogateIP {
		if shieldEng != nil && shieldEng.IsReady() && settings.ContentShield.StealthSurrogates {
			wrapped := &prependReaderConn{Conn: clientConn, prefix: initialPayload}
			shieldEng.HandleSurrogateTCP(ctx, wrapped, domain, isTLS || meta.DstPort == 443, meta.EnsureProcessPath())
		}
		return
	}
	if netShieldActive && !pinnedDirect && shieldEng != nil && domain != "" && shield.IsSurrogateHost(domain) && shieldEng.ShouldHandleSurrogate(domain, meta.EnsureProcessPath()) {
		if blocked, cat := r.dnsServer.NetShield().ShouldBlock(domain); blocked {
			r.recordRecent(domain, RouteBlocked, false, "shield:surrogate:"+cat.String())
			wrapped := &prependReaderConn{Conn: clientConn, prefix: initialPayload}
			shieldEng.HandleSurrogateTCP(ctx, wrapped, domain, isTLS || meta.DstPort == 443, meta.EnsureProcessPath())
			return
		}
	}

	// 2. Browser DoH / DoT Bypass Guard: prevent Chrome/Edge/Firefox from bypassing AegisWarp's
	//    encrypted DNS + NetShield via external DoT (TCP/853) or DoH API endpoints.
	if netShieldActive && !pinnedDirect && settings.ContentShield.BlockBrowserDoH {
		if meta.DstPort == 853 ||
			(meta.DstPort == 443 && (shield.IsKnownBrowserDoHHost(domain) || (domain == "" && shield.IsKnownBrowserDoHIP(meta.DstIP)))) {
			label := domain
			if label == "" && meta.DstIP.IsValid() {
				label = meta.DstIP.String()
			}
			r.recordRecent(label, RouteBlocked, false, "doh-bypass-guard")
			return
		}
	}

	// 3. Global SNI / HTTP-Host NetShield enforcement (catches cached DNS, DoH, or hardcoded IPs).
	if netShieldActive && !pinnedDirect && domain != "" {
		if blocked, cat := r.dnsServer.NetShield().ShouldBlock(domain); blocked {
			r.recordRecent(domain, RouteBlocked, false, "netshield-sni:"+cat.String())
			return
		}
	}

	decision, allowEscalate, reason := r.decideRoute(domain, meta, settings, cachedRec, hasCached, &splitRules)

	// 4. Selective Local HTTPS Content Shield for YouTube (strips video/feed/Shorts ads & anti-adblock
	//    modals transparently over HTTP/2 + uTLS Chrome fingerprint while honoring the active mode!).
	if netShieldActive && !pinnedDirect && isTLS && meta.DstPort == 443 && shieldEng != nil && shield.IsYouTubeFilteredHost(domain) && shieldEng.ShouldInterceptYouTube(domain, meta.EnsureProcessPath()) {
		r.recordRecent(domain, decision, false, "content-shield:"+reason)
		wrapped := &prependReaderConn{Conn: clientConn, prefix: initialPayload}
		altAddrs := r.altTargetAddrs(domain, meta)
		shieldDialers := r.makeShieldUpstreamDialers(decision, allowEscalate, settings, directFn, tunnelFn, altAddrs)
		policyKey := string(settings.Mode) + "|" + string(decision) + "|" + strconv.FormatBool(settings.DPI.Enabled) + "|" + strconv.FormatBool(allowEscalate) + "|" + strconv.FormatBool(tunnelFn != nil)
		shieldEng.HandleYouTubeTLSWithPolicy(ctx, wrapped, domain, targetAddr, meta.EnsureProcessPath(), policyKey, shieldDialers...)
		return
	}

	altAddrs := r.altTargetAddrs(domain, meta)
	upstream, finalRoute, finalReason, err := r.dialWithSelfHealing(
		ctx, targetAddr, altAddrs, domain, initialPayload, isTLS, decision, allowEscalate, reason, settings, directFn, tunnelFn,
	)
	if err != nil {
		if r.logger != nil {
			r.logger.Debug("router", "TCP flow failed for %s (%s): %v", domain, finalRoute, err)
		}
		return
	}
	defer upstream.Close()

	if domain != "" {
		r.recordRecent(domain, finalRoute, false, finalReason)
		if finalRoute == RouteDirect {
			r.recordDirectSuccess(domain)
		}
		if r.cache != nil {
			if finalRoute == RouteDirect && (finalReason == "recovered-from-tunnel" || finalReason == "recovered-from-dpi") {
				// Evict stale unpinned cached escalation when plain Direct succeeds cleanly again!
				r.cache.EvictUnpinned(domain)
			} else if settings.Mode != config.ModeFullAnycastPrivacy && (finalRoute == RouteDpiBypass || finalRoute == RouteAnycastTunnel) {
				switch finalReason {
				case "cached-dpi", "cached-tunnel", "user-override":
					// Increment hits without extending ExpiresAtUTC forever so escalations re-verify Direct.
					r.cache.RecordHit(domain)
				case "full-anycast", "split-include", "escalated-anycast-probation", "escalated-anycast-blip":
					// Never pollute SmartHybrid's self-healing cache with mode/split policy routes or
					// unconfirmed single-timeout/network-blip fallbacks.
				default:
					ttl := dpiAutoCacheTTL
					if finalRoute == RouteAnycastTunnel {
						ttl = tunnelAutoCacheTTL
					}
					_ = r.cache.RecordObservation(domain, finalRoute, finalReason, ttl)
				}
			}
		}
	}

	// Bidirectional relay with pooled 64 KiB buffers, ctx cancellation, and half-close safety.
	relayBidirectional(ctx, clientConn, upstream)
}

// HandleUDP routes a captured TUN UDP flow (applying RFC 9001 QUIC Initial SNI inspection,
// NetShield QUIC blocking, Content Shield QUIC-to-TCP fallback, DPI-Bypass, and bounded idle cleanup).
func (r *SmartRouter) HandleUDP(ctx context.Context, clientConn net.Conn, meta tun.FlowMeta) {
	defer clientConn.Close()

	r.mu.RLock()
	settings := r.settings
	splitRules := r.compiledSplit
	directFn := r.dialDirect
	tunnelFn := r.dialTunnel
	shieldEng := r.contentShield
	r.mu.RUnlock()

	if meta.DstIP.Is6() && settings.Mode == config.ModeFullAnycastPrivacy && settings.BlockIPv6Leaks {
		return
	}

	// Read first UDP datagram early using a pooled 64 KiB buffer so we can inspect QUIC v1/v2 Initial SNI.
	bufPtr := udpRelayBufPool.Get().(*[]byte)
	buf := *bufPtr
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := clientConn.Read(buf)
	if err != nil || n == 0 {
		udpRelayBufPool.Put(bufPtr)
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})
	firstPkt := buf[:n]

	domain := ""
	sniExtracted := ""
	var extraPkts [][]byte
	if meta.DstPort == 443 && dpi.IsQUICInitial(firstPkt) {
		sni, sErr := dpi.ExtractQUICInitialSNI(firstPkt)
		if sErr == nil && sni != "" {
			sniExtracted = dns.NormalizeDomain(sni)
			domain = sniExtracted
		} else if errors.Is(sErr, dpi.ErrNoSNIExtension) || errors.Is(sErr, dpi.ErrNotTLSClientHello) {
			// Post-Quantum ML-KEM QUIC Initial ClientHellos (>1200 bytes) split their CRYPTO frame
			// across 2+ UDP datagrams (especially with Chrome TLS extension permutation). Briefly
			// collect up to 4 sibling Initial datagrams to reassemble SNI losslessly.
			allPkts := make([][]byte, 1, 5)
			allPkts[0] = firstPkt
			extraBuf := make([]byte, 4096)
			deadline := time.Now().Add(80 * time.Millisecond)
			for len(extraPkts) < 4 {
				_ = clientConn.SetReadDeadline(deadline)
				m, rErr := clientConn.Read(extraBuf)
				if rErr != nil || m == 0 {
					break
				}
				cp := make([]byte, m)
				copy(cp, extraBuf[:m])
				extraPkts = append(extraPkts, cp)
				allPkts = append(allPkts, cp)
				if multiSNI, mErr := dpi.ExtractQUICInitialSNIMulti(allPkts); mErr == nil && multiSNI != "" {
					sniExtracted = dns.NormalizeDomain(multiSNI)
					domain = sniExtracted
					break
				}
			}
			_ = clientConn.SetReadDeadline(time.Time{})
		}
	}
	if sniExtracted != "" && r.dnsServer != nil && meta.DstIP.IsValid() && meta.DstIP != virtualSurrogateIP {
		r.dnsServer.Correlation().Record(meta.DstIP, sniExtracted, 5*time.Minute, false)
	}
	if domain == "" && r.dnsServer != nil && meta.DstIP.IsValid() && meta.DstIP != virtualSurrogateIP {
		if d, ok := r.dnsServer.Correlation().LookupIP(meta.DstIP); ok {
			domain = d
		}
	}

	// Shared Google Anycast IP defense: if SNI was NOT visible in the UDP packet(s) (e.g. a
	// Short Header packet from a pre-existing HTTP/3 session or an unreadable Initial) and this IP
	// was recently resolved for any YouTube Content Shield host, treat the UDP/443 flow as a
	// YouTube QUIC candidate so browsers fall back cleanly to TCP/443 where full ClientHello SNI
	// accurately distinguishes YouTube (Content Shield) from non-YouTube Google hosts (Direct).
	ytQUICHost := ""
	if shield.IsYouTubeFilteredHost(domain) {
		ytQUICHost = domain
	} else if sniExtracted == "" && meta.DstPort == 443 && r.dnsServer != nil && meta.DstIP.IsValid() && meta.DstIP != virtualSurrogateIP {
		if ytDom, ok := r.dnsServer.Correlation().FindDomainForIP(meta.DstIP, shield.IsYouTubeFilteredHost); ok {
			ytQUICHost = ytDom
			if domain == "" {
				domain = ytDom
			}
		}
	}

	var cachedRec DomainRecord
	var hasCached bool
	if domain != "" && r.cache != nil {
		cachedRec, hasCached = r.cache.Get(domain)
	}
	ytPinnedDirect := hasCached && cachedRec.Pinned && cachedRec.Route == RouteDirect
	if !ytPinnedDirect && ytQUICHost != "" && ytQUICHost != domain && r.cache != nil {
		if ytRec, ok := r.cache.Get(ytQUICHost); ok && ytRec.Pinned && ytRec.Route == RouteDirect {
			ytPinnedDirect = true
		}
	}

	netShieldActive := r.dnsServer != nil && settings.NetShield != config.NetShieldOff
	pinnedDirect := hasCached && cachedRec.Pinned && cachedRec.Route == RouteDirect

	// 1. Drop UDP to VirtualSurrogateIP (10.64.0.3) -> instantaneous TCP/443 HTTP/2 fallback to Surrogate server.
	if meta.DstIP == virtualSurrogateIP {
		udpRelayBufPool.Put(bufPtr)
		return
	}

	// 2. Browser DoQ (UDP/853) & DoH-over-QUIC (UDP/443) bypass guard.
	if netShieldActive && !pinnedDirect && settings.ContentShield.BlockBrowserDoH {
		if meta.DstPort == 853 ||
			(meta.DstPort == 443 && (shield.IsKnownBrowserDoHHost(domain) || (domain == "" && shield.IsKnownBrowserDoHIP(meta.DstIP)))) {
			label := domain
			if label == "" && meta.DstIP.IsValid() {
				label = meta.DstIP.String()
			}
			r.recordRecent(label, RouteBlocked, false, "doq-bypass-guard")
			udpRelayBufPool.Put(bufPtr)
			return
		}
	}

	// 3. NetShield QUIC/UDP enforcement.
	if netShieldActive && !pinnedDirect && domain != "" {
		if blocked, cat := r.dnsServer.NetShield().CheckBlocked(domain); blocked {
			if shieldEng != nil && shield.IsSurrogateHost(domain) && shieldEng.ShouldHandleSurrogate(domain, meta.EnsureProcessPath()) {
				udpRelayBufPool.Put(bufPtr)
				return
			}
			r.dnsServer.NetShield().RecordBlock(cat)
			r.recordRecent(domain, RouteBlocked, false, "netshield-quic:"+cat.String())
			udpRelayBufPool.Put(bufPtr)
			return
		}
	}

	// 4. YouTube Content Shield QUIC-to-TCP fallback in ALL 3 modes (including FullAnycastPrivacy!)
	//    so browsers never bypass YouTube ad-stripping via HTTP/3 QUIC.
	if netShieldActive && !ytPinnedDirect && meta.DstPort == 443 && shieldEng != nil && ytQUICHost != "" && shieldEng.ShouldInterceptYouTube(ytQUICHost, meta.EnsureProcessPath()) {
		udpRelayBufPool.Put(bufPtr)
		return
	}

	// 4b. Pre-existing QUIC 1-RTT Short-Header / 0-RTT session guard on UDP/443:
	//     If a browser kept an HTTP/3 QUIC session alive across a service start/restart (before
	//     DNS/SNI populated CorrelationTable), its first Wintun-captured UDP/443 packet is a
	//     non-Initial QUIC packet (Short Header 0x40..0x7F or Long Header 0-RTT/Handshake) with
	//     no visible SNI and unknown domain. Dropping this stale flow forces the browser to open
	//     a fresh connection (TCP/443 Content Shield for YouTube, or fresh QUIC Initial for other sites).
	if netShieldActive && meta.DstPort == 443 && sniExtracted == "" && domain == "" &&
		shieldEng != nil && shieldEng.IsReady() && settings.ContentShield.YouTubeAdBlock &&
		isNonInitialQUICPacket(firstPkt) {
		udpRelayBufPool.Put(bufPtr)
		return
	}

	decision, allowEscalate, reason := r.decideRoute(domain, meta, settings, cachedRec, hasCached, &splitRules)
	targetAddr := net.JoinHostPort(meta.DstIP.String(), strconv.Itoa(int(meta.DstPort)))

	// For UDP/443 QUIC Initial: apply QUIC DPI-Bypass ONLY for domains routed through DPI-Bypass
	// so uncensored Direct sites keep full native HTTP/3 QUIC performance without fallback stalls!
	if meta.DstPort == 443 && settings.DPI.Enabled && decision == RouteDpiBypass {
		action, processed := dpi.ProcessQUICInitial(firstPkt, settings.DPI.QuicHandling)
		if action == dpi.QUICActionDropFallback {
			if domain != "" {
				r.recordRecent(domain, RouteDpiBypass, false, "quic-drop-fallback")
			}
			udpRelayBufPool.Put(bufPtr)
			return
		}
		firstPkt = processed
	}

	var upstream net.Conn
	dialUDP := func(fn DialFunc) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return fn(dialCtx, "udp", targetAddr)
	}

	if decision == RouteAnycastTunnel && settings.Mode != config.ModeZeroVpnIpAccelerator && tunnelFn != nil {
		if settings.Mode == config.ModeSmartHybrid && !r.canAttemptTunnel() {
			decision = RouteDirect
			reason = "udp-tunnel-circuit-direct"
			upstream, err = dialUDP(directFn)
		} else {
			upstream, err = dialUDP(tunnelFn)
			if err != nil {
				r.recordTunnelFailure()
				if settings.Mode == config.ModeSmartHybrid && allowEscalate {
					decision = RouteDirect
					reason = "udp-recovered-direct"
					upstream, err = dialUDP(directFn)
				}
			} else {
				r.recordTunnelSuccess()
			}
		}
	} else {
		if decision == RouteAnycastTunnel && settings.Mode == config.ModeZeroVpnIpAccelerator {
			decision = RouteDirect
		}
		upstream, err = dialUDP(directFn)
	}
	if err != nil || upstream == nil {
		udpRelayBufPool.Put(bufPtr)
		return
	}
	defer upstream.Close()

	_, wErr := upstream.Write(firstPkt)
	udpRelayBufPool.Put(bufPtr)
	if wErr != nil {
		return
	}
	for _, pkt := range extraPkts {
		if _, ewErr := upstream.Write(pkt); ewErr != nil {
			return
		}
	}
	if domain != "" {
		r.recordRecent(domain, decision, false, reason)
	}

	idleTimeout := 45 * time.Second
	if meta.DstPort == 123 {
		idleTimeout = 15 * time.Second // NTP single-shot exchanges
	}
	relayUDPBidirectional(ctx, clientConn, upstream, idleTimeout)
}

// DecideRoute determines the initial route and whether Self-Healing escalation is permitted.
func (r *SmartRouter) DecideRoute(domain string, meta tun.FlowMeta, s config.Settings) (RouteDecision, bool, string) {
	var cachedRec DomainRecord
	var hasCached bool
	if domain != "" && r.cache != nil {
		cachedRec, hasCached = r.cache.Get(domain)
	}
	compiled := compileSplitTunnel(s.SplitTunnel)
	return r.decideRoute(domain, meta, s, cachedRec, hasCached, &compiled)
}

func (r *SmartRouter) decideRoute(
	domain string,
	meta tun.FlowMeta,
	s config.Settings,
	cachedRec DomainRecord,
	hasCached bool,
	splitRules *compiledSplitTunnel,
) (RouteDecision, bool, string) {
	// 1. Pinned 1-click user override always wins (except ZeroVpnIp forbids tunnel).
	if hasCached && cachedRec.Pinned {
		if cachedRec.Route == RouteAnycastTunnel && s.Mode == config.ModeZeroVpnIpAccelerator {
			return RouteDpiBypass, false, "zero-vpn-clamped"
		}
		return cachedRec.Route, false, "user-override"
	}

	// 2. Per-app / CIDR / Domain Split Tunneling rules (pre-compiled, zero per-flow parse).
	splitMatched := splitRules != nil && splitRules.match(domain, meta)
	if s.SplitTunnel.Mode == config.SplitTunnelExclude && splitMatched {
		return RouteDirect, false, "split-exclude"
	}
	if s.SplitTunnel.Mode == config.SplitTunnelInclude && s.Mode == config.ModeFullAnycastPrivacy {
		if splitMatched {
			return RouteAnycastTunnel, false, "split-include"
		}
		return RouteDirect, false, "split-not-included"
	}

	// 3. Mode-specific policy.
	switch s.Mode {
	case config.ModeFullAnycastPrivacy:
		return RouteAnycastTunnel, false, "full-anycast"

	case config.ModeZeroVpnIpAccelerator:
		if domain != "" && r.catalog.Match(domain) {
			return RouteDirect, false, "residential-catalog"
		}
		if hasCached && cachedRec.Route == RouteDpiBypass {
			// Allow falling back to plain Direct if a server rejects fragmented ClientHellos.
			return RouteDpiBypass, true, "cached-dpi"
		}
		if domain != "" && r.dnsServer != nil && r.dnsServer.Correlation().WasPoisoned(domain) {
			return RouteDpiBypass, true, "dns-poisoned-dpi"
		}
		// Never escalate to VPN/WARP in ZeroVpnIpAccelerator mode!
		return RouteDirect, true, "zero-vpn-direct"

	default: // SmartHybrid
		if domain != "" && r.catalog.Match(domain) {
			return RouteDirect, false, "residential-catalog"
		}
		if domain != "" && isYouTubeMediaHost(domain) {
			if r.youtubeControlUsesTunnel() {
				if !r.peekCanAttemptTunnel() {
					if s.DPI.Enabled {
						return RouteDpiBypass, true, "tunnel-circuit-bypass-dpi"
					}
					return RouteDirect, true, "tunnel-circuit-bypass-direct"
				}
				return RouteAnycastTunnel, true, "youtube-media-affinity"
			}
			if hasCached && cachedRec.Route == RouteDpiBypass {
				return RouteDpiBypass, true, "cached-dpi"
			}
			return RouteDirect, true, "smart-direct"
		}
		if hasCached {
			if cachedRec.Route == RouteDpiBypass {
				return RouteDpiBypass, true, "cached-dpi"
			}
			if cachedRec.Route == RouteAnycastTunnel {
				if !r.peekCanAttemptTunnel() {
					// Dead/throttled tunnel circuit breaker open: skip dead tunnel and use DPI-Bypass/Direct immediately!
					if s.DPI.Enabled {
						return RouteDpiBypass, true, "tunnel-circuit-bypass-dpi"
					}
					return RouteDirect, true, "tunnel-circuit-bypass-direct"
				}
				// Always permit fallback out of unpinned cached AnycastTunnel if tunnel times out!
				return RouteAnycastTunnel, true, "cached-tunnel"
			}
		}
		if domain != "" && r.dnsServer != nil && r.dnsServer.Correlation().WasPoisoned(domain) {
			return RouteDpiBypass, true, "dns-poisoned-escalate"
		}
		return RouteDirect, true, "smart-direct"
	}
}

func (r *SmartRouter) altTargetAddrs(domain string, meta tun.FlowMeta) []string {
	if domain == "" || r.dnsServer == nil || !meta.DstIP.IsValid() {
		return nil
	}
	ips := r.dnsServer.Correlation().LookupDomainIPs(domain)
	if len(ips) == 0 {
		return nil
	}
	port := strconv.Itoa(int(meta.DstPort))
	var sameFam, fallbackV4 []string
	for _, ip := range ips {
		if ip == meta.DstIP || ip == virtualSurrogateIP {
			continue
		}
		if ip.Is4() == meta.DstIP.Is4() {
			if len(sameFam) < 2 {
				sameFam = append(sameFam, net.JoinHostPort(ip.String(), port))
			}
		} else if meta.DstIP.Is6() && ip.Is4() {
			if len(fallbackV4) < 2 {
				fallbackV4 = append(fallbackV4, net.JoinHostPort(ip.String(), port))
			}
		}
	}
	// If the flow targeted IPv6 on an IPv4-only physical NIC, prioritize correlated IPv4 first!
	if meta.DstIP.Is6() && !r.physicalIPv6.Load() && len(fallbackV4) > 0 {
		return append(fallbackV4, sameFam...)
	}
	return append(sameFam, fallbackV4...)
}

func (r *SmartRouter) dialWithSelfHealing(
	ctx context.Context,
	targetAddr string,
	altAddrs []string,
	domain string,
	initialPayload []byte,
	isTLS bool,
	initialRoute RouteDecision,
	allowEscalate bool,
	initialReason string,
	s config.Settings,
	directFn DialFunc,
	tunnelFn DialFunc,
) (net.Conn, RouteDecision, string, error) {
	isHTTP := !isTLS && dpi.IsHTTPRequest(initialPayload)
	// Safe to speculatively race on silent-drop only for side-effect-free TLS ClientHello
	// or idempotent HTTP GET/HEAD requests (never duplicate HTTP POST/PUT/DELETE!).
	canSpeculativeHedge := isTLS || (isHTTP && isIdempotentHTTP(initialPayload))

	tryDPIBypass := func(aggressive bool) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		conn, err := hedgedTCPDial(dialCtx, directFn, targetAddr, altAddrs...)
		if err != nil {
			return nil, err
		}
		if len(initialPayload) > 0 {
			if _, _, wErr := dpi.WriteInitialPayloadWithBypassStrategy(conn, initialPayload, s.DPI, aggressive); wErr != nil {
				_ = conn.Close()
				return nil, wErr
			}
			wrapped, _, vErr := verifyNotResetByDPI(conn, isTLS, isHTTP, 550*time.Millisecond)
			if vErr != nil {
				_ = conn.Close()
				return nil, vErr
			}
			return wrapped, nil
		}
		return conn, nil
	}

	tryDPIAdaptive := func() (net.Conn, string, error) {
		conn, err := tryDPIBypass(false)
		if err == nil {
			return conn, "escalated-dpi-bypass", nil
		}
		// Adaptive DPI Escalation Ladder: if standard split resets on TLS, try aggressive 1-byte + 2-byte SNI fragmentation.
		if isTLS && len(initialPayload) > 0 && ctx.Err() == nil {
			if aggConn, aggErr := tryDPIBypass(true); aggErr == nil {
				return aggConn, "escalated-dpi-aggressive", nil
			}
		}
		return nil, "", err
	}

	tryTunnel := func() (net.Conn, error) {
		if s.Mode == config.ModeZeroVpnIpAccelerator || tunnelFn == nil {
			return nil, errors.New("tunnel unavailable in current mode")
		}
		if s.Mode == config.ModeSmartHybrid && !r.canAttemptTunnel() {
			return nil, errors.New("tunnel circuit open")
		}
		dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		conn, err := tunnelFn(dialCtx, "tcp", targetAddr)
		if err != nil {
			r.recordTunnelFailure()
			return nil, err
		}
		r.recordTunnelSuccess()
		if len(initialPayload) > 0 {
			if _, wErr := conn.Write(initialPayload); wErr != nil {
				_ = conn.Close()
				return nil, wErr
			}
		}
		return conn, nil
	}

	tryDirectVerified := func(dialTimeout, verifyWait time.Duration) (net.Conn, bool, bool, error) {
		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		conn, err := hedgedTCPDial(dialCtx, directFn, targetAddr, altAddrs...)
		cancel()
		if err != nil {
			return nil, true, isTimeoutError(err), err
		}
		if len(initialPayload) == 0 {
			return conn, false, false, nil
		}
		if _, wErr := conn.Write(initialPayload); wErr != nil {
			_ = conn.Close()
			return nil, false, isTimeoutError(wErr), wErr
		}
		if verifyWait <= 0 {
			return conn, false, false, nil
		}
		wrapped, timedOut, vErr := verifyNotResetByDPI(conn, isTLS, isHTTP, verifyWait)
		if vErr != nil {
			_ = conn.Close()
			return nil, false, false, vErr
		}
		return wrapped, false, timedOut, nil
	}

	// Attempt 1: initial route decision.
	var firstErr error
	directDialFailed := false
	dpiAlreadyTried := false
	switch initialRoute {
	case RouteAnycastTunnel:
		conn, err := tryTunnel()
		if err == nil {
			return conn, RouteAnycastTunnel, initialReason, nil
		}
		firstErr = err

	case RouteDpiBypass:
		conn, reason, err := tryDPIAdaptive()
		if err == nil {
			if reason == "escalated-dpi-aggressive" && initialReason == "cached-dpi" {
				return conn, RouteDpiBypass, reason, nil
			}
			return conn, RouteDpiBypass, initialReason, nil
		}
		firstErr = err

	default: // RouteDirect
		dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		conn, err := hedgedTCPDial(dialCtx, directFn, targetAddr, altAddrs...)
		cancel()
		if err != nil {
			directDialFailed = true
			firstErr = err
			if isTimeoutError(err) {
				r.recordDirectDialTimeout(domain)
				// TCP SYN timeout happens before ClientHello is ever sent — DPI-Bypass cannot fix
				// a SYN drop. Perform one clean Direct retry before ever considering escalation!
				if allowEscalate && ctx.Err() == nil {
					retryWait := 600 * time.Millisecond
					if s.DPI.Enabled && canSpeculativeHedge {
						retryWait = 1250 * time.Millisecond
					}
					rConn, rDialFail, rTimedOut, rErr := tryDirectVerified(3500*time.Millisecond, retryWait)
					if rErr == nil {
						if !rTimedOut || !s.DPI.Enabled || !canSpeculativeHedge {
							return rConn, RouteDirect, "direct-retry-ok", nil
						}
						dpiAlreadyTried = true
						raceConn, raceRoute, raceReason, raceErr := r.raceDirectVsDPIBypass(
							ctx, rConn, targetAddr, altAddrs, initialPayload, isTLS, isHTTP, s.DPI, directFn,
						)
						if raceErr == nil && raceConn != nil {
							if raceRoute == RouteDpiBypass && r.logger != nil {
								r.logger.Info("router", "self-healed %s: silent-drop Direct -> DPI-Bypass", domain)
							}
							return raceConn, raceRoute, raceReason, nil
						}
						directDialFailed = false
						firstErr = raceErr
					} else {
						directDialFailed = rDialFail
						firstErr = rErr
						if rDialFail && isTimeoutError(rErr) {
							r.recordDirectDialTimeout(domain)
						}
					}
				}
			}
		} else if len(initialPayload) == 0 {
			return conn, RouteDirect, initialReason, nil
		} else if _, wErr := conn.Write(initialPayload); wErr != nil {
			_ = conn.Close()
			firstErr = wErr
		} else if !allowEscalate {
			return conn, RouteDirect, initialReason, nil
		} else {
			// Check for immediate ISP RST/FIN OR silent-drop DPI blackholing (1250ms window avoids
			// false-positive silent-drop races on ~230ms-RTT origins with a single retransmitted packet).
			waitDur := 600 * time.Millisecond
			if s.DPI.Enabled && canSpeculativeHedge {
				waitDur = 1250 * time.Millisecond
			}
			wrapped, timedOut, vErr := verifyNotResetByDPI(conn, isTLS, isHTTP, waitDur)
			if vErr == nil && !timedOut {
				return wrapped, RouteDirect, initialReason, nil
			}
			if vErr != nil {
				// Immediate RST/EOF right after ClientHello/HTTP request -> escalate right away!
				_ = conn.Close()
				firstErr = vErr
			} else if timedOut && s.DPI.Enabled && canSpeculativeHedge {
				// Direct got 0 bytes in 1250ms -> could be silent-drop SNI DPI OR a slow legitimate server.
				// Speculatively race DPI-Bypass while keeping Direct open so slow servers never break!
				dpiAlreadyTried = true
				raceConn, raceRoute, raceReason, raceErr := r.raceDirectVsDPIBypass(
					ctx, conn, targetAddr, altAddrs, initialPayload, isTLS, isHTTP, s.DPI, directFn,
				)
				if raceErr == nil && raceConn != nil {
					if raceRoute == RouteDpiBypass && r.logger != nil {
						r.logger.Info("router", "self-healed %s: silent-drop Direct -> DPI-Bypass", domain)
					}
					return raceConn, raceRoute, raceReason, nil
				}
				firstErr = raceErr
			} else {
				// Non-TLS or non-idempotent slow request: continue with Direct conn untouched.
				return conn, RouteDirect, initialReason, nil
			}
		}
	}

	if !allowEscalate {
		return nil, initialRoute, initialReason, firstErr
	}

	// Bidirectional recovery in SmartHybrid: if an unpinned cached AnycastTunnel failed,
	// test plain Direct FIRST (so uncensored domains return cleanly to residential IP and evict
	// the stale tunnel entry) before falling back to DPI-Bypass!
	if initialRoute == RouteAnycastTunnel && s.Mode == config.ModeSmartHybrid {
		dirConn, _, dirTimedOut, dirErr := tryDirectVerified(4*time.Second, 1250*time.Millisecond)
		if dirErr == nil {
			if !dirTimedOut || !canSpeculativeHedge {
				if r.logger != nil {
					r.logger.Info("router", "recovered %s: AnycastTunnel -> Direct", domain)
				}
				return dirConn, RouteDirect, "recovered-from-tunnel", nil
			}
			_ = dirConn.Close()
		}
		if s.DPI.Enabled {
			if dpiConn, _, dpiErr := tryDPIAdaptive(); dpiErr == nil {
				if r.logger != nil {
					r.logger.Info("router", "recovered %s: AnycastTunnel -> DPI-Bypass", domain)
				}
				return dpiConn, RouteDpiBypass, "recovered-from-tunnel", nil
			}
		}
		return nil, initialRoute, initialReason, firstErr
	}

	// Bidirectional recovery from unpinned cached DPI-Bypass: if DPI-Bypass failed (e.g., server
	// rejects split TLS records or transient timeout), ALWAYS verify plain Direct BEFORE ever
	// escalating to Cloudflare WARP VPN!
	if initialRoute == RouteDpiBypass {
		dirConn, dirDialFail, dirTimedOut, dirErr := tryDirectVerified(4*time.Second, 1250*time.Millisecond)
		if dirErr == nil {
			if !dirTimedOut || !canSpeculativeHedge || s.Mode == config.ModeZeroVpnIpAccelerator {
				if r.logger != nil {
					r.logger.Info("router", "recovered %s: DPI-Bypass -> Direct", domain)
				}
				return dirConn, RouteDirect, "recovered-from-dpi", nil
			}
			_ = dirConn.Close()
			firstErr = context.DeadlineExceeded
		} else {
			directDialFailed = dirDialFail
			firstErr = dirErr
			if dirDialFail && isTimeoutError(dirErr) {
				r.recordDirectDialTimeout(domain)
			}
		}
	}

	// Self-Healing Escalation Step 2: Direct -> Adaptive DPI-Bypass (preserves 100% residential IP!).
	// Only attempt DPI-Bypass when TCP actually connected (directDialFailed == false): TLS/HTTP
	// payload splitting cannot bypass a TCP SYN drop, and retrying TCP under DPI-Bypass would
	// falsely tag healthy domains as DpiBypass whenever a transient SYN drop clears!
	if initialRoute == RouteDirect && !directDialFailed && !dpiAlreadyTried && s.DPI.Enabled {
		if dpiConn, dpiReason, dpiErr := tryDPIAdaptive(); dpiErr == nil {
			if r.logger != nil {
				r.logger.Info("router", "self-healed %s: Direct -> DPI-Bypass (%s)", domain, dpiReason)
			}
			return dpiConn, RouteDpiBypass, dpiReason, nil
		}
	}

	// Self-Healing Escalation Step 3: AnycastTunnel (SmartHybrid only; respects circuit breaker +
	// anti-false-VPN hysteresis + YouTube media IP-affinity so transient TCP glitches never hijack
	// healthy sites or IP-bound googlevideo.com streams onto WARP and trigger HTTP 403 errors!).
	ytMediaDirectPinned := domain != "" && isYouTubeMediaHost(domain) && !r.youtubeControlUsesTunnel()
	if s.Mode == config.ModeSmartHybrid && tunnelFn != nil && !ytMediaDirectPinned && r.peekCanAttemptTunnel() {
		recentlyDirect := domain != "" && r.wasRecentlyDirectOK(domain)
		blipActive := isTimeoutError(firstErr) && r.isNetworkBlipActive()
		streak := 1
		if domain != "" {
			streak = r.recordEscalationFailure(domain)
		}

		// Guardrail 1: Never flip a domain that recently succeeded over Direct onto Cloudflare WARP
		// on a single transient failure — require >= 2 consecutive failures within 90s first.
		if recentlyDirect && streak < 2 {
			if r.logger != nil {
				r.logger.Debug("router", "suppressed 1st AnycastTunnel escalation for recently-Direct domain %s (%v)", domain, firstErr)
			}
			return nil, initialRoute, initialReason, firstErr
		}

		if tunConn, tunErr := tryTunnel(); tunErr == nil {
			reason := "escalated-anycast-tunnel"
			if blipActive {
				reason = "escalated-anycast-blip"
			} else if directDialFailed && isTimeoutError(firstErr) && streak < 2 {
				// First-ever pure TCP connect timeout on an unseen domain may be a transient SYN
				// drop: serve this flow via tunnel, but don't cache AnycastTunnel until confirmed.
				reason = "escalated-anycast-probation"
			}
			if r.logger != nil {
				r.logger.Info("router", "self-healed %s: escalated to Engine B AnycastTunnel (%s)", domain, reason)
			}
			return tunConn, RouteAnycastTunnel, reason, nil
		}
	}

	return nil, initialRoute, initialReason, firstErr
}

// raceDirectVsDPIBypass keeps the already-open Direct connection listening for slow server bytes
// while speculatively opening a DPI-Bypass connection in parallel. Whichever receives valid
// server bytes first wins cleanly, catching silent-drop SNI DPI without breaking slow servers.
func (r *SmartRouter) raceDirectVsDPIBypass(
	ctx context.Context,
	directConn net.Conn,
	targetAddr string,
	altAddrs []string,
	initialPayload []byte,
	isTLS bool,
	isHTTP bool,
	dpiCfg config.DpiConfig,
	directFn DialFunc,
) (net.Conn, RouteDecision, string, error) {
	type winner struct {
		conn     net.Conn
		route    RouteDecision
		reason   string
		timedOut bool
		err      error
	}

	raceCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	ch := make(chan winner, 2)
	var claimed atomic.Bool

	// Branch A: continue waiting on the existing Direct connection.
	go func() {
		buf := make([]byte, 2048)
		_ = directConn.SetReadDeadline(time.Now().Add(2300 * time.Millisecond))
		n, err := directConn.Read(buf)
		_ = directConn.SetReadDeadline(time.Time{})
		if n > 0 {
			wrapped := &prependReaderConn{Conn: directConn, prefix: buf[:n]}
			if claimed.CompareAndSwap(false, true) {
				ch <- winner{conn: wrapped, route: RouteDirect, reason: "slow-direct"}
			} else {
				_ = directConn.Close()
			}
			return
		}
		isTimeout := false
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			isTimeout = true
		}
		ch <- winner{conn: directConn, route: RouteDirect, timedOut: isTimeout, err: err}
	}()

	// Branch B: speculative DPI-Bypass (standard split, falling back to aggressive TLS split if RST).
	go func() {
		attempt := func(aggressive bool) (net.Conn, string, error) {
			c, err := hedgedTCPDial(raceCtx, directFn, targetAddr, altAddrs...)
			if err != nil {
				return nil, "", err
			}
			if _, _, wErr := dpi.WriteInitialPayloadWithBypassStrategy(c, initialPayload, dpiCfg, aggressive); wErr != nil {
				_ = c.Close()
				return nil, "", wErr
			}
			buf := make([]byte, 2048)
			_ = c.SetReadDeadline(time.Now().Add(1800 * time.Millisecond))
			n, rErr := c.Read(buf)
			_ = c.SetReadDeadline(time.Time{})
			if n > 0 {
				reason := "escalated-dpi-silent-drop"
				if aggressive {
					reason = "escalated-dpi-aggressive"
				}
				return &prependReaderConn{Conn: c, prefix: buf[:n]}, reason, nil
			}
			_ = c.Close()
			if rErr == nil {
				rErr = io.EOF
			}
			return nil, "", rErr
		}

		c, reason, err := attempt(false)
		if err != nil && isTLS && raceCtx.Err() == nil && !claimed.Load() {
			c, reason, err = attempt(true)
		}
		if err == nil && c != nil {
			if claimed.CompareAndSwap(false, true) {
				ch <- winner{conn: c, route: RouteDpiBypass, reason: reason}
			} else {
				_ = c.Close()
			}
			return
		}
		ch <- winner{route: RouteDpiBypass, err: err}
	}()

	var directTimedOut bool
	var lastErr error
	for i := 0; i < 2; i++ {
		select {
		case res := <-ch:
			if res.err == nil && res.conn != nil {
				cancel()
				if res.route == RouteDpiBypass {
					// Interrupt Branch A's blocking Read immediately so Direct socket closes promptly.
					_ = directConn.Close()
				}
				return res.conn, res.route, res.reason, nil
			}
			if res.route == RouteDirect && res.timedOut {
				directTimedOut = true
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-raceCtx.Done():
			_ = directConn.Close()
			return nil, RouteDirect, "", raceCtx.Err()
		}
	}

	// Both failed/timed out without bytes -> close Direct and let Step 3 (AnycastTunnel) try.
	_ = directConn.Close()
	if directTimedOut && lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, RouteDirect, "", lastErr
}

func isIdempotentHTTP(p []byte) bool {
	return len(p) >= 4 && (string(p[:4]) == "GET " || (len(p) >= 5 && string(p[:5]) == "HEAD "))
}

// prependReaderConn replays already-peeked initial server or client bytes losslessly.
type prependReaderConn struct {
	net.Conn
	prefix []byte
}

func (p *prependReaderConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// verifyNotResetByDPI waits briefly for an immediate ISP middlebox TCP RST/FIN right after
// sending a TLS ClientHello or HTTP request. Returns (wrappedConn, timedOut, err).
func verifyNotResetByDPI(conn net.Conn, isTLS, isHTTP bool, wait time.Duration) (net.Conn, bool, error) {
	if !isTLS && !isHTTP {
		return conn, false, nil
	}
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})

	if n > 0 {
		return &prependReaderConn{Conn: conn, prefix: buf[:n]}, false, nil
	}
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return conn, true, nil
		}
		// Immediate EOF or TCP RST right after ClientHello/HTTP Host = DPI interference!
		return nil, false, err
	}
	return conn, false, nil
}

// isServerSpeaksFirstPort identifies plaintext banner protocols where the server transmits first
// (peeking the client socket would add pure dead latency before dialing).
func isServerSpeaksFirstPort(port uint16) bool {
	switch port {
	case 21, 22, 25, 110, 143, 587, 3306:
		return true
	default:
		return false
	}
}

func isWebOrTLSPort(port uint16) bool {
	switch port {
	case 80, 443, 465, 853, 993, 995, 8080, 8443:
		return true
	default:
		return false
	}
}

func (r *SmartRouter) isContentShieldCandidateIP(ip netip.Addr, s config.Settings) bool {
	if !ip.IsValid() || r.dnsServer == nil {
		return false
	}
	corr := r.dnsServer.Correlation()
	if s.ContentShield.YouTubeAdBlock {
		if _, ok := corr.FindDomainForIP(ip, shield.IsYouTubeFilteredHost); ok {
			return true
		}
	}
	if s.ContentShield.StealthSurrogates {
		if _, ok := corr.FindDomainForIP(ip, shield.IsSurrogateHost); ok {
			return true
		}
	}
	return false
}

// isYouTubeMediaHost reports whether domain is a YouTube media CDN hostname whose signed
// videoplayback URLs are cryptographically bound to the client IP that fetched www.youtube.com.
func isYouTubeMediaHost(domain string) bool {
	d := dns.NormalizeDomain(domain)
	return d == "googlevideo.com" ||
		strings.HasSuffix(d, ".googlevideo.com") ||
		strings.HasSuffix(d, ".c.youtube.com")
}

// youtubeControlUsesTunnel reports whether YouTube's primary control/HTML host is currently
// routed via Engine B AnycastTunnel so SmartHybrid keeps media CDN egress IP aligned.
func (r *SmartRouter) youtubeControlUsesTunnel() bool {
	if r.cache == nil {
		return false
	}
	for _, h := range []string{"www.youtube.com", "m.youtube.com", "music.youtube.com"} {
		if rec, ok := r.cache.Get(h); ok && rec.Route == RouteAnycastTunnel {
			return true
		}
	}
	return false
}

func peekInitialPayloadForPort(conn net.Conn, dstPort uint16) ([]byte, bool) {
	if isServerSpeaksFirstPort(dstPort) {
		return nil, false
	}
	wait := 60 * time.Millisecond
	if isWebOrTLSPort(dstPort) {
		wait = 250 * time.Millisecond
	}
	return peekInitialPayloadWithStatus(conn, wait)
}

func peekInitialPayload(conn net.Conn, wait time.Duration) []byte {
	payload, _ := peekInitialPayloadWithStatus(conn, wait)
	return payload
}

// peekInitialPayloadWithContext waits up to wait (or until ctx cancellation / client close)
// for the first client bytes on a client-speaks-first TLS port and reassembles full TLS records.
func peekInitialPayloadWithContext(ctx context.Context, conn net.Conn, wait time.Duration) ([]byte, bool) {
	if ctx != nil && ctx.Err() != nil {
		return nil, true
	}
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	var done chan struct{}
	var watchDone chan struct{}
	if ctx != nil && ctx.Done() != nil {
		done = make(chan struct{})
		watchDone = make(chan struct{})
		go func() {
			defer close(watchDone)
			select {
			case <-ctx.Done():
				_ = conn.SetReadDeadline(time.Unix(1, 0))
			case <-done:
			}
		}()
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if done != nil {
		close(done)
		<-watchDone
	}
	if n <= 0 {
		_ = conn.SetReadDeadline(time.Time{})
		if ctx != nil && ctx.Err() != nil {
			return nil, true
		}
		if err != nil && !isTimeoutError(err) {
			return nil, true
		}
		return nil, false
	}
	return finishPeekTLSRecord(conn, buf, n, err), false
}

// peekInitialPayloadWithStatus reads the initial client payload and reports whether the client
// socket already closed/errored before sending any bytes. If the payload begins with a TLS
// Handshake record (0x16 0x03 0x00..0x04), it loops briefly to reassemble the complete TLS record
// across multiple TCP segments (required for Post-Quantum ML-KEM TLS 1.3 ClientHellos > 1460 bytes).
func peekInitialPayloadWithStatus(conn net.Conn, wait time.Duration) ([]byte, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if n <= 0 {
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil && !isTimeoutError(err) {
			return nil, true
		}
		return nil, false
	}
	return finishPeekTLSRecord(conn, buf, n, err), false
}

func finishPeekTLSRecord(conn net.Conn, buf []byte, n int, err error) []byte {
	const contWindow = 500 * time.Millisecond
	contDeadline := time.Now().Add(contWindow)

	// Handle tiny 1..4-byte first TCP segments starting a TLS handshake record so we always
	// read the full 5-byte TLS record header before calculating the expected record length.
	if err == nil && n > 0 && n < 5 && buf[0] == 0x16 {
		_ = conn.SetReadDeadline(contDeadline)
		for n < 5 {
			m, rErr := conn.Read(buf[n:5])
			if m > 0 {
				n += m
			}
			if rErr != nil {
				err = rErr
				break
			}
		}
	}

	// Reassemble multi-segment TLS handshake records (e.g. Chrome/Edge X25519MLKEM768 ClientHello).
	if err == nil && n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
		recLen := int(binary.BigEndian.Uint16(buf[3:5]))
		want := 5 + recLen
		const maxTLSRecord = 16389 // 5-byte header + 16384-byte max TLSPlaintext fragment
		if want > maxTLSRecord {
			want = maxTLSRecord
		}
		if n < want {
			if want > len(buf) {
				bigger := make([]byte, want)
				copy(bigger, buf[:n])
				buf = bigger
			}
			_ = conn.SetReadDeadline(contDeadline)
			for n < want {
				m, rErr := conn.Read(buf[n:want])
				if m > 0 {
					n += m
				}
				if rErr != nil {
					break
				}
			}
		}
	}

	_ = conn.SetReadDeadline(time.Time{})
	return buf[:n]
}

// makeShieldUpstreamDialers builds an ordered self-healing chain of TCP dialers for Content
// Shield's upstream TLS connections:
//   - FullAnycastPrivacy: strictly Engine B tunnel only (zero residential IP leak).
//   - ZeroVpnIpAccelerator: Direct -> DPI-Bypass (strictly zero VPN egress).
//   - SmartHybrid: prefers working hedged Direct/DPI-Bypass with automatic recovery out of a dead
//     cached AnycastTunnel so YouTube NEVER deadlocks on a throttled WireGuard UDP endpoint.
func (r *SmartRouter) makeShieldUpstreamDialers(
	decision RouteDecision,
	allowEscalate bool,
	s config.Settings,
	directFn DialFunc,
	tunnelFn DialFunc,
	altAddrs []string,
) []shield.UpstreamDialFunc {
	hedgedDirect := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return hedgedTCPDial(ctx, directFn, addr, altAddrs...)
	}
	dpiDialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := hedgedTCPDial(ctx, directFn, addr, altAddrs...)
		if err != nil {
			return nil, err
		}
		if s.DPI.Enabled {
			return &dpiWriteFirstConn{Conn: conn, cfg: s.DPI}, nil
		}
		return conn, nil
	}
	trackedTunnel := func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Evaluate circuit-breaker health dynamically per request in SmartHybrid so persistent
		// HTTP/2 connections recover automatically as soon as the tunnel becomes healthy again.
		if s.Mode == config.ModeSmartHybrid && !r.canAttemptTunnel() {
			return nil, errors.New("tunnel circuit open")
		}
		conn, err := tunnelFn(ctx, network, addr)
		if err != nil {
			r.recordTunnelFailure()
			return nil, err
		}
		r.recordTunnelSuccess()
		return conn, nil
	}

	var out []shield.UpstreamDialFunc
	switch decision {
	case RouteAnycastTunnel:
		if s.Mode == config.ModeFullAnycastPrivacy && tunnelFn != nil {
			// FullAnycastPrivacy strictly forbids direct residential fallback!
			out = append(out, trackedTunnel)
		} else if s.Mode != config.ModeZeroVpnIpAccelerator && tunnelFn != nil {
			// SmartHybrid: try tunnel when circuit is healthy, and ALWAYS keep DPI-Bypass + Direct fallbacks!
			out = append(out, trackedTunnel)
			if allowEscalate {
				if s.DPI.Enabled {
					out = append(out, dpiDialer)
				}
				out = append(out, hedgedDirect)
			}
		} else {
			if s.DPI.Enabled {
				out = append(out, dpiDialer)
			}
			out = append(out, hedgedDirect)
		}
	case RouteDpiBypass:
		out = append(out, dpiDialer)
		out = append(out, hedgedDirect)
		if allowEscalate && s.Mode == config.ModeSmartHybrid && tunnelFn != nil {
			out = append(out, trackedTunnel)
		}
	default: // RouteDirect
		out = append(out, hedgedDirect)
		if allowEscalate && s.DPI.Enabled {
			out = append(out, dpiDialer)
		}
		if allowEscalate && s.Mode == config.ModeSmartHybrid && tunnelFn != nil {
			out = append(out, trackedTunnel)
		}
	}
	return out
}

func (r *SmartRouter) recordTunnelFailure() {
	r.tunHealthMu.Lock()
	r.tunConsecFails++
	if r.tunHalfOpenProbing || r.tunConsecFails >= 2 {
		r.tunCircuitOpenTil = time.Now().Add(20 * time.Second)
		r.tunHalfOpenProbing = false
	}
	r.tunHealthMu.Unlock()
}

func (r *SmartRouter) recordTunnelSuccess() {
	r.tunHealthMu.Lock()
	r.tunConsecFails = 0
	r.tunCircuitOpenTil = time.Time{}
	r.tunHalfOpenProbing = false
	r.tunHealthMu.Unlock()
}

// peekCanAttemptTunnel reports whether the circuit breaker would currently admit a tunnel
// attempt without claiming the half-open probe slot.
func (r *SmartRouter) peekCanAttemptTunnel() bool {
	r.tunHealthMu.Lock()
	defer r.tunHealthMu.Unlock()
	if r.tunCircuitOpenTil.IsZero() {
		return true
	}
	if time.Now().Before(r.tunCircuitOpenTil) {
		return false
	}
	return !r.tunHalfOpenProbing
}

// canAttemptTunnel implements a half-open circuit breaker: closed normally, open for 20s after
// 2 consecutive failures, and admits a single probe flow once cooldown elapses.
func (r *SmartRouter) canAttemptTunnel() bool {
	r.tunHealthMu.Lock()
	defer r.tunHealthMu.Unlock()
	if r.tunCircuitOpenTil.IsZero() {
		return true
	}
	if time.Now().Before(r.tunCircuitOpenTil) {
		return false
	}
	if r.tunHalfOpenProbing {
		return false
	}
	r.tunHalfOpenProbing = true
	return true
}

func (r *SmartRouter) isTunnelCircuitOpen() bool {
	r.tunHealthMu.Lock()
	open := !r.tunCircuitOpenTil.IsZero() && time.Now().Before(r.tunCircuitOpenTil)
	r.tunHealthMu.Unlock()
	return open
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (r *SmartRouter) recordDirectSuccess(domain string) {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return
	}
	now := time.Now()
	r.healthMu.Lock()
	if len(r.directOK) >= 2048 {
		for k, ts := range r.directOK {
			if now.Sub(ts) >= directOKTTL {
				delete(r.directOK, k)
			}
		}
		if len(r.directOK) >= 2048 {
			removed := 0
			for k := range r.directOK {
				delete(r.directOK, k)
				removed++
				if removed >= 256 {
					break
				}
			}
		}
	}
	r.directOK[d] = now
	delete(r.escalateFailures, d)
	r.healthMu.Unlock()
}

func (r *SmartRouter) wasRecentlyDirectOK(domain string) bool {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return false
	}
	now := time.Now()
	r.healthMu.Lock()
	ts, ok := r.directOK[d]
	if ok && now.Sub(ts) >= directOKTTL {
		delete(r.directOK, d)
		ok = false
	}
	r.healthMu.Unlock()
	return ok
}

func (r *SmartRouter) recordEscalationFailure(domain string) int {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return 1
	}
	now := time.Now()
	r.healthMu.Lock()
	if len(r.escalateFailures) >= 1024 {
		for k, v := range r.escalateFailures {
			if now.Sub(v.lastAt) >= escalationStreakWindow {
				delete(r.escalateFailures, k)
			}
		}
		if len(r.escalateFailures) >= 1024 {
			removed := 0
			for k := range r.escalateFailures {
				delete(r.escalateFailures, k)
				removed++
				if removed >= 128 {
					break
				}
			}
		}
	}
	st := r.escalateFailures[d]
	if now.Sub(st.lastAt) > escalationStreakWindow {
		st.count = 1
	} else {
		st.count++
	}
	st.lastAt = now
	r.escalateFailures[d] = st
	r.healthMu.Unlock()
	return st.count
}

func (r *SmartRouter) recordDirectDialTimeout(domain string) {
	d := dns.NormalizeDomain(domain)
	now := time.Now()
	cutoff := now.Add(-networkBlipWindow)
	r.healthMu.Lock()
	kept := r.recentDialTimeouts[:0]
	for _, ev := range r.recentDialTimeouts {
		if ev.at.After(cutoff) {
			kept = append(kept, ev)
		}
	}
	if len(kept) >= 64 {
		kept = kept[len(kept)-63:]
	}
	kept = append(kept, dialTimeoutEvent{at: now, domain: d})
	r.recentDialTimeouts = kept
	r.healthMu.Unlock()
}

// isNetworkBlipActive reports true when >= 2 distinct domains suffered Direct TCP connect timeouts
// within the last 10 seconds, indicating a transient host/Wi-Fi/ISP outage rather than targeted DPI.
func (r *SmartRouter) isNetworkBlipActive() bool {
	cutoff := time.Now().Add(-networkBlipWindow)
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	firstDomain := ""
	for _, ev := range r.recentDialTimeouts {
		if !ev.at.After(cutoff) || ev.domain == "" {
			continue
		}
		if firstDomain == "" {
			firstDomain = ev.domain
		} else if ev.domain != firstDomain {
			return true
		}
	}
	return false
}

// hedgedTCPDial implements RFC 8305 Happy Eyeballs hedging: if the primary SYN hasn't completed
// within 250ms, races a backup dial (preferring an alternate resolved IP from DNS correlation
// when available, or retrying primaryAddr to recover from single-packet Wi-Fi SYN drops).
func hedgedTCPDial(ctx context.Context, dialFn DialFunc, primaryAddr string, altAddrs ...string) (net.Conn, error) {
	if dialFn == nil {
		return nil, errors.New("nil dialer")
	}
	// Quick single attempt if parent context is already tight (<400ms remaining).
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < 400*time.Millisecond {
		return dialFn(ctx, "tcp", primaryAddr)
	}

	backups := make([]string, 0, len(altAddrs))
	for _, alt := range altAddrs {
		if alt == "" || alt == primaryAddr {
			continue
		}
		dup := false
		for _, ex := range backups {
			if ex == alt {
				dup = true
				break
			}
		}
		if !dup {
			backups = append(backups, alt)
			if len(backups) >= 3 {
				break
			}
		}
	}

	type dialRes struct {
		conn net.Conn
		err  error
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	resCh := make(chan dialRes, 5+len(backups))
	var claimed atomic.Bool
	launch := func(addr string) {
		c, e := dialFn(raceCtx, "tcp", addr)
		if e == nil && c != nil {
			if !claimed.CompareAndSwap(false, true) {
				_ = c.Close()
				return
			}
		}
		select {
		case resCh <- dialRes{conn: c, err: e}:
		default:
			if c != nil {
				_ = c.Close()
			}
		}
	}

	go launch(primaryAddr)
	hedgeTimer := time.NewTimer(250 * time.Millisecond)
	defer hedgeTimer.Stop()

	nextBackup := 0
	hedgedPrimaryRetries := 0
	pending := 1
	var firstErr error

	for pending > 0 {
		select {
		case res := <-resCh:
			pending--
			if res.err == nil && res.conn != nil {
				cancel()
				return res.conn, nil
			}
			if firstErr == nil {
				firstErr = res.err
			}
			// If an attempt returned a fast error AND we have distinct alternate IPs (including
			// cross-family IPv4 fallbacks), try the next candidate right away!
			if nextBackup < len(backups) && raceCtx.Err() == nil {
				addr := backups[nextBackup]
				nextBackup++
				pending++
				go launch(addr)
				continue
			}
			// Without remaining alternate IPs, don't wait for the hedge timer on a fast error.
			if pending == 0 {
				return nil, firstErr
			}
		case <-hedgeTimer.C:
			if raceCtx.Err() != nil {
				continue
			}
			if nextBackup < len(backups) {
				addr := backups[nextBackup]
				nextBackup++
				pending++
				go launch(addr)
				if nextBackup < len(backups) || hedgedPrimaryRetries < 4 {
					hedgeTimer.Reset(500 * time.Millisecond)
				}
			} else if hedgedPrimaryRetries < 4 {
				hedgedPrimaryRetries++
				pending++
				go launch(primaryAddr)
				switch hedgedPrimaryRetries {
				case 1:
					hedgeTimer.Reset(400 * time.Millisecond)
				case 2:
					hedgeTimer.Reset(600 * time.Millisecond)
				case 3:
					hedgeTimer.Reset(750 * time.Millisecond)
				}
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	return nil, firstErr
}

// dpiWriteFirstConn applies DPI-Bypass TLS SNI fragmentation on the very first Write (ClientHello)
// and forwards all subsequent writes directly at zero overhead.
type dpiWriteFirstConn struct {
	net.Conn
	cfg  config.DpiConfig
	done bool
}

func (c *dpiWriteFirstConn) Write(p []byte) (int, error) {
	if !c.done && len(p) > 0 {
		c.done = true
		if _, _, err := dpi.WriteInitialPayloadWithBypass(c.Conn, p, c.cfg); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (r *SmartRouter) recordRecent(domain string, route RouteDecision, pinned bool, reason string) {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return
	}
	now := time.Now().UTC()

	r.recentMu.Lock()
	existing, ok := r.recentMap[d]
	if ok {
		existing.Route = route
		existing.Hits++
		existing.LastReason = reason
		existing.UpdatedAtUTC = now
		if pinned {
			existing.Pinned = true
		}
		r.recentMap[d] = existing
	} else {
		if len(r.recentOrder) >= r.recentLimit {
			oldest := r.recentOrder[0]
			r.recentOrder = r.recentOrder[1:]
			delete(r.recentMap, oldest)
		}
		r.recentOrder = append(r.recentOrder, d)
		r.recentMap[d] = DomainRecord{
			Domain:       d,
			Route:        route,
			Pinned:       pinned,
			Hits:         1,
			LastReason:   reason,
			UpdatedAtUTC: now,
		}
	}
	r.recentMu.Unlock()
}

// ListDomains merges persisted SQLite records with recent in-memory activity for the Domain Inspector.
func (r *SmartRouter) ListDomains(limit int) []DomainRecord {
	if limit <= 0 {
		limit = 200
	}
	merged := make(map[string]DomainRecord, 128)
	if r.cache != nil {
		if dbRecs, err := r.cache.List(limit); err == nil {
			for _, rec := range dbRecs {
				merged[rec.Domain] = rec
			}
		}
	}
	r.recentMu.RLock()
	for d, rec := range r.recentMap {
		if existing, ok := merged[d]; ok {
			if rec.Hits > existing.Hits {
				existing.Hits = rec.Hits
			}
			if rec.UpdatedAtUTC.After(existing.UpdatedAtUTC) {
				existing.UpdatedAtUTC = rec.UpdatedAtUTC
			}
			merged[d] = existing
		} else {
			merged[d] = rec
		}
	}
	r.recentMu.RUnlock()

	out := make([]DomainRecord, 0, len(merged))
	for _, rec := range merged {
		out = append(out, rec)
	}
	// Sort pinned first, then most recently seen (O(N log N)).
	slices.SortFunc(out, func(a, b DomainRecord) int {
		if a.Pinned != b.Pinned {
			if a.Pinned {
				return -1
			}
			return 1
		}
		if a.UpdatedAtUTC.After(b.UpdatedAtUTC) {
			return -1
		}
		if b.UpdatedAtUTC.After(a.UpdatedAtUTC) {
			return 1
		}
		return strings.Compare(a.Domain, b.Domain)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// SetDomainOverride applies a 1-click user override and updates both SQLite and live memory view.
func (r *SmartRouter) SetDomainOverride(domain string, route RouteDecision) error {
	d := dns.NormalizeDomain(domain)
	if r.cache != nil {
		if err := r.cache.SetOverride(d, route); err != nil {
			return err
		}
	}
	r.healthMu.Lock()
	delete(r.escalateFailures, d)
	r.healthMu.Unlock()
	r.recentMu.Lock()
	if route == RouteAuto {
		delete(r.recentMap, d)
	} else {
		rec := r.recentMap[d]
		rec.Domain = d
		rec.Route = route
		rec.Pinned = true
		rec.LastReason = "user-override"
		rec.UpdatedAtUTC = time.Now().UTC()
		r.recentMap[d] = rec
	}
	r.recentMu.Unlock()
	return nil
}

// WipeRouteCache clears SQLite cache, in-memory domain activity ring, and Direct/escalation health memory.
func (r *SmartRouter) WipeRouteCache() error {
	r.healthMu.Lock()
	r.directOK = make(map[string]time.Time, 256)
	r.escalateFailures = make(map[string]failStreak, 64)
	r.recentDialTimeouts = nil
	r.healthMu.Unlock()
	r.recentMu.Lock()
	r.recentOrder = nil
	r.recentMap = make(map[string]DomainRecord, 256)
	r.recentMu.Unlock()
	if r.cache != nil {
		return r.cache.WipeAll()
	}
	return nil
}

func relayBidirectional(ctx context.Context, a, b net.Conn) {
	halfClose := func(c net.Conn) {
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
			return
		}
		_ = c.Close()
	}

	done := make(chan struct{})
	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = a.Close()
				_ = b.Close()
			case <-done:
			}
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bufPtr := tcpRelayBufPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(b, a, *bufPtr)
		tcpRelayBufPool.Put(bufPtr)
		halfClose(b)
		// Bound how long the reverse direction may linger after client closes its write side.
		_ = b.SetReadDeadline(time.Now().Add(20 * time.Second))
	}()
	go func() {
		defer wg.Done()
		bufPtr := tcpRelayBufPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(a, b, *bufPtr)
		tcpRelayBufPool.Put(bufPtr)
		halfClose(a)
		_ = a.SetReadDeadline(time.Now().Add(20 * time.Second))
	}()
	wg.Wait()
	close(done)
}

func isTransientUDPConnReset(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// WSAECONNRESET (10054) on Windows UDP sockets arises from ICMP Port Unreachable.
		return errno == syscall.Errno(10054)
	}
	return false
}

// relayUDPBidirectional copies UDP datagrams in both directions using pooled 64 KiB buffers
// and sliding idle deadlines so completed UDP flows always tear down cleanly instead of
// leaking goroutines and Win32 socket handles indefinitely.
func relayUDPBidirectional(ctx context.Context, client, upstream net.Conn, idleTimeout time.Duration) {
	if idleTimeout <= 0 {
		idleTimeout = 45 * time.Second
	}

	done := make(chan struct{})
	closeBoth := func() {
		_ = client.Close()
		_ = upstream.Close()
	}
	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				closeBoth()
			case <-done:
			}
		}()
	}

	copyDir := func(dst, src net.Conn) {
		bufPtr := udpRelayBufPool.Get().(*[]byte)
		defer udpRelayBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, wErr := dst.Write(buf[:n]); wErr != nil {
					return
				}
			}
			if err != nil {
				if isTransientUDPConnReset(err) {
					continue
				}
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyDir(upstream, client)
		closeBoth()
	}()
	go func() {
		defer wg.Done()
		copyDir(client, upstream)
		closeBoth()
	}()
	wg.Wait()
	close(done)
}

// isNonInitialQUICPacket reports whether pkt looks like a QUIC 1-RTT Short Header (0x40..0x7F)
// or non-Initial Long Header (0-RTT / Handshake / Retry) datagram carrying at least a minimal
// QUIC header + 16-byte AEAD tag (>= 24 bytes), distinct from STUN/WireGuard (top two bits 00).
func isNonInitialQUICPacket(pkt []byte) bool {
	if len(pkt) < 24 || dpi.IsQUICInitial(pkt) {
		return false
	}
	top := pkt[0] & 0xC0
	return top == 0x40 || top == 0xC0
}
