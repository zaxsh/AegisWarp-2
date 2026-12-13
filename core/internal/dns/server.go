package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	mdns "github.com/miekg/dns"
)

const (
	VirtualDNSIP       = "10.64.0.2"
	VirtualDNSIPv6     = "fd64::2"
	VirtualSurrogateIP = "10.64.0.3"
	VirtualDNSPort     = 53

	dnsCacheMaxEntries  = 16384
	dnsCacheMinTTL      = 30 * time.Second
	dnsCacheMaxTTL      = 30 * time.Minute
	dnsCacheNegMaxTTL   = 60 * time.Second
	dnsCacheStaleGrace  = 5 * time.Minute
)

type dnsCacheEntry struct {
	msg        *mdns.Msg
	storedAt   time.Time
	expiresAt  time.Time
	staleUntil time.Time
	ttl        time.Duration
	prefetching bool
}

type dnsInFlight struct {
	done     chan struct{}
	resp     *mdns.Msg
	poisoned bool
	err      error
}

// DoH / Private Relay canary domains: returning NXDOMAIN signals Firefox, Windows/Chrome/Edge DDR,
// and Apple clients to use OS DNS (10.64.0.2, already encrypted via AegisWarp DoH/DoT/DoQ + NetShield).
var dohCanaryDomains = map[string]struct{}{
	"use-application-dns.net": {},
	"_dns.resolver.arpa":      {},
	"mask.icloud.com":         {},
	"mask-h2.icloud.com":      {},
}

// DomainBlockedCallback notifies Engine C / Domain Inspector when NetShield blocks a query.
type DomainBlockedCallback func(domain string, category Category)

// Server is Engine A's virtual port-53 DNS server handling both TUN netstack packets
// and optional local diagnostic UDP/TCP listeners (e.g. 127.0.0.1:5354).
type Server struct {
	mu               sync.RWMutex
	cfg              config.DnsConfig
	contentShield    config.ContentShieldConfig
	netshield        *NetShield
	upstream         *UpstreamResolver
	correlation      *CorrelationTable
	logger           *logging.RingLogger
	onBlocked        DomainBlockedCallback
	shieldReady      func() bool
	surrogateMatcher func(string) bool
	youtubeMatcher   func(string) bool
	disableAAAA      atomic.Bool

	udpConn     net.PacketConn
	tcpListener net.Listener
	cancel      context.CancelFunc
	wg          sync.WaitGroup

	cacheMu   sync.RWMutex
	cache     map[string]*dnsCacheEntry
	inflightMu sync.Mutex
	inflight  map[string]*dnsInFlight
}

func NewServer(
	cfg config.DnsConfig,
	netshield *NetShield,
	upstream *UpstreamResolver,
	correlation *CorrelationTable,
	logger *logging.RingLogger,
) *Server {
	if netshield == nil {
		netshield = NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	}
	if upstream == nil {
		upstream = NewUpstreamResolver(cfg, nil)
	}
	if correlation == nil {
		correlation = NewCorrelationTable(16384)
	}
	return &Server{
		cfg:           cfg,
		contentShield: config.DefaultSettings().ContentShield,
		netshield:     netshield,
		upstream:      upstream,
		correlation:   correlation,
		logger:        logger,
		cache:         make(map[string]*dnsCacheEntry, 1024),
		inflight:      make(map[string]*dnsInFlight, 64),
	}
}

func (s *Server) SetOnBlocked(cb DomainBlockedCallback) {
	s.mu.Lock()
	s.onBlocked = cb
	s.mu.Unlock()
}

// SetContentShieldHooks wires Content Shield readiness and domain matchers into the DNS layer
// without introducing a circular package dependency.
func (s *Server) SetContentShieldHooks(ready func() bool, isSurrogate func(string) bool, isYouTube func(string) bool) {
	s.mu.Lock()
	s.shieldReady = ready
	s.surrogateMatcher = isSurrogate
	s.youtubeMatcher = isYouTube
	s.mu.Unlock()
}

func (s *Server) UpdateContentShield(cs config.ContentShieldConfig) {
	s.mu.Lock()
	s.contentShield = cs
	s.mu.Unlock()
	s.FlushCache()
}

func (s *Server) NetShield() *NetShield         { return s.netshield }
func (s *Server) Correlation() *CorrelationTable { return s.correlation }
func (s *Server) Upstream() *UpstreamResolver    { return s.upstream }

// SetDisableAAAA toggles RFC-compliant empty NOERROR answers for AAAA queries when the active
// egress path is IPv4-only (physical NIC lacks global IPv6 or BlockIPv6Leaks is active), so
// Windows and browsers immediately connect over IPv4 without stalling on unreachable IPv6 IPs.
func (s *Server) SetDisableAAAA(disable bool) {
	if s.disableAAAA.Swap(disable) != disable {
		s.FlushCache()
	}
}

// DisableAAAA reports whether AAAA suppression is currently active.
func (s *Server) DisableAAAA() bool {
	return s.disableAAAA.Load()
}

// FlushCache clears all cached DNS entries (called on settings/mode/blocklist changes).
func (s *Server) FlushCache() {
	s.cacheMu.Lock()
	s.cache = make(map[string]*dnsCacheEntry, 1024)
	s.cacheMu.Unlock()
}

func (s *Server) UpdateConfig(cfg config.DnsConfig, level config.NetShieldLevel, dialer DialContextFunc) {
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.netshield.SetLevel(level)
	s.upstream.UpdateConfig(cfg, dialer)
	s.FlushCache()
}

// HandleWireQuery processes a raw DNS wire packet (from TUN UDP/TCP port 53 or local listener)
// and returns the raw DNS wire response.
func (s *Server) HandleWireQuery(ctx context.Context, rawReq []byte) ([]byte, error) {
	req := new(mdns.Msg)
	if err := req.Unpack(rawReq); err != nil {
		return nil, err
	}
	resp := s.HandleMsg(ctx, req)
	return resp.Pack()
}

// HandleMsg evaluates NetShield, resolves via encrypted upstream with ECH support,
// filters poisoned bogons, and records IP -> Domain correlation.
func (s *Server) HandleMsg(ctx context.Context, req *mdns.Msg) *mdns.Msg {
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true

	if len(req.Question) == 0 {
		resp.Rcode = mdns.RcodeFormatError
		return resp
	}

	q := req.Question[0]
	domain := NormalizeDomain(q.Name)

	s.mu.RLock()
	cfg := s.cfg
	cs := s.contentShield
	onBlocked := s.onBlocked
	shieldReady := s.shieldReady
	surrogateMatcher := s.surrogateMatcher
	youtubeMatcher := s.youtubeMatcher
	s.mu.RUnlock()

	netShieldActive := s.netshield.Level() != config.NetShieldOff
	contentShieldActive := netShieldActive && cs.Enabled && shieldReady != nil && shieldReady()

	// 0. Browser DoH / DDR canary domains: return NXDOMAIN so browsers use AegisWarp's
	//    encrypted DNS + NetShield rather than bypassing to an unfiltered external DoH resolver.
	if netShieldActive && cs.BlockBrowserDoH {
		if _, isCanary := dohCanaryDomains[domain]; isCanary {
			resp.Rcode = mdns.RcodeNameError
			return resp
		}
	}

	// 1. Sub-millisecond Radix NetShield check (with undetectable local surrogate sinkhole when active).
	if blocked, cat := s.netshield.ShouldBlock(domain); blocked {
		if onBlocked != nil {
			onBlocked(domain, cat)
		}

		// For anti-adblock canary/SDK hosts (e.g. static.doubleclick.net, imasdk.googleapis.com),
		// redirect cleanly to VirtualSurrogateIP (10.64.0.3) so our local Content Shield responds
		// with undetectable 200 OK stubs (0 bytes ever sent upstream!).
		if contentShieldActive && cs.StealthSurrogates && surrogateMatcher != nil && surrogateMatcher(domain) {
			switch q.Qtype {
			case mdns.TypeA:
				resp.Answer = append(resp.Answer, &mdns.A{
					Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
					A:   net.ParseIP(VirtualSurrogateIP).To4(),
				})
			default:
				// Empty NOERROR for AAAA and HTTPS/SVCB so browsers connect via IPv4 TCP/443 to 10.64.0.3.
				resp.Rcode = mdns.RcodeSuccess
			}
			return resp
		}

		if cfg.BlockResponseMode == "NXDOMAIN" {
			resp.Rcode = mdns.RcodeNameError
			return resp
		}
		switch q.Qtype {
		case mdns.TypeA:
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.IPv4zero,
			})
		case mdns.TypeAAAA:
			resp.Answer = append(resp.Answer, &mdns.AAAA{
				Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60},
				AAAA: net.IPv6zero,
			})
		case mdns.TypeHTTPS:
			// Return NOERROR empty answer so browsers do not bypass DNS blocking via SVCB hints.
			resp.Rcode = mdns.RcodeSuccess
		default:
			resp.Rcode = mdns.RcodeSuccess
		}
		return resp
	}

	// 2. For TypeAAAA when IPv6 egress is disabled/unavailable: return clean empty NOERROR
	//    so browsers never attempt IPv6 dials that would fail on an IPv4-only physical NIC or
	//    be dropped by BlockIPv6Leaks.
	if q.Qtype == mdns.TypeAAAA && s.disableAAAA.Load() {
		resp.Rcode = mdns.RcodeSuccess
		return resp
	}

	// 2b. For TypeHTTPS (Type 65 / SVCB / ECH):
	//    - Return empty NOERROR if ECH is explicitly disabled, OR
	//    - Return empty NOERROR for YouTube Content Shield hosts so browsers immediately connect
	//      over standard TCP/443 HTTP/2 (never hiding SNI inside ECH or racing QUIC/H3!).
	if q.Qtype == mdns.TypeHTTPS {
		if !cfg.EnableECH || (contentShieldActive && cs.YouTubeAdBlock && youtubeMatcher != nil && youtubeMatcher(domain)) {
			resp.Rcode = mdns.RcodeSuccess
			return resp
		}
	}

	// 3. TTL-aware in-memory DNS cache with RFC 8767 Serve-Stale, optimistic background prefetch,
	//    and in-flight singleflight deduplication so repeat lookups complete in <0.2 ms.
	cacheKey := makeDNSCacheKey(domain, q.Qtype, q.Qclass)
	now := time.Now()
	var staleFallback *mdns.Msg

	s.cacheMu.RLock()
	ent, hit := s.cache[cacheKey]
	if hit && ent != nil {
		if now.Before(ent.expiresAt) {
			cloned := cloneDNSWithRemainingTTL(ent.msg, req.Id, ent.expiresAt.Sub(now))
			needPrefetch := !ent.prefetching && ent.ttl >= dnsCacheMinTTL && ent.expiresAt.Sub(now) <= ent.ttl/5
			s.cacheMu.RUnlock()
			if needPrefetch {
				s.triggerBackgroundPrefetch(cacheKey, domain, req.Copy())
			}
			return cloned
		}
		if now.Before(ent.staleUntil) {
			staleFallback = cloneDNSWithRemainingTTL(ent.msg, req.Id, 30*time.Second)
		}
	}
	s.cacheMu.RUnlock()

	// 4. Forward to encrypted upstream (DoH / DoT / DoQ) with singleflight coalescing,
	//    hedged failover, and bogon rejection.
	upResp, poisoned, err := s.resolveSingleflight(ctx, cacheKey, domain, req)
	if err != nil {
		if poisoned {
			s.correlation.MarkPoisoned(domain)
		}
		if staleFallback != nil {
			// RFC 8767 Serve-Stale: keep active browsing alive during transient upstream blips.
			return staleFallback
		}
		if s.logger != nil {
			s.logger.Warn("dns", "upstream resolution failed for %s: %v", domain, err)
		}
		resp.Rcode = mdns.RcodeServerFailure
		return resp
	}

	if poisoned {
		s.correlation.MarkPoisoned(domain)
	}

	out := upResp.Copy()
	out.Id = req.Id
	return out
}

func makeDNSCacheKey(domain string, qtype, qclass uint16) string {
	return domain + "|" + strconv.Itoa(int(qtype)) + "|" + strconv.Itoa(int(qclass))
}

func cloneDNSWithRemainingTTL(orig *mdns.Msg, reqID uint16, rem time.Duration) *mdns.Msg {
	cp := orig.Copy()
	cp.Id = reqID
	secs := uint32(rem.Seconds())
	if secs < 1 {
		secs = 1
	}
	for _, rr := range cp.Answer {
		if hdr := rr.Header(); hdr != nil && hdr.Ttl > secs {
			hdr.Ttl = secs
		}
	}
	return cp
}

func (s *Server) resolveSingleflight(ctx context.Context, cacheKey, domain string, req *mdns.Msg) (*mdns.Msg, bool, error) {
	s.inflightMu.Lock()
	if f, exists := s.inflight[cacheKey]; exists {
		s.inflightMu.Unlock()
		select {
		case <-f.done:
			return f.resp, f.poisoned, f.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	f := &dnsInFlight{done: make(chan struct{})}
	s.inflight[cacheKey] = f
	s.inflightMu.Unlock()

	qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	upResp, poisoned, err := s.upstream.Resolve(qCtx, req)
	cancel()

	if err == nil && upResp != nil {
		s.recordUpstreamAnswer(cacheKey, domain, upResp, poisoned)
	}

	f.resp = upResp
	f.poisoned = poisoned
	f.err = err

	s.inflightMu.Lock()
	delete(s.inflight, cacheKey)
	s.inflightMu.Unlock()
	close(f.done)

	return upResp, poisoned, err
}

func (s *Server) recordUpstreamAnswer(cacheKey, domain string, upResp *mdns.Msg, poisoned bool) {
	// Populate IP -> Domain and Domain -> []IP TTL correlation maps for Engine C.
	var ips []netip.Addr
	minTTL := dnsCacheMaxTTL
	hasRecords := false
	for _, rr := range upResp.Answer {
		if hdr := rr.Header(); hdr != nil && hdr.Ttl > 0 {
			d := time.Duration(hdr.Ttl) * time.Second
			if d < minTTL {
				minTTL = d
			}
			hasRecords = true
		}
		switch r := rr.(type) {
		case *mdns.A:
			if addr, ok := netip.AddrFromSlice(r.A); ok {
				s.correlation.Record(addr, domain, time.Duration(r.Hdr.Ttl)*time.Second, poisoned)
				ips = append(ips, addr.Unmap())
			}
		case *mdns.AAAA:
			if addr, ok := netip.AddrFromSlice(r.AAAA); ok {
				s.correlation.Record(addr, domain, time.Duration(r.Hdr.Ttl)*time.Second, poisoned)
				ips = append(ips, addr.Unmap())
			}
		}
	}
	if len(ips) > 0 {
		s.correlation.RecordDomainIPs(domain, ips, minTTL)
	}

	// Cache NOERROR and NXDOMAIN responses (never cache SERVFAIL/REFUSED or truncated answers).
	if upResp.Truncated {
		return
	}
	var ttl time.Duration
	switch upResp.Rcode {
	case mdns.RcodeSuccess:
		if hasRecords {
			ttl = minTTL
		} else {
			ttl = dnsCacheMinTTL
		}
		if ttl < dnsCacheMinTTL {
			ttl = dnsCacheMinTTL
		}
		if ttl > dnsCacheMaxTTL {
			ttl = dnsCacheMaxTTL
		}
	case mdns.RcodeNameError:
		ttl = dnsCacheNegMaxTTL
	default:
		return
	}

	now := time.Now()
	s.cacheMu.Lock()
	if len(s.cache) >= dnsCacheMaxEntries {
		evicted := 0
		for k, v := range s.cache {
			if now.After(v.staleUntil) {
				delete(s.cache, k)
				evicted++
			}
		}
		if evicted == 0 {
			for k := range s.cache {
				delete(s.cache, k)
				evicted++
				if evicted >= 512 {
					break
				}
			}
		}
	}
	s.cache[cacheKey] = &dnsCacheEntry{
		msg:        upResp.Copy(),
		storedAt:   now,
		expiresAt:  now.Add(ttl),
		staleUntil: now.Add(ttl + dnsCacheStaleGrace),
		ttl:        ttl,
	}
	s.cacheMu.Unlock()
}

func (s *Server) triggerBackgroundPrefetch(cacheKey, domain string, req *mdns.Msg) {
	s.cacheMu.Lock()
	ent := s.cache[cacheKey]
	if ent == nil || ent.prefetching {
		s.cacheMu.Unlock()
		return
	}
	ent.prefetching = true
	s.cacheMu.Unlock()

	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_, _, _ = s.resolveSingleflight(bgCtx, cacheKey, domain, req)
	}()
}

// StartLocal starts optional UDP + TCP listeners on addr (e.g. "127.0.0.1:5354" or "127.0.0.1:0").
func (s *Server) StartLocal(ctx context.Context, udpAddr, tcpAddr string) (string, string, error) {
	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()

	var actualUDP, actualTCP string

	if udpAddr != "" {
		pc, err := net.ListenPacket("udp", udpAddr)
		if err != nil {
			cancel()
			return "", "", err
		}
		s.mu.Lock()
		s.udpConn = pc
		s.mu.Unlock()
		actualUDP = pc.LocalAddr().String()
		s.wg.Add(1)
		go s.serveUDP(runCtx, pc)
	}

	if tcpAddr != "" {
		ln, err := net.Listen("tcp", tcpAddr)
		if err != nil {
			s.StopLocal()
			return "", "", err
		}
		s.mu.Lock()
		s.tcpListener = ln
		s.mu.Unlock()
		actualTCP = ln.Addr().String()
		s.wg.Add(1)
		go s.serveTCP(runCtx, ln)
	}

	return actualUDP, actualTCP, nil
}

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		reqBytes := make([]byte, n)
		copy(reqBytes, buf[:n])
		go func(payload []byte, peer net.Addr) {
			respBytes, err := s.HandleWireQuery(ctx, payload)
			if err == nil && len(respBytes) > 0 {
				_, _ = pc.WriteTo(respBytes, peer)
			}
		}(reqBytes, addr)
	}
}

func (s *Server) serveTCP(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.HandleTCPConn(ctx, conn)
	}
}

// HandleTCPConn serves DNS-over-TCP (RFC 1035 2-byte length prefix) on any net.Conn
// (used by both the TUN gVisor TCP forwarder on 10.64.0.2:53 and the local TCP listener).
func (s *Server) HandleTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := binary.BigEndian.Uint16(lenBuf[:])
		if msgLen == 0 || msgLen > 65535 {
			return
		}
		reqBuf := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, reqBuf); err != nil {
			return
		}
		respBytes, err := s.HandleWireQuery(ctx, reqBuf)
		if err != nil {
			return
		}
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(respBytes)))
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(respBytes); err != nil {
			return
		}
	}
}

func (s *Server) StopLocal() {
	s.mu.Lock()
	cancel := s.cancel
	pc := s.udpConn
	ln := s.tcpListener
	s.udpConn = nil
	s.tcpListener = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if pc != nil {
		_ = pc.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
}
