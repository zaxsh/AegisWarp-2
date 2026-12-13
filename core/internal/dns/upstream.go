package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	mdns "github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"golang.org/x/net/http2"
)

// DialContextFunc allows injecting a physical-NIC-bound dialer (anti-routing-loop).
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// PacketListenerFunc creates a physical-NIC-bound UDP PacketConn for DoQ (anti-routing-loop).
type PacketListenerFunc func(ctx context.Context, network string) (net.PacketConn, error)

// Built-in bootstrap IPs for well-known DoH/DoT/DoQ hostnames so configuring a hostname
// endpoint never deadlocks recursively against AegisWarp's own 10.64.0.2 virtual DNS.
var wellKnownDNSBootstrapIPs = map[string][]string{
	"cloudflare-dns.com":           {"1.1.1.1", "1.0.0.1"},
	"one.one.one.one":              {"1.1.1.1", "1.0.0.1"},
	"mozilla.cloudflare-dns.com":   {"1.1.1.1", "1.0.0.1"},
	"security.cloudflare-dns.com":  {"1.1.1.2", "1.0.0.2"},
	"family.cloudflare-dns.com":    {"1.1.1.3", "1.0.0.3"},
	"dns.quad9.net":                {"9.9.9.9", "149.112.112.112"},
	"dns9.quad9.net":               {"9.9.9.9", "149.112.112.112"},
	"dns10.quad9.net":              {"9.9.9.10", "149.112.112.10"},
	"dns11.quad9.net":              {"9.9.9.11", "149.112.112.11"},
	"dns.google":                   {"8.8.8.8", "8.8.4.4"},
	"dns.google.com":               {"8.8.8.8", "8.8.4.4"},
	"dns.adguard-dns.com":          {"94.140.14.14", "94.140.15.15"},
	"dns.adguard.com":              {"94.140.14.14", "94.140.15.15"},
	"doh.opendns.com":              {"208.67.222.222", "208.67.220.220"},
	"doh.familyshield.opendns.com": {"208.67.222.123", "208.67.220.123"},
	"doh.cleanbrowsing.org":        {"185.228.168.9", "185.228.169.9"},
	"dns.nextdns.io":               {"45.90.28.0", "45.90.30.0"},
}

type endpointHealth struct {
	ewmaMs      float64
	consecFails int
	cooldownTil time.Time
}

type pooledDoTConn struct {
	conn     *tls.Conn
	lastUsed time.Time
}

type pooledDoQEntry struct {
	conn      quic.Connection
	transport *quic.Transport
	pc        net.PacketConn
}

// UpstreamResolver resolves DNS messages over DoH (RFC 8484), DoT (RFC 7858), DoQ (RFC 9250),
// or explicit UDP with hedged parallel fast-failover, persistent connection pooling,
// hostname bootstrap anti-deadlock, and bogon poisoning detection.
type UpstreamResolver struct {
	mu           sync.RWMutex
	cfg          config.DnsConfig
	dialContext  DialContextFunc
	httpClient   *http.Client
	listenPacket PacketListenerFunc
	tlsSessions  tls.ClientSessionCache

	healthMu sync.Mutex
	health   map[string]*endpointHealth

	dotMu   sync.Mutex
	dotPool map[string][]*pooledDoTConn

	doqMu   sync.Mutex
	doqPool map[string]*pooledDoQEntry
}

func NewUpstreamResolver(cfg config.DnsConfig, dialer DialContextFunc) *UpstreamResolver {
	if dialer == nil {
		d := &net.Dialer{
			Timeout: 4 * time.Second,
			KeepAliveConfig: net.KeepAliveConfig{
				Enable:   true,
				Idle:     15 * time.Second,
				Interval: 5 * time.Second,
				Count:    3,
			},
		}
		dialer = d.DialContext
	}
	u := &UpstreamResolver{
		cfg:         cfg,
		dialContext: dialer,
		tlsSessions: tls.NewLRUClientSessionCache(64),
		health:      make(map[string]*endpointHealth, 4),
		dotPool:     make(map[string][]*pooledDoTConn, 4),
		doqPool:     make(map[string]*pooledDoQEntry, 4),
	}
	u.rebuildClientsLocked()
	return u
}

// SetPacketListener injects a physical-NIC-bound UDP PacketConn factory so DoQ (QUIC)
// never loops back into Wintun when TUN is active.
func (u *UpstreamResolver) SetPacketListener(fn PacketListenerFunc) {
	u.mu.Lock()
	u.listenPacket = fn
	u.mu.Unlock()
	u.ResetPools()
}

func (u *UpstreamResolver) UpdateConfig(cfg config.DnsConfig, dialer DialContextFunc) {
	u.mu.Lock()
	u.cfg = cfg
	if dialer != nil {
		u.dialContext = dialer
	}
	u.rebuildClientsLocked()
	u.mu.Unlock()
	u.ResetPools()
}

// ResetPools closes all cached DoT/DoQ/DoH idle connections (called on NIC switch, sleep/wake, or config change).
func (u *UpstreamResolver) ResetPools() {
	u.mu.RLock()
	hc := u.httpClient
	u.mu.RUnlock()
	if hc != nil {
		hc.CloseIdleConnections()
	}

	u.dotMu.Lock()
	for k, list := range u.dotPool {
		for _, item := range list {
			if item.conn != nil {
				_ = item.conn.Close()
			}
		}
		delete(u.dotPool, k)
	}
	u.dotMu.Unlock()

	u.doqMu.Lock()
	for k, ent := range u.doqPool {
		closeDoQEntry(ent)
		delete(u.doqPool, k)
	}
	u.doqMu.Unlock()
}

func closeDoQEntry(ent *pooledDoQEntry) {
	if ent == nil {
		return
	}
	if ent.conn != nil {
		_ = ent.conn.CloseWithError(0, "reset")
	}
	if ent.transport != nil {
		_ = ent.transport.Close()
	}
	if ent.pc != nil {
		_ = ent.pc.Close()
	}
}

func (u *UpstreamResolver) wrapBootstrapDialer(base DialContextFunc) DialContextFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return base(ctx, network, addr)
		}
		if _, pErr := netip.ParseAddr(host); pErr == nil || strings.EqualFold(host, "localhost") {
			return base(ctx, network, addr)
		}
		if ips, ok := wellKnownDNSBootstrapIPs[strings.ToLower(host)]; ok && len(ips) > 0 {
			var lastErr error
			for _, ip := range ips {
				c, dErr := base(ctx, network, net.JoinHostPort(ip, port))
				if dErr == nil {
					return c, nil
				}
				lastErr = dErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
		}
		return base(ctx, network, addr)
	}
}

func (u *UpstreamResolver) rebuildClientsLocked() {
	if u.tlsSessions == nil {
		u.tlsSessions = tls.NewLRUClientSessionCache(64)
	}
	dialFn := u.wrapBootstrapDialer(u.dialContext)
	transport := &http.Transport{
		DialContext:           dialFn,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       45 * time.Second,
		TLSHandshakeTimeout:   2500 * time.Millisecond,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: u.tlsSessions,
		},
	}
	if h2t, err := http2.ConfigureTransports(transport); err == nil && h2t != nil {
		// Detect half-open/stale idle DoH HTTP/2 connections rapidly (1.5s ping timeout instead
		// of stalling for the full 5s DNS query deadline on Wi-Fi NAT idle drops).
		h2t.ReadIdleTimeout = 15 * time.Second
		h2t.PingTimeout = 1500 * time.Millisecond
	}
	u.httpClient = &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}
}

func (u *UpstreamResolver) recordHealth(ep string, rtt time.Duration, ok bool) {
	u.healthMu.Lock()
	h, exists := u.health[ep]
	if !exists {
		h = &endpointHealth{}
		u.health[ep] = h
	}
	if ok {
		ms := float64(rtt.Microseconds()) / 1000.0
		if h.ewmaMs <= 0 {
			h.ewmaMs = ms
		} else {
			h.ewmaMs = 0.3*ms + 0.7*h.ewmaMs
		}
		h.consecFails = 0
		h.cooldownTil = time.Time{}
	} else {
		h.consecFails++
		if h.consecFails >= 2 {
			h.cooldownTil = time.Now().Add(20 * time.Second)
		}
	}
	u.healthMu.Unlock()
}

func (u *UpstreamResolver) orderEndpoints(primary, secondary string) []string {
	var eps []string
	if primary != "" {
		eps = append(eps, primary)
	}
	if secondary != "" && secondary != primary {
		eps = append(eps, secondary)
	}
	if len(eps) < 2 {
		return eps
	}
	now := time.Now()
	u.healthMu.Lock()
	h0 := u.health[eps[0]]
	h1 := u.health[eps[1]]
	swap := false
	if h0 != nil && now.Before(h0.cooldownTil) && (h1 == nil || !now.Before(h1.cooldownTil)) {
		swap = true
	}
	u.healthMu.Unlock()
	if swap {
		eps[0], eps[1] = eps[1], eps[0]
	}
	return eps
}

// Resolve forwards req to primary and secondary encrypted upstreams with hedged parallel
// fast-failover (280 ms stagger), bogon poisoning detection, and ECH passthrough.
func (u *UpstreamResolver) Resolve(ctx context.Context, req *mdns.Msg) (*mdns.Msg, bool, error) {
	u.mu.RLock()
	cfg := u.cfg
	httpClient := u.httpClient
	dialFn := u.wrapBootstrapDialer(u.dialContext)
	listenPkt := u.listenPacket
	tlsCache := u.tlsSessions
	u.mu.RUnlock()

	if req == nil || len(req.Question) == 0 {
		return nil, false, errors.New("empty DNS request")
	}
	qname := NormalizeDomain(req.Question[0].Name)
	endpoints := u.orderEndpoints(strings.TrimSpace(cfg.PrimaryEndpoint), strings.TrimSpace(cfg.SecondaryEndpoint))
	if len(endpoints) == 0 {
		return nil, false, errors.New("no DNS upstreams configured")
	}

	runOne := func(attemptCtx context.Context, ep string) (*mdns.Msg, bool, error) {
		start := time.Now()
		resp, err := u.queryEndpoint(attemptCtx, cfg.Protocol, ep, req, httpClient, dialFn, listenPkt, tlsCache)
		if err != nil {
			u.recordHealth(ep, 0, false)
			return nil, false, err
		}
		if cfg.RejectBogons {
			if poisoned, badIP := ResponseHasPoisonedBogon(qname, resp); poisoned {
				u.recordHealth(ep, 0, false)
				return nil, true, fmt.Errorf("rejected bogon/poisoned DNS answer %s for %s from %s", badIP, qname, ep)
			}
		}
		u.recordHealth(ep, time.Since(start), true)
		return resp, false, nil
	}

	if len(endpoints) == 1 {
		return runOne(ctx, endpoints[0])
	}

	// Hedged parallel resolution: fire primary immediately; if it fails/poisons immediately OR
	// hasn't responded within 150 ms, race secondary in parallel and return first clean answer.
	type resMsg struct {
		idx      int
		resp     *mdns.Msg
		poisoned bool
		err      error
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan resMsg, 2)
	launch := func(idx int, ep string) {
		resp, pois, err := runOne(raceCtx, ep)
		ch <- resMsg{idx: idx, resp: resp, poisoned: pois, err: err}
	}

	go launch(0, endpoints[0])

	hedgeTimer := time.NewTimer(150 * time.Millisecond)
	defer hedgeTimer.Stop()

	secondLaunched := false
	pending := 1
	poisonDetected := false
	var lastErr error

	for pending > 0 {
		select {
		case r := <-ch:
			pending--
			if r.poisoned {
				poisonDetected = true
			}
			if r.err == nil && r.resp != nil {
				cancel()
				return r.resp, poisonDetected, nil
			}
			lastErr = r.err
			if !secondLaunched && raceCtx.Err() == nil {
				secondLaunched = true
				pending++
				go launch(1, endpoints[1])
			}
		case <-hedgeTimer.C:
			if !secondLaunched && raceCtx.Err() == nil {
				secondLaunched = true
				pending++
				go launch(1, endpoints[1])
			}
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, poisonDetected, lastErr
		}
	}

	if lastErr == nil {
		lastErr = errors.New("all DNS upstreams failed")
	}
	return nil, poisonDetected, lastErr
}

func (u *UpstreamResolver) queryEndpoint(
	ctx context.Context,
	defaultProto config.DnsProtocol,
	endpoint string,
	req *mdns.Msg,
	httpClient *http.Client,
	dialFn DialContextFunc,
	listenPkt PacketListenerFunc,
	tlsCache tls.ClientSessionCache,
) (*mdns.Msg, error) {
	proto := defaultProto
	lower := strings.ToLower(endpoint)
	switch {
	case strings.HasPrefix(lower, "https://"):
		proto = config.DnsProtocolDoH
	case strings.HasPrefix(lower, "tls://"):
		proto = config.DnsProtocolDoT
	case strings.HasPrefix(lower, "quic://"):
		proto = config.DnsProtocolDoQ
	case strings.HasPrefix(lower, "udp://"):
		proto = config.DnsProtocolUDP
	}

	switch proto {
	case config.DnsProtocolDoH:
		return queryDoH(ctx, endpoint, req, httpClient)
	case config.DnsProtocolDoT:
		return u.queryDoTPooled(ctx, endpoint, req, dialFn, tlsCache)
	case config.DnsProtocolDoQ:
		return u.queryDoQPooled(ctx, endpoint, req, listenPkt, tlsCache)
	case config.DnsProtocolUDP:
		return queryPlainUDP(ctx, endpoint, req, dialFn)
	default:
		return queryDoH(ctx, endpoint, req, httpClient)
	}
}

func queryDoH(ctx context.Context, endpoint string, req *mdns.Msg, client *http.Client) (*mdns.Msg, error) {
	if !strings.HasPrefix(strings.ToLower(endpoint), "https://") && !strings.HasPrefix(strings.ToLower(endpoint), "http://") {
		endpoint = "https://" + endpoint + "/dns-query"
	}
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}

	var resp *http.Response
	for attempt := 0; attempt < 2; attempt++ {
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
		if reqErr != nil {
			return nil, reqErr
		}
		httpReq.Header.Set("Content-Type", "application/dns-message")
		httpReq.Header.Set("Accept", "application/dns-message")

		resp, err = client.Do(httpReq)
		if err == nil {
			break
		}
		// If a pooled idle HTTP/2 connection went stale/reset before ctx expired, flush idle
		// connections and retry once immediately on a fresh socket.
		if attempt == 0 && ctx.Err() == nil {
			client.CloseIdleConnections()
			continue
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d from %s", resp.StatusCode, endpoint)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	out := new(mdns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, err
	}
	out.Id = req.Id
	return out, nil
}

func (u *UpstreamResolver) popDoTConn(key string) *tls.Conn {
	u.dotMu.Lock()
	defer u.dotMu.Unlock()
	list := u.dotPool[key]
	now := time.Now()
	for len(list) > 0 {
		last := list[len(list)-1]
		list = list[:len(list)-1]
		if now.Sub(last.lastUsed) <= 45*time.Second {
			u.dotPool[key] = list
			return last.conn
		}
		_ = last.conn.Close()
	}
	delete(u.dotPool, key)
	return nil
}

func (u *UpstreamResolver) pushDoTConn(key string, c *tls.Conn) {
	u.dotMu.Lock()
	list := u.dotPool[key]
	if len(list) >= 4 {
		u.dotMu.Unlock()
		_ = c.Close()
		return
	}
	u.dotPool[key] = append(list, &pooledDoTConn{conn: c, lastUsed: time.Now()})
	u.dotMu.Unlock()
}

func (u *UpstreamResolver) queryDoTPooled(
	ctx context.Context,
	endpoint string,
	req *mdns.Msg,
	dialFn DialContextFunc,
	tlsCache tls.ClientSessionCache,
) (*mdns.Msg, error) {
	hostPort, serverName := parseHostPortAndSNI(endpoint, "tls://", "853")
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}

	// Fast path: reuse an idle persistent TLS connection (1-RTT, zero TCP/TLS handshake).
	if pooled := u.popDoTConn(hostPort); pooled != nil {
		out, err := exchangeDoTConn(ctx, pooled, wire, req.Id)
		if err == nil {
			u.pushDoTConn(hostPort, pooled)
			return out, nil
		}
		_ = pooled.Close()
	}

	// Cold dial with TLS session resumption cache.
	rawConn, err := dialFn(ctx, "tcp", hostPort)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: tlsCache,
	})
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(4 * time.Second))
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	out, err := exchangeDoTConn(ctx, tlsConn, wire, req.Id)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	u.pushDoTConn(hostPort, tlsConn)
	return out, nil
}

func exchangeDoTConn(ctx context.Context, tlsConn *tls.Conn, wire []byte, reqID uint16) (*mdns.Msg, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(4 * time.Second))
	}
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := tlsConn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(tlsConn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := binary.BigEndian.Uint16(lenBuf[:])
	respWire := make([]byte, respLen)
	if _, err := io.ReadFull(tlsConn, respWire); err != nil {
		return nil, err
	}
	out := new(mdns.Msg)
	if err := out.Unpack(respWire); err != nil {
		return nil, err
	}
	out.Id = reqID
	return out, nil
}

func (u *UpstreamResolver) getOrDialDoQ(
	ctx context.Context,
	hostPort, serverName string,
	listenPkt PacketListenerFunc,
	tlsCache tls.ClientSessionCache,
) (*pooledDoQEntry, error) {
	u.doqMu.Lock()
	if ent := u.doqPool[hostPort]; ent != nil && ent.conn != nil && ent.conn.Context().Err() == nil {
		u.doqMu.Unlock()
		return ent, nil
	}
	u.doqMu.Unlock()

	resolvedAddr, err := resolveUDPBootstrapAddr(hostPort)
	if err != nil {
		return nil, err
	}
	tlsConf := &tls.Config{
		ServerName:         serverName,
		NextProtos:         []string{"doq"},
		MinVersion:         tls.VersionTLS13,
		ClientSessionCache: tlsCache,
	}
	qConf := &quic.Config{
		HandshakeIdleTimeout: 3 * time.Second,
		MaxIdleTimeout:       45 * time.Second,
		KeepAlivePeriod:      15 * time.Second,
	}

	qCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	var ent *pooledDoQEntry
	if listenPkt != nil && !resolvedAddr.IP.IsLoopback() {
		netKind := "udp4"
		if resolvedAddr.IP.To4() == nil {
			netKind = "udp6"
		}
		pc, pErr := listenPkt(qCtx, netKind)
		if pErr != nil {
			return nil, pErr
		}
		tr := &quic.Transport{Conn: pc}
		qConn, dErr := tr.Dial(qCtx, resolvedAddr, tlsConf, qConf)
		if dErr != nil {
			_ = tr.Close()
			_ = pc.Close()
			return nil, dErr
		}
		ent = &pooledDoQEntry{conn: qConn, transport: tr, pc: pc}
	} else {
		qConn, dErr := quic.DialAddr(qCtx, resolvedAddr.String(), tlsConf, qConf)
		if dErr != nil {
			return nil, dErr
		}
		ent = &pooledDoQEntry{conn: qConn}
	}

	u.doqMu.Lock()
	if prev := u.doqPool[hostPort]; prev != nil && prev.conn != nil && prev.conn.Context().Err() == nil {
		u.doqMu.Unlock()
		closeDoQEntry(ent)
		return prev, nil
	}
	if prev := u.doqPool[hostPort]; prev != nil {
		closeDoQEntry(prev)
	}
	u.doqPool[hostPort] = ent
	u.doqMu.Unlock()
	return ent, nil
}

func (u *UpstreamResolver) evictDoQ(hostPort string, bad *pooledDoQEntry) {
	u.doqMu.Lock()
	if u.doqPool[hostPort] == bad {
		delete(u.doqPool, hostPort)
		u.doqMu.Unlock()
		closeDoQEntry(bad)
		return
	}
	u.doqMu.Unlock()
}

func (u *UpstreamResolver) queryDoQPooled(
	ctx context.Context,
	endpoint string,
	req *mdns.Msg,
	listenPkt PacketListenerFunc,
	tlsCache tls.ClientSessionCache,
) (*mdns.Msg, error) {
	hostPort, serverName := parseHostPortAndSNI(endpoint, "quic://", "853")

	// RFC 9250 Section 4.2.1: Message ID MUST be set to 0 on DoQ wire.
	reqCopy := req.Copy()
	reqCopy.Id = 0
	wire, err := reqCopy.Pack()
	if err != nil {
		return nil, err
	}

	for attempt := 0; attempt < 2; attempt++ {
		ent, err := u.getOrDialDoQ(ctx, hostPort, serverName, listenPkt, tlsCache)
		if err != nil {
			return nil, err
		}
		out, sErr := exchangeDoQStream(ctx, ent.conn, wire, req.Id)
		if sErr == nil {
			return out, nil
		}
		u.evictDoQ(hostPort, ent)
		if ctx.Err() != nil {
			return nil, sErr
		}
	}
	return nil, errors.New("DoQ query failed after reconnect")
}

func exchangeDoQStream(ctx context.Context, conn quic.Connection, wire []byte, reqID uint16) (*mdns.Msg, error) {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	} else {
		_ = stream.SetDeadline(time.Now().Add(4 * time.Second))
	}

	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := stream.Write(frame); err != nil {
		return nil, err
	}
	// Close write side so DoQ server knows message is complete.
	_ = stream.Close()

	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := binary.BigEndian.Uint16(lenBuf[:])
	respWire := make([]byte, respLen)
	if _, err := io.ReadFull(stream, respWire); err != nil {
		return nil, err
	}
	out := new(mdns.Msg)
	if err := out.Unpack(respWire); err != nil {
		return nil, err
	}
	out.Id = reqID
	return out, nil
}

func resolveUDPBootstrapAddr(hostPort string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return net.ResolveUDPAddr("udp", hostPort)
	}
	if ips, ok := wellKnownDNSBootstrapIPs[strings.ToLower(host)]; ok && len(ips) > 0 {
		return net.ResolveUDPAddr("udp", net.JoinHostPort(ips[0], portStr))
	}
	return net.ResolveUDPAddr("udp", hostPort)
}

func queryPlainUDP(ctx context.Context, endpoint string, req *mdns.Msg, dialFn DialContextFunc) (*mdns.Msg, error) {
	hostPort, _ := parseHostPortAndSNI(endpoint, "udp://", "53")
	conn, err := dialFn(ctx, "udp", hostPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}

	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	out := new(mdns.Msg)
	if err := out.Unpack(buf[:n]); err != nil {
		return nil, err
	}
	out.Id = req.Id
	return out, nil
}

func parseHostPortAndSNI(endpoint, schemePrefix, defaultPort string) (string, string) {
	trimmed := strings.TrimSpace(endpoint)
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil && u.Host != "" {
			host := u.Hostname()
			port := u.Port()
			if port == "" {
				port = defaultPort
			}
			return net.JoinHostPort(host, port), host
		}
	}
	trimmed = strings.TrimPrefix(trimmed, schemePrefix)
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return net.JoinHostPort(trimmed, defaultPort), trimmed
	}
	return net.JoinHostPort(host, port), host
}
