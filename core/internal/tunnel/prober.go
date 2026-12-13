//go:build windows

package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
)

// Curated Cloudflare WARP Anycast CIDR prefixes and ports per specification.
var (
	AnycastPrefixes = []string{
		"162.159.192.0/24",
		"162.159.193.0/24",
		"162.159.195.0/24",
		"188.114.96.0/24",
		"188.114.97.0/24",
		"188.114.98.0/24",
		"188.114.99.0/24",
	}
	AnycastPorts          = []uint16{2408, 500, 1701, 4500, 894, 987}
	parsedAnycastPrefixes = mustParsePrefixes(AnycastPrefixes)
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pfx)
		}
	}
	return out
}

// ProbeMethod identifies the active transport used to sample link RTT, jitter, and packet loss.
type ProbeMethod string

const (
	ProbeMethodUDP  ProbeMethod = "udp"
	ProbeMethodICMP ProbeMethod = "icmp"
	ProbeMethodTCP  ProbeMethod = "tcp"
)

// ProbeSample captures one individual probe attempt (either an RTT in ms or a dropped/timed-out probe).
type ProbeSample struct {
	RTTMs     float64 `json:"rtt_ms"`
	Reachable bool    `json:"reachable"`
}

// EndpointMetrics captures real probe measurements for a single candidate endpoint.
type EndpointMetrics struct {
	Endpoint   string        `json:"endpoint"`
	IP         netip.Addr    `json:"ip"`
	Port       uint16        `json:"port"`
	RTTMs      float64       `json:"rtt_ms"`
	JitterMs   float64       `json:"jitter_ms"`
	PacketLoss float64       `json:"packet_loss_pct"` // 0..100
	Reachable  bool          `json:"reachable"`
	Method     ProbeMethod   `json:"-"`
	Samples    []ProbeSample `json:"-"`
	Score      float64       `json:"-"`
	MeasuredAt time.Time     `json:"measured_at_utc"`
}

// ProbeSummary returns ranked endpoints with primary + pre-warmed secondary candidate.
type ProbeSummary struct {
	Primary   EndpointMetrics   `json:"primary"`
	Secondary *EndpointMetrics  `json:"secondary,omitempty"`
	All       []EndpointMetrics `json:"all"`
}

// DefaultAnycastCandidates samples curated Anycast IPs across all standard WARP ports.
func DefaultAnycastCandidates() []string {
	hosts := []string{
		"162.159.192.1",
		"162.159.192.8",
		"162.159.193.1",
		"162.159.193.10",
		"162.159.195.1",
		"188.114.96.1",
		"188.114.97.1",
		"188.114.98.1",
		"188.114.99.1",
	}
	out := make([]string, 0, len(hosts)*2)
	for i, h := range hosts {
		p1 := AnycastPorts[i%len(AnycastPorts)]
		p2 := AnycastPorts[(i+1)%len(AnycastPorts)]
		out = append(out, fmt.Sprintf("%s:%d", h, p1))
		if p2 != p1 {
			out = append(out, fmt.Sprintf("%s:%d", h, p2))
		}
	}
	return out
}

// Prober concurrently probes candidate endpoints over physical-NIC-bound ICMP/TCP/UDP sockets.
type Prober struct {
	GetIfIndex   func() uint32
	GetLocalIPv4 func() netip.Addr
	Samples      int
	PerProbeTTL  time.Duration
	SampleDelay  time.Duration
}

func NewProber(getIfIndex func() uint32) *Prober {
	return &Prober{
		GetIfIndex:  getIfIndex,
		Samples:     4,
		PerProbeTTL: 700 * time.Millisecond,
		SampleDelay: 25 * time.Millisecond,
	}
}

func (p *Prober) effectiveSamples() int {
	if p.Samples <= 0 {
		return 4
	}
	return p.Samples
}

func (p *Prober) effectiveTimeout() time.Duration {
	if p.PerProbeTTL <= 0 {
		return 700 * time.Millisecond
	}
	return p.PerProbeTTL
}

func (p *Prober) effectiveDelay() time.Duration {
	if p.SampleDelay < 0 {
		return 0
	}
	if p.SampleDelay == 0 {
		return 25 * time.Millisecond
	}
	return p.SampleDelay
}

func (p *Prober) localIPv4() netip.Addr {
	if p.GetLocalIPv4 != nil {
		if ip := p.GetLocalIPv4(); ip.IsValid() {
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}

func (p *Prober) boundDialer(timeout time.Duration, isLoopback bool) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			if p.GetIfIndex == nil || isLoopback {
				return nil
			}
			if host, _, err := net.SplitHostPort(address); err == nil {
				if ip, pErr := netip.ParseAddr(host); pErr == nil && ip.IsLoopback() {
					return nil
				}
			}
			return tun.BindRawSocketToInterface(network, c, p.GetIfIndex())
		},
	}
}

// ParseProbeTarget extracts a normalized host and port from a URL (https/http/tls/quic/udp),
// host:port, or bare IP/hostname string.
func ParseProbeTarget(raw string) (string, uint16, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, errors.New("empty probe target")
	}

	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Hostname() == "" {
			return "", 0, fmt.Errorf("invalid probe target URL %q", raw)
		}
		host := u.Hostname()
		if portStr := u.Port(); portStr != "" {
			pv, pErr := strconv.Atoi(portStr)
			if pErr != nil || pv <= 0 || pv > 65535 {
				return "", 0, fmt.Errorf("invalid port in %q", raw)
			}
			return host, uint16(pv), nil
		}
		switch strings.ToLower(u.Scheme) {
		case "http":
			return host, 80, nil
		case "tls", "quic":
			return host, 853, nil
		case "udp":
			return host, 53, nil
		default:
			return host, 443, nil
		}
	}

	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return ap.Addr().Unmap().String(), ap.Port(), nil
	}
	if ip, err := netip.ParseAddr(strings.Trim(trimmed, "[]")); err == nil {
		return ip.Unmap().String(), 443, nil
	}
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil && host != "" {
		pv, pErr := strconv.Atoi(portStr)
		if pErr != nil || pv <= 0 || pv > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", raw)
		}
		return strings.Trim(host, "[]"), uint16(pv), nil
	}
	// Bare hostname (strip any trailing path).
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if trimmed == "" {
		return "", 0, fmt.Errorf("invalid probe target %q", raw)
	}
	return trimmed, 443, nil
}

// ProbeAll concurrently evaluates tunnel endpoint candidates and selects diverse primary + secondary.
// Cloudflare Anycast IPs appearing across multiple ports are probed once per unique L3 IP and
// projected onto each candidate port, halving probe time and socket churn.
func (p *Prober) ProbeAll(ctx context.Context, candidates []string) ProbeSummary {
	if len(candidates) == 0 {
		candidates = DefaultAnycastCandidates()
	}
	samples := p.effectiveSamples()
	timeout := p.effectiveTimeout()

	// Deduplicate Cloudflare Anycast L3 IP probes using per-IP singleflight caching.
	type ipCacheEntry struct {
		done chan struct{}
		m    EndpointMetrics
	}
	var cacheMu sync.Mutex
	ipCache := make(map[netip.Addr]*ipCacheEntry, len(candidates))

	return p.probeCandidatesConcurrent(ctx, candidates, func(ep string) EndpointMetrics {
		if ap, err := netip.ParseAddrPort(ep); err == nil {
			ip := ap.Addr().Unmap()
			if !ip.IsLoopback() && isCloudflareAnycast(ip) {
				cacheMu.Lock()
				ent, exists := ipCache[ip]
				if !exists {
					ent = &ipCacheEntry{done: make(chan struct{})}
					ipCache[ip] = ent
					cacheMu.Unlock()
					ent.m = p.probeOne(ctx, ep, samples, timeout)
					close(ent.done)
				} else {
					cacheMu.Unlock()
					<-ent.done
				}
				projected := ent.m
				projected.Endpoint = ep
				projected.Port = ap.Port()
				return projected
			}
		}
		return p.probeOne(ctx, ep, samples, timeout)
	})
}

// ProbePathAll concurrently evaluates general path/DNS/relay targets and ranks by quality score.
func (p *Prober) ProbePathAll(ctx context.Context, candidates []string) ProbeSummary {
	return p.probeCandidatesConcurrent(ctx, candidates, func(ep string) EndpointMetrics {
		return p.ProbePath(ctx, ep)
	})
}

func (p *Prober) probeCandidatesConcurrent(
	ctx context.Context,
	candidates []string,
	fn func(string) EndpointMetrics,
) ProbeSummary {
	results := make([]EndpointMetrics, len(candidates))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)

	for i, cand := range candidates {
		wg.Add(1)
		go func(idx int, ep string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			results[idx] = fn(ep)
		}(i, cand)
	}
	wg.Wait()

	var reachable []EndpointMetrics
	for _, m := range results {
		if m.Reachable {
			reachable = append(reachable, m)
		}
	}

	sort.Slice(reachable, func(i, j int) bool {
		return reachable[i].Score < reachable[j].Score
	})

	summary := ProbeSummary{All: results}
	if len(reachable) > 0 {
		summary.Primary = reachable[0]
		if len(reachable) > 1 {
			// Enforce IP & subnet diversity when selecting Secondary so failover never lands on
			// the exact same Anycast IP or blocked UDP port as Primary!
			bestIdx := -1
			// Tier 1: different /24 subnet AND different port
			for i := 1; i < len(reachable); i++ {
				if isDiverseSubnet(summary.Primary.IP, reachable[i].IP) && reachable[i].Port != summary.Primary.Port {
					bestIdx = i
					break
				}
			}
			// Tier 2: different IP
			if bestIdx < 0 {
				for i := 1; i < len(reachable); i++ {
					if reachable[i].IP != summary.Primary.IP {
						bestIdx = i
						break
					}
				}
			}
			// Tier 3: fallback to next-best distinct endpoint (e.g. loopback multi-port tests)
			if bestIdx < 0 {
				bestIdx = 1
			}
			sec := reachable[bestIdx]
			summary.Secondary = &sec
		}
	}
	return summary
}

func isDiverseSubnet(a, b netip.Addr) bool {
	if !a.IsValid() || !b.IsValid() || a == b {
		return false
	}
	a, b = a.Unmap(), b.Unmap()
	if a.Is4() && b.Is4() {
		ba, bb := a.As4(), b.As4()
		return ba[0] != bb[0] || ba[1] != bb[1] || ba[2] != bb[2]
	}
	return a != b
}

// ProbePath measures RTT, jitter, and packet loss to a DNS upstream, relay URL, or IP:port target
// over the physical NIC using ICMP Echo first (for non-loopback IPv4) with automatic TCP fallback.
func (p *Prober) ProbePath(ctx context.Context, target string) EndpointMetrics {
	host, port, err := ParseProbeTarget(target)
	if err != nil {
		return EndpointMetrics{Endpoint: target, PacketLoss: 100, Score: math.MaxFloat64, MeasuredAt: time.Now().UTC()}
	}
	samples := p.effectiveSamples()
	timeout := p.effectiveTimeout()
	delay := p.effectiveDelay()

	ip, parseErr := netip.ParseAddr(host)
	isIP := parseErr == nil
	if isIP {
		ip = ip.Unmap()
	}

	// Prefer physical-NIC-bound ICMP Echo for remote IPv4 targets so ISP TCP throttling or
	// middlebox SYN drops on port 443 do not mask real L3 reachability.
	if isIP && ip.Is4() && !ip.IsLoopback() {
		icmpSamples := probeICMPBurst(ctx, p.localIPv4(), ip, samples, timeout, delay)
		m := summarizeProbeSamples(target, ip, port, ProbeMethodICMP, icmpSamples)
		if m.Reachable {
			return m
		}
	}

	tcpTarget := net.JoinHostPort(host, strconv.Itoa(int(port)))
	tcpSamples := p.probeTCPBurst(ctx, tcpTarget, isIP && ip.IsLoopback(), samples, timeout, delay)
	return summarizeProbeSamples(target, ip, port, ProbeMethodTCP, tcpSamples)
}

// ProbeSingle sends a single probe sample using the preferred method (or auto-selects when empty)
// for lightweight rolling-window live telemetry while connected.
func (p *Prober) ProbeSingle(
	ctx context.Context,
	target string,
	preferred ProbeMethod,
	timeout time.Duration,
) (ProbeSample, ProbeMethod) {
	host, port, err := ParseProbeTarget(target)
	if err != nil {
		return ProbeSample{}, preferred
	}
	if timeout <= 0 {
		timeout = p.effectiveTimeout()
	}

	ip, parseErr := netip.ParseAddr(host)
	isIP := parseErr == nil
	if isIP {
		ip = ip.Unmap()
	}
	isLoopback := isIP && ip.IsLoopback()
	hostPort := net.JoinHostPort(host, strconv.Itoa(int(port)))

	switch preferred {
	case ProbeMethodICMP:
		if isIP && ip.Is4() && !isLoopback {
			return probeICMPSingle(ctx, p.localIPv4(), ip, timeout), ProbeMethodICMP
		}
		return p.probeTCPSingle(ctx, hostPort, isLoopback, timeout), ProbeMethodTCP

	case ProbeMethodTCP:
		tcpPort := port
		if isIP && isCloudflareAnycast(ip) && tcpPort != 443 {
			tcpPort = 443
		}
		tcpAddr := net.JoinHostPort(host, strconv.Itoa(int(tcpPort)))
		return p.probeTCPSingle(ctx, tcpAddr, isLoopback, timeout), ProbeMethodTCP

	case ProbeMethodUDP:
		return p.probeUDPSingle(ctx, hostPort, isLoopback, timeout, 0), ProbeMethodUDP

	default:
		if isIP && ip.Is4() && !isLoopback {
			s := probeICMPSingle(ctx, p.localIPv4(), ip, timeout)
			if s.Reachable {
				return s, ProbeMethodICMP
			}
		}
		tcpPort := port
		if isIP && isCloudflareAnycast(ip) && tcpPort != 443 {
			tcpPort = 443
		}
		tcpAddr := net.JoinHostPort(host, strconv.Itoa(int(tcpPort)))
		s := p.probeTCPSingle(ctx, tcpAddr, isLoopback, timeout)
		if s.Reachable {
			return s, ProbeMethodTCP
		}
		if isIP && ip.Is4() && !isLoopback {
			return ProbeSample{}, ProbeMethodICMP
		}
		return ProbeSample{}, ProbeMethodTCP
	}
}

// probeOne evaluates a WireGuard/Anycast UDP endpoint candidate.
func (p *Prober) probeOne(ctx context.Context, endpoint string, samples int, timeout time.Duration) EndpointMetrics {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return p.ProbePath(ctx, endpoint)
	}
	ip := ap.Addr().Unmap()
	delay := p.effectiveDelay()

	// Loopback UDP targets (unit tests / local mock responders): strictly UDP only.
	if ip.IsLoopback() {
		udpSamples := p.probeUDPBurst(ctx, endpoint, true, samples, timeout, delay)
		return summarizeProbeSamples(endpoint, ip, ap.Port(), ProbeMethodUDP, udpSamples)
	}

	// Cloudflare WARP Anycast silently discards invalid-MAC1 WireGuard Type-1 handshakes by design.
	// Measure true L3 RTT/jitter/loss directly via physical-NIC-bound ICMP, falling back to TCP/443
	// if ICMP Echo is blocked by a local/corporate firewall.
	if isCloudflareAnycast(ip) {
		if ip.Is4() {
			icmpSamples := probeICMPBurst(ctx, p.localIPv4(), ip, samples, timeout, delay)
			if m := summarizeProbeSamples(endpoint, ip, ap.Port(), ProbeMethodICMP, icmpSamples); m.Reachable {
				return m
			}
		}
		tcpTarget := net.JoinHostPort(ip.String(), "443")
		tcpSamples := p.probeTCPBurst(ctx, tcpTarget, false, samples, timeout, delay)
		return summarizeProbeSamples(endpoint, ip, ap.Port(), ProbeMethodTCP, tcpSamples)
	}

	// Custom / BYO WireGuard remote endpoint: try one quick UDP probe first; if silently dropped,
	// measure L3 RTT/jitter/loss over physical-NIC-bound ICMP (then TCP fallback).
	firstTTL := timeout
	if firstTTL > 350*time.Millisecond {
		firstTTL = 350 * time.Millisecond
	}
	firstUDP := p.probeUDPSingle(ctx, endpoint, false, firstTTL, 0)
	if firstUDP.Reachable {
		udpSamples := make([]ProbeSample, 0, samples)
		udpSamples = append(udpSamples, firstUDP)
		for s := 1; s < samples; s++ {
			if ctx.Err() != nil {
				break
			}
			if delay > 0 && !sleepContext(ctx, delay) {
				break
			}
			udpSamples = append(udpSamples, p.probeUDPSingle(ctx, endpoint, false, timeout, s))
		}
		return summarizeProbeSamples(endpoint, ip, ap.Port(), ProbeMethodUDP, udpSamples)
	}

	if ip.Is4() {
		icmpSamples := probeICMPBurst(ctx, p.localIPv4(), ip, samples, timeout, delay)
		if m := summarizeProbeSamples(endpoint, ip, ap.Port(), ProbeMethodICMP, icmpSamples); m.Reachable {
			return m
		}
	}

	tcpSamples := p.probeTCPBurst(ctx, endpoint, false, samples, timeout, delay)
	return summarizeProbeSamples(endpoint, ip, ap.Port(), ProbeMethodTCP, tcpSamples)
}

func (p *Prober) probeUDPBurst(
	ctx context.Context,
	endpoint string,
	isLoopback bool,
	samples int,
	timeout time.Duration,
	delay time.Duration,
) []ProbeSample {
	out := make([]ProbeSample, 0, samples)
	for s := 0; s < samples; s++ {
		if ctx.Err() != nil {
			break
		}
		if s > 0 && delay > 0 && !sleepContext(ctx, delay) {
			break
		}
		out = append(out, p.probeUDPSingle(ctx, endpoint, isLoopback, timeout, s))
	}
	return out
}

func (p *Prober) probeUDPSingle(
	ctx context.Context,
	endpoint string,
	isLoopback bool,
	timeout time.Duration,
	seq int,
) ProbeSample {
	if ctx.Err() != nil {
		return ProbeSample{}
	}
	dialer := p.boundDialer(timeout, isLoopback)
	conn, dErr := dialer.DialContext(ctx, "udp", endpoint)
	if dErr != nil {
		return ProbeSample{}
	}
	defer conn.Close()

	// Craft a 148-byte WireGuard Type-1 Initiation probe datagram.
	probe := make([]byte, 148)
	probe[0] = 1 // MessageInitiationType
	_, _ = rand.Read(probe[4:])
	binary.LittleEndian.PutUint32(probe[4:8], uint32(0xAE615000+seq))

	_ = conn.SetDeadline(time.Now().Add(timeout))
	recvBuf := make([]byte, 512)
	start := time.Now()
	if _, wErr := conn.Write(probe); wErr != nil {
		return ProbeSample{}
	}
	n, rErr := conn.Read(recvBuf)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if rErr != nil || n <= 0 {
		return ProbeSample{}
	}
	if elapsedMs <= 0 {
		elapsedMs = 0.1
	}
	return ProbeSample{
		RTTMs:     math.Round(elapsedMs*100) / 100,
		Reachable: true,
	}
}

func (p *Prober) probeTCPBurst(
	ctx context.Context,
	target string,
	isLoopback bool,
	samples int,
	timeout time.Duration,
	delay time.Duration,
) []ProbeSample {
	out := make([]ProbeSample, 0, samples)
	for s := 0; s < samples; s++ {
		if ctx.Err() != nil {
			break
		}
		if s > 0 && delay > 0 && !sleepContext(ctx, delay) {
			break
		}
		sample := p.probeTCPSingle(ctx, target, isLoopback, timeout)
		if !sample.Reachable && ctx.Err() != nil {
			break
		}
		out = append(out, sample)
	}
	return out
}

func (p *Prober) probeTCPSingle(
	ctx context.Context,
	target string,
	isLoopback bool,
	timeout time.Duration,
) ProbeSample {
	if ctx.Err() != nil {
		return ProbeSample{}
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := p.boundDialer(timeout, isLoopback)
	start := time.Now()
	c, tErr := dialer.DialContext(dialCtx, "tcp", target)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if tErr != nil {
		return ProbeSample{}
	}
	_ = c.Close()
	if elapsedMs <= 0 {
		elapsedMs = 0.1
	}
	return ProbeSample{
		RTTMs:     math.Round(elapsedMs*100) / 100,
		Reachable: true,
	}
}

func summarizeProbeSamples(
	endpoint string,
	ip netip.Addr,
	port uint16,
	method ProbeMethod,
	samples []ProbeSample,
) EndpointMetrics {
	total := len(samples)
	rtts := make([]float64, 0, total)
	for _, s := range samples {
		if s.Reachable && s.RTTMs > 0 {
			rtts = append(rtts, s.RTTMs)
		}
	}

	if len(rtts) == 0 {
		return EndpointMetrics{
			Endpoint:   endpoint,
			IP:         ip,
			Port:       port,
			PacketLoss: 100,
			Reachable:  false,
			Method:     method,
			Samples:    samples,
			Score:      math.MaxFloat64,
			MeasuredAt: time.Now().UTC(),
		}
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
	loss := float64(total-len(rtts)) / float64(total) * 100.0
	score := avg + jitter*1.5 + loss*5.0

	return EndpointMetrics{
		Endpoint:   endpoint,
		IP:         ip,
		Port:       port,
		RTTMs:      math.Round(avg*100) / 100,
		JitterMs:   math.Round(jitter*100) / 100,
		PacketLoss: math.Round(loss*10) / 10,
		Reachable:  true,
		Method:     method,
		Samples:    samples,
		Score:      score,
		MeasuredAt: time.Now().UTC(),
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		timer.Stop()
		return false
	}
}

func isCloudflareAnycast(ip netip.Addr) bool {
	for _, pfx := range parsedAnycastPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}
