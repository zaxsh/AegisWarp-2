//go:build windows

package router

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dpi"
	"github.com/aegiswarp/aegiswarp-2/core/internal/shield"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
	"github.com/quic-go/quic-go"
)

func TestSQLiteRouteCacheOverridesAndWipe(t *testing.T) {
	cache, err := OpenRouteCache(":memory:")
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	defer cache.Close()

	if err := cache.RecordObservation("discord.com", RouteDpiBypass, "escalated", time.Hour); err != nil {
		t.Fatalf("RecordObservation: %v", err)
	}
	rec, ok := cache.Get("discord.com")
	if !ok || rec.Route != RouteDpiBypass || rec.Hits != 1 || rec.Pinned {
		t.Fatalf("unexpected cached record: ok=%v rec=%+v", ok, rec)
	}

	// 1-click "Site Blocked VPN?" override -> pinned Direct must never be overwritten by observations.
	if err := cache.SetOverride("garantibbva.com.tr", RouteDirect); err != nil {
		t.Fatalf("SetOverride: %v", err)
	}
	_ = cache.RecordObservation("garantibbva.com.tr", RouteAnycastTunnel, "auto", time.Hour)
	pinned, ok := cache.Get("garantibbva.com.tr")
	if !ok || !pinned.Pinned || pinned.Route != RouteDirect {
		t.Fatalf("pinned override was overwritten: %+v", pinned)
	}

	// SetOverride(Auto) removes pin.
	if err := cache.SetOverride("garantibbva.com.tr", RouteAuto); err != nil {
		t.Fatalf("SetOverride(Auto): %v", err)
	}
	if _, ok := cache.Get("garantibbva.com.tr"); ok {
		t.Fatal("expected Auto override to clear record")
	}

	if err := cache.WipeAll(); err != nil {
		t.Fatalf("WipeAll: %v", err)
	}
	list, _ := cache.List(50)
	if len(list) != 0 {
		t.Fatalf("expected 0 records after wipe, got %d", len(list))
	}
}

func TestResidentialCatalogAndSmartRouterDecisions(t *testing.T) {
	cat := NewResidentialCatalog([]string{"mybank.custom.test"})
	for _, d := range []string{"sub.garantibbva.com.tr", "giris.turkiye.gov.tr", "play.valorant.com", "www.netflix.com", "api.mybank.custom.test"} {
		if !cat.Match(d) {
			t.Fatalf("expected %s to match residential catalog", d)
		}
	}
	if cat.Match("blocked-forum.example.org") {
		t.Fatal("unexpected match for unrelated domain")
	}

	cache, _ := OpenRouteCache(":memory:")
	defer cache.Close()
	settings := config.DefaultSettings()
	settings.SplitTunnel = config.SplitTunnelConfig{
		Mode: config.SplitTunnelExclude,
		Apps: []string{"valorant.exe"},
	}

	sr := NewSmartRouter(settings, nil, cache, nil, nil, nil)

	// Residential bank -> Direct with no escalation in SmartHybrid.
	route, esc, _ := sr.DecideRoute("internet.garantibbva.com.tr", tun.FlowMeta{}, settings)
	if route != RouteDirect || esc {
		t.Fatalf("expected Direct/no-escalate for bank, got %s esc=%v", route, esc)
	}

	// Excluded app -> Direct even in FullAnycastPrivacy.
	full := settings
	full.Mode = config.ModeFullAnycastPrivacy
	route, _, _ = sr.DecideRoute("anything.com", tun.FlowMeta{ProcessPath: `C:\Riot Games\VALORANT\valorant.exe`}, full)
	if route != RouteDirect {
		t.Fatalf("expected SplitTunnel Exclude to force Direct, got %s", route)
	}
}

func TestSelfHealingEscalationDirectToDPIAndTunnel(t *testing.T) {
	cache, _ := OpenRouteCache(":memory:")
	defer cache.Close()

	// Real loopback destination server that responds "HELLO-TUNNEL" when reached.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("OK-ESCALATED"))
			}(c)
		}
	}()

	var directAttempts atomic.Int32
	var tunnelAttempts atomic.Int32

	// Direct fails (simulating ISP SYN blackhole / RST); Tunnel succeeds.
	failingDirect := func(ctx context.Context, network, addr string) (net.Conn, error) {
		directAttempts.Add(1)
		return nil, errors.New("connection reset by ISP middlebox")
	}
	workingTunnel := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tunnelAttempts.Add(1)
		return net.Dial("tcp", ln.Addr().String())
	}

	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	sr := NewSmartRouter(settings, nil, cache, failingDirect, workingTunnel, nil)

	// Simulate an HTTP/80 client flow through HandleTCP.
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("198.51.100.5"),
			DstPort:  80,
		})
		close(done)
	}()

	_, _ = c1.Write([]byte("GET / HTTP/1.1\r\nHost: censored.example.org\r\n\r\n"))
	resp, _ := io.ReadAll(c1)
	_ = c1.Close()
	<-done

	if string(resp) != "OK-ESCALATED" {
		t.Fatalf("expected self-healed response OK-ESCALATED, got %q", string(resp))
	}
	if tunnelAttempts.Load() != 1 {
		t.Fatalf("expected 1 escalated tunnel dial, got %d", tunnelAttempts.Load())
	}
	// Verify winning route was persisted in SQLite!
	rec, ok := cache.Get("censored.example.org")
	if !ok || rec.Route != RouteAnycastTunnel {
		t.Fatalf("expected cached AnycastTunnel route in SQLite, got ok=%v rec=%+v", ok, rec)
	}

	// Now verify ZeroVpnIpAccelerator mode NEVER dials Engine B tunnel even when Direct fails!
	tunnelAttempts.Store(0)
	zeroSettings := config.DefaultSettings()
	zeroSettings.Mode = config.ModeZeroVpnIpAccelerator
	sr.UpdateSettings(zeroSettings)

	c3, c4 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c4, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("198.51.100.6"),
			DstPort:  80,
		})
		close(done2)
	}()
	_, _ = c3.Write([]byte("GET / HTTP/1.1\r\nHost: zero-vpn-only.example.org\r\n\r\n"))
	_ = c3.Close()
	<-done2

	if tunnelAttempts.Load() != 0 {
		t.Fatalf("ZeroVpnIpAccelerator dialed Engine B %d times (strictly forbidden!)", tunnelAttempts.Load())
	}
}

func TestSelfHealingDetectsMiddleboxRSTAndEscalatesToDPIBypass(t *testing.T) {
	cache, _ := OpenRouteCache(":memory:")
	defer cache.Close()

	// Simulated ISP DPI middlebox: resets connection when seeing plain "Host:" in single write,
	// allows connection through when DPI-Bypass rewrites "hOsT:" and splits segments!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				n, _ := conn.Read(buf)
				firstChunk := string(buf[:n])
				// Plain Direct write sends entire "Host: youtube.example.test" in one chunk -> DPI RST!
				if len(firstChunk) > 20 && firstChunk[:4] == "GET " && containsSubstr(firstChunk, "Host: youtube.example.test") {
					return // Immediate close/RST without response
				}
				// Real HTTP server reads remaining fragmented request headers until \r\n\r\n.
				acc := firstChunk
				for !containsSubstr(acc, "\r\n\r\n") {
					m, rErr := conn.Read(buf)
					if m > 0 {
						acc += string(buf[:m])
					}
					if rErr != nil {
						break
					}
				}
				// DPI-Bypass splits writes and sends "hOsT:" -> passes middlebox!
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"))
			}(c)
		}
	}()

	directToMiddlebox := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}

	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	settings.DPI.SplitChunkDelayMs = 2
	sr := NewSmartRouter(settings, nil, cache, directToMiddlebox, nil, nil)

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("198.51.100.42"),
			DstPort:  80,
		})
		close(done)
	}()

	_, _ = c1.Write([]byte("GET / HTTP/1.1\r\nHost: youtube.example.test\r\n\r\n"))
	resp, _ := io.ReadAll(c1)
	_ = c1.Close()
	<-done

	if !containsSubstr(string(resp), "200 OK") {
		t.Fatalf("expected self-healed DPI-Bypass 200 OK response, got %q", string(resp))
	}
	rec, ok := cache.Get("youtube.example.test")
	if !ok || rec.Route != RouteDpiBypass {
		t.Fatalf("expected cached DpiBypass in SQLite, got ok=%v rec=%+v", ok, rec)
	}
}

func containsSubstr(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexStr(s, sub) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestSmartRouterSNIBlockingDoHGuardAndYouTubeContentShield(t *testing.T) {
	ca, err := shield.NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}

	// Mock upstream YouTube TLS server returning player JSON with embedded ads.
	ytUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"videoDetails":{"videoId":"yt999"},"adPlacements":[{"id":"pre"}],"playerAds":[{"id":"mid"}]}`))
	}))
	defer ytUpstream.Close()

	settings := config.DefaultSettings()
	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	dnsSrv := dns.NewServer(settings.DNS, ns, dns.NewUpstreamResolver(settings.DNS, nil), nil, nil)
	shieldEng := shield.NewEngine(settings.ContentShield, ns, nil)
	shieldEng.SetCertAuthority(ca)
	shieldEng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	var directDials atomic.Int32
	var tunnelDials atomic.Int32

	directFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		directDials.Add(1)
		return net.Dial("tcp", strings.TrimPrefix(ytUpstream.URL, "https://"))
	}
	tunnelFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tunnelDials.Add(1)
		return net.Dial("tcp", strings.TrimPrefix(ytUpstream.URL, "https://"))
	}

	cache, _ := OpenRouteCache(":memory:")
	defer cache.Close()
	sr := NewSmartRouter(settings, dnsSrv, cache, directFn, tunnelFn, nil)
	sr.SetContentShield(shieldEng)

	// 1. SNI-level NetShield block: ads.tiktok.com over HTTPS must be blocked WITHOUT dialing upstream!
	c1, c2 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("198.51.100.10"),
			DstPort:  443,
		})
		close(done1)
	}()
	tc1 := tls.Client(c1, &tls.Config{ServerName: "ads.tiktok.com", InsecureSkipVerify: true})
	if err := tc1.Handshake(); err == nil {
		t.Fatal("expected SNI-blocked ad domain ads.tiktok.com handshake to fail")
	}
	_ = tc1.Close()
	<-done1
	if directDials.Load() != 0 || tunnelDials.Load() != 0 {
		t.Fatalf("SNI-blocked ad domain dialed upstream! direct=%d tunnel=%d", directDials.Load(), tunnelDials.Load())
	}

	// 2. Browser DoH bypass guard: doh.opendns.com:443 must be rejected WITHOUT dialing upstream!
	c3, c4 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c4, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("146.112.41.2"),
			DstPort:  443,
		})
		close(done2)
	}()
	tc2 := tls.Client(c3, &tls.Config{ServerName: "doh.opendns.com", InsecureSkipVerify: true})
	if err := tc2.Handshake(); err == nil {
		t.Fatal("expected browser DoH bypass host doh.opendns.com to be rejected")
	}
	_ = tc2.Close()
	<-done2
	if directDials.Load() != 0 || tunnelDials.Load() != 0 {
		t.Fatalf("DoH bypass host dialed upstream! direct=%d tunnel=%d", directDials.Load(), tunnelDials.Load())
	}

	// 3. Virtual Surrogate Sinkhole (10.64.0.3): static.doubleclick.net/instream/ad_status.js -> 200 OK google_ad_status=1, ZERO upstream dials!
	c5, c6 := net.Pipe()
	done3 := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c6, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr(tun.VirtualSurrogateIP),
			DstPort:  443,
		})
		close(done3)
	}()
	surrClient := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tc := tls.Client(c5, &tls.Config{ServerName: "static.doubleclick.net", RootCAs: ca.RootCertPool()})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}
	respSurr, err := surrClient.Get("https://static.doubleclick.net/instream/ad_status.js")
	if err != nil {
		t.Fatalf("surrogate GET failed: %v", err)
	}
	surrBody, _ := io.ReadAll(respSurr.Body)
	respSurr.Body.Close()
	surrClient.CloseIdleConnections()
	<-done3
	if !strings.Contains(string(surrBody), "window.google_ad_status = 1") {
		t.Fatalf("unexpected surrogate payload: %q", string(surrBody))
	}
	if directDials.Load() != 0 || tunnelDials.Load() != 0 {
		t.Fatalf("surrogate leaked upstream connection! direct=%d tunnel=%d", directDials.Load(), tunnelDials.Load())
	}

	// 4. YouTube Content Shield in FullAnycastPrivacy mode: MUST prune ads AND dial strictly via tunnelFn (zero residential leak!).
	full := settings
	full.Mode = config.ModeFullAnycastPrivacy
	sr.UpdateSettings(full)

	c7, c8 := net.Pipe()
	done4 := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c8, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("142.250.185.78"),
			DstPort:  443,
		})
		close(done4)
	}()
	ytClient := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tc := tls.Client(c7, &tls.Config{ServerName: "www.youtube.com", RootCAs: ca.RootCertPool()})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}
	respYT, err := ytClient.Post("https://www.youtube.com/youtubei/v1/player", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("YouTube FullAnycastPrivacy POST failed: %v", err)
	}
	ytBody, _ := io.ReadAll(respYT.Body)
	respYT.Body.Close()
	ytClient.CloseIdleConnections()
	<-done4

	if strings.Contains(string(ytBody), "adPlacements") || strings.Contains(string(ytBody), "playerAds") {
		t.Fatalf("YouTube ads not stripped: %s", string(ytBody))
	}
	if !strings.Contains(string(ytBody), "yt999") {
		t.Fatalf("YouTube video metadata missing: %s", string(ytBody))
	}
	if directDials.Load() != 0 || tunnelDials.Load() == 0 {
		t.Fatalf("FullAnycastPrivacy YouTube MUST dial tunnel only: direct=%d tunnel=%d", directDials.Load(), tunnelDials.Load())
	}

	// 5. QUIC Initial for www.youtube.com in FullAnycastPrivacy MUST be dropped so browsers fall back to TCP/443 Content Shield!
	tunnelDials.Store(0)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	quicPktCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, rErr := pc.ReadFrom(buf)
		if rErr == nil && n > 0 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			quicPktCh <- cp
		}
	}()
	qCtx, qCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	_, _ = quic.DialAddr(qCtx, pc.LocalAddr().String(), &tls.Config{
		ServerName:         "www.youtube.com",
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
	}, &quic.Config{HandshakeIdleTimeout: 200 * time.Millisecond})
	qCancel()

	quicPkt := <-quicPktCh
	u1, u2 := net.Pipe()
	doneUDP := make(chan struct{})
	go func() {
		sr.HandleUDP(context.Background(), u2, tun.FlowMeta{
			Protocol: "udp",
			DstIP:    netip.MustParseAddr("142.250.185.78"),
			DstPort:  443,
		})
		close(doneUDP)
	}()
	_, _ = u1.Write(quicPkt)
	_ = u1.Close()
	<-doneUDP
	if tunnelDials.Load() != 0 || directDials.Load() != 0 {
		t.Fatalf("expected QUIC Initial for www.youtube.com to be dropped in FullAnycastPrivacy, dials: direct=%d tunnel=%d", directDials.Load(), tunnelDials.Load())
	}
}

func TestSmartHybridRecoversYouTubeFromDeadCachedAnycastTunnel(t *testing.T) {
	ca, err := shield.NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}

	ytUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"videoDetails":{"videoId":"recovered1"},"adPlacements":[{"id":"ad"}]}`))
	}))
	defer ytUpstream.Close()

	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	dnsSrv := dns.NewServer(settings.DNS, ns, dns.NewUpstreamResolver(settings.DNS, nil), nil, nil)
	shieldEng := shield.NewEngine(settings.ContentShield, ns, nil)
	shieldEng.SetCertAuthority(ca)
	shieldEng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	cache, _ := OpenRouteCache(":memory:")
	defer cache.Close()
	// Reproduce exact user failure: www.youtube.com stuck in SQLite as unpinned AnycastTunnel while WARP UDP is dead!
	_ = cache.RecordObservation("www.youtube.com", RouteAnycastTunnel, "escalated-anycast-tunnel", 6*time.Hour)

	var tunnelFails atomic.Int32
	deadTunnel := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tunnelFails.Add(1)
		return nil, context.DeadlineExceeded
	}
	workingDirect := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial("tcp", strings.TrimPrefix(ytUpstream.URL, "https://"))
	}

	sr := NewSmartRouter(settings, dnsSrv, cache, workingDirect, deadTunnel, nil)
	sr.SetContentShield(shieldEng)

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("142.251.156.4"),
			DstPort:  443,
		})
		close(done)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tc := tls.Client(c1, &tls.Config{ServerName: "www.youtube.com", RootCAs: ca.RootCertPool()})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}

	resp, err := client.Post("https://www.youtube.com/youtubei/v1/player", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("expected SmartHybrid to recover YouTube from dead AnycastTunnel, got err: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	client.CloseIdleConnections()
	<-done

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 after dead-tunnel recovery, got HTTP %d", resp.StatusCode)
	}
	if strings.Contains(string(body), "adPlacements") || !strings.Contains(string(body), "recovered1") {
		t.Fatalf("unexpected recovered YouTube payload: %s", string(body))
	}
	if tunnelFails.Load() == 0 {
		t.Fatal("expected dead cached tunnel to be attempted once before recovering via DPI-Bypass/Direct")
	}
}

func TestPeekInitialPayloadReassemblesMultiSegmentPQClientHello(t *testing.T) {
	// Construct a >2000-byte TLS 1.3 ClientHello (simulating Chrome ML-KEM PQ key share)
	// with SNI located past the 1460-byte first TCP segment boundary!
	sni := "pq-mlkem.example.test"
	paddingLen := 1600
	sniExtBodyLen := 2 + 1 + 2 + len(sni)
	extsLen := (4 + paddingLen) + (4 + sniExtBodyLen)
	bodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen
	recLen := 4 + bodyLen
	wire := make([]byte, 5+recLen)
	wire[0] = 0x16 // Handshake
	wire[1] = 0x03
	wire[2] = 0x01
	binary.BigEndian.PutUint16(wire[3:5], uint16(recLen))
	wire[5] = 0x01 // ClientHello
	wire[6] = byte(bodyLen >> 16)
	wire[7] = byte(bodyLen >> 8)
	wire[8] = byte(bodyLen)
	pos := 9
	wire[pos] = 0x03
	wire[pos+1] = 0x03
	pos += 2 + 32 // version + random
	wire[pos] = 0 // session_id_len
	pos++
	binary.BigEndian.PutUint16(wire[pos:pos+2], 2) // cipher_suites_len
	pos += 4
	wire[pos] = 1 // compression_methods_len
	pos += 2
	binary.BigEndian.PutUint16(wire[pos:pos+2], uint16(extsLen))
	pos += 2
	// Extension 1: 1600-byte padding/PQ key share (pushes SNI into TCP segment 2!)
	binary.BigEndian.PutUint16(wire[pos:pos+2], 0x0033)
	binary.BigEndian.PutUint16(wire[pos+2:pos+4], uint16(paddingLen))
	pos += 4 + paddingLen
	// Extension 2: SNI (0x0000)
	binary.BigEndian.PutUint16(wire[pos:pos+2], 0x0000)
	binary.BigEndian.PutUint16(wire[pos+2:pos+4], uint16(sniExtBodyLen))
	pos += 4
	binary.BigEndian.PutUint16(wire[pos:pos+2], uint16(1+2+len(sni)))
	pos += 2
	wire[pos] = 0x00 // host_name
	pos++
	binary.BigEndian.PutUint16(wire[pos:pos+2], uint16(len(sni)))
	pos += 2
	copy(wire[pos:], sni)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		// Deliver across two separate TCP segments (1400 bytes, then remainder).
		_, _ = c1.Write(wire[:1400])
		time.Sleep(15 * time.Millisecond)
		_, _ = c1.Write(wire[1400:])
	}()

	got := peekInitialPayload(c2, 250*time.Millisecond)
	if len(got) != len(wire) {
		t.Fatalf("expected full reassembled PQ ClientHello (%d bytes), got %d bytes", len(wire), len(got))
	}
	info, err := dpi.ParseClientHello(got)
	if err != nil || info.ServerName != sni {
		t.Fatalf("ParseClientHello on reassembled PQ ClientHello failed: err=%v sni=%q", err, info.ServerName)
	}
}

func TestSilentDropDPISpeculativeHedgingEscalatesAndCaches(t *testing.T) {
	cache, _ := OpenRouteCache(":memory:")
	defer cache.Close()

	// Simulated silent-drop DPI middlebox: when seeing unfragmented "Host: silentdrop.example.test",
	// it drops silently (no RST, holds socket open); when DPI-Bypass rewrites "hOsT:" & splits, it replies 200 OK!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				n, _ := conn.Read(buf)
				first := string(buf[:n])
				if len(first) > 20 && strings.Contains(first, "Host: silentdrop.example.test") {
					// Silent blackhole: hold connection open with zero reply until peer closes!
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				acc := first
				for !strings.Contains(acc, "\r\n\r\n") {
					m, rErr := conn.Read(buf)
					if m > 0 {
						acc += string(buf[:m])
					}
					if rErr != nil {
						break
					}
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nHEALED"))
			}(c)
		}
	}()

	directToSilentDPI := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}

	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	settings.DPI.SplitChunkDelayMs = 1
	sr := NewSmartRouter(settings, nil, cache, directToSilentDPI, nil, nil)

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("198.51.100.88"),
			DstPort:  80,
		})
		close(done)
	}()

	_, _ = c1.Write([]byte("GET / HTTP/1.1\r\nHost: silentdrop.example.test\r\n\r\n"))
	resp, _ := io.ReadAll(c1)
	_ = c1.Close()
	<-done
	elapsed := time.Since(start)

	if !strings.Contains(string(resp), "HEALED") {
		t.Fatalf("expected speculative DPI hedging to recover from silent drop, got %q", string(resp))
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("silent-drop speculative recovery took too long: %v", elapsed)
	}
	rec, ok := cache.Get("silentdrop.example.test")
	if !ok || rec.Route != RouteDpiBypass {
		t.Fatalf("expected silent-drop escalation cached as RouteDpiBypass, got ok=%v rec=%+v", ok, rec)
	}
}

func TestUDPRelayIdleTimeoutAndRouteCacheRAMPersistence(t *testing.T) {
	// 1. UDP relay exits cleanly on short idle timeout (no permanent goroutine leak!).
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a1.Close()
	defer b1.Close()

	done := make(chan struct{})
	start := time.Now()
	go func() {
		relayUDPBidirectional(context.Background(), a2, b2, 80*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
		if time.Since(start) > time.Second {
			t.Fatalf("UDP relay took too long to exit on 80ms idle timeout: %v", time.Since(start))
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("relayUDPBidirectional leaked past idle timeout")
	}

	// 2. RAM RouteCache flushes batched observations cleanly to SQLite on Close().
	dbPath := filepath.Join(t.TempDir(), "routes.db")
	c1, err := OpenRouteCache(dbPath)
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	if err := c1.RecordObservation("ram-batched.example.org", RouteDpiBypass, "ram-test", time.Hour); err != nil {
		t.Fatalf("RecordObservation: %v", err)
	}
	if rec, ok := c1.Get("ram-batched.example.org"); !ok || rec.Route != RouteDpiBypass {
		t.Fatalf("expected instant RAM hit, got ok=%v rec=%+v", ok, rec)
	}
	if err := c1.Close(); err != nil {
		t.Fatalf("Close flush failed: %v", err)
	}

	c2, err := OpenRouteCache(dbPath)
	if err != nil {
		t.Fatalf("re-open RouteCache: %v", err)
	}
	defer c2.Close()
	if rec, ok := c2.Get("ram-batched.example.org"); !ok || rec.Route != RouteDpiBypass {
		t.Fatalf("expected batched observation persisted after Close/re-open, got ok=%v rec=%+v", ok, rec)
	}
}

func TestSmartRouterIPv6FallbackToCorrelatedIPv4AndCircuitBreakerReset(t *testing.T) {
	ca, err := shield.NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}

	ytUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"videoDetails":{"videoId":"ipv4FallbackOK"},"adPlacements":[{"id":"ad"}]}`))
	}))
	defer ytUpstream.Close()
	ytAddr := strings.TrimPrefix(ytUpstream.URL, "https://")

	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	dnsSrv := dns.NewServer(settings.DNS, ns, dns.NewUpstreamResolver(settings.DNS, nil), nil, nil)
	shieldEng := shield.NewEngine(settings.ContentShield, ns, nil)
	shieldEng.SetCertAuthority(ca)
	shieldEng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	// Seed DNS correlation with BOTH IPv4 and IPv6 addresses for www.youtube.com.
	v4 := netip.MustParseAddr("142.251.155.4")
	v6 := netip.MustParseAddr("2001:4860:4826:400::")
	dnsSrv.Correlation().Record(v4, "www.youtube.com", 5*time.Minute, false)
	dnsSrv.Correlation().Record(v6, "www.youtube.com", 5*time.Minute, false)
	dnsSrv.Correlation().RecordDomainIPs("www.youtube.com", []netip.Addr{v4}, 5*time.Minute)
	dnsSrv.Correlation().RecordDomainIPs("www.youtube.com", []netip.Addr{v6}, 5*time.Minute)

	// Simulate IPv4-only physical Wi-Fi NIC: IPv6 dials fail immediately with WSAEINVAL,
	// while IPv4 dials succeed cleanly!
	ipv4OnlyDirect := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if ip, pErr := netip.ParseAddr(host); pErr == nil && ip.Is6() {
			return nil, errors.New("dial tcp [" + host + "]:443: An invalid argument was supplied.")
		}
		return net.Dial("tcp", ytAddr)
	}

	cache, _ := OpenRouteCache(":memory:")
	defer cache.Close()
	sr := NewSmartRouter(settings, dnsSrv, cache, ipv4OnlyDirect, nil, nil)
	sr.SetContentShield(shieldEng)

	// 1. Verify SetDialers resets a previously tripped tunnel circuit breaker immediately.
	sr.recordTunnelFailure()
	sr.recordTunnelFailure()
	if sr.canAttemptTunnel() {
		t.Fatal("expected tunnel circuit breaker open after 2 consecutive failures")
	}
	sr.SetDialers(ipv4OnlyDirect, nil)
	if !sr.canAttemptTunnel() {
		t.Fatal("expected SetDialers to reset stale tunnel circuit breaker immediately")
	}

	// 2. Client connects to IPv6 [2001:4860:4826:400::]:443 for www.youtube.com ->
	//    Content Shield MUST transparently fall back to correlated IPv4 and return HTTP 200!
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    v6,
			DstPort:  443,
		})
		close(done)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tc := tls.Client(c1, &tls.Config{ServerName: "www.youtube.com", RootCAs: ca.RootCertPool()})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}

	resp, err := client.Post("https://www.youtube.com/youtubei/v1/browse", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("YouTube IPv6->IPv4 fallback failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	client.CloseIdleConnections()
	<-done

	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "ipv4FallbackOK") {
		t.Fatalf("expected HTTP 200 with ipv4FallbackOK via correlated IPv4 fallback, got HTTP %d body=%q", resp.StatusCode, string(body))
	}
}

func TestFullAnycastDoesNotPoisonSmartHybridCacheAndDirectQUICPassesThrough(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "routes.db")
	cache, err := OpenRouteCache(dbPath)
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}

	// Seed a pinned override + legacy polluted records directly in cache, flush via Close, and re-open.
	if err := cache.SetOverride("pinned.example.org", RouteAnycastTunnel); err != nil {
		t.Fatalf("SetOverride: %v", err)
	}
	_ = cache.RecordObservation("polluted-full.example.org", RouteAnycastTunnel, "full-anycast", 6*time.Hour)
	_ = cache.RecordObservation("polluted-cached.example.org", RouteAnycastTunnel, "cached-tunnel", 6*time.Hour)
	_ = cache.RecordObservation("genuine-dpi.example.org", RouteDpiBypass, "escalated-dpi-bypass", 2*time.Hour)
	if err := cache.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cache, err = OpenRouteCache(dbPath)
	if err != nil {
		t.Fatalf("re-open OpenRouteCache: %v", err)
	}
	defer cache.Close()

	if _, ok := cache.Get("polluted-full.example.org"); ok {
		t.Fatal("expected legacy unpinned full-anycast record to be auto-purged on startup")
	}
	if _, ok := cache.Get("polluted-cached.example.org"); ok {
		t.Fatal("expected legacy unpinned cached-tunnel record to be auto-purged on startup")
	}
	if rec, ok := cache.Get("pinned.example.org"); !ok || !rec.Pinned || rec.Route != RouteAnycastTunnel {
		t.Fatalf("expected pinned override preserved, got ok=%v rec=%+v", ok, rec)
	}
	genRec, ok := cache.Get("genuine-dpi.example.org")
	if !ok || genRec.Route != RouteDpiBypass {
		t.Fatalf("expected genuine escalated-dpi-bypass preserved, got ok=%v rec=%+v", ok, genRec)
	}
	origExp := genRec.ExpiresAtUTC
	cache.RecordHit("genuine-dpi.example.org")
	genAfter, _ := cache.Get("genuine-dpi.example.org")
	if genAfter.Hits != genRec.Hits+1 || !genAfter.ExpiresAtUTC.Equal(origExp) {
		t.Fatalf("RecordHit must increment hits without extending expiry: before=%+v after=%+v", genRec, genAfter)
	}

	// Verify FullAnycastPrivacy TCP flows NEVER persist AnycastTunnel into SmartHybrid's RouteCache!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"))
			}(c)
		}
	}()

	var procLookups atomic.Int32
	fullSettings := config.DefaultSettings()
	fullSettings.Mode = config.ModeFullAnycastPrivacy
	dialOK := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}
	sr := NewSmartRouter(fullSettings, nil, cache, dialOK, dialOK, nil)

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    netip.MustParseAddr("198.51.100.77"),
			DstPort:  80,
			ResolveProcess: func() (uint32, string) {
				procLookups.Add(1)
				return 1234, `C:\Program Files\Browser\chrome.exe`
			},
		})
		close(done)
	}()
	_, _ = c1.Write([]byte("GET / HTTP/1.1\r\nHost: clean-site.example.org\r\n\r\n"))
	_, _ = io.ReadAll(c1)
	_ = c1.Close()
	<-done

	if _, poisoned := cache.Get("clean-site.example.org"); poisoned {
		t.Fatal("FullAnycastPrivacy poisoned RouteCache with AnycastTunnel for clean-site.example.org")
	}
	if procLookups.Load() != 0 {
		t.Fatalf("lazy process lookup fired %d times on non-YouTube/non-Surrogate flow", procLookups.Load())
	}

	// Verify SmartHybrid passes HTTP/3 QUIC Initial packets straight through on uncensored Direct
	// sites, while still dropping QUIC Initial for domains routed via RouteDpiBypass.
	hybrid := config.DefaultSettings()
	hybrid.Mode = config.ModeSmartHybrid
	hybrid.DPI.Enabled = true
	hybrid.DPI.QuicHandling = config.QuicDropFallback
	sr.UpdateSettings(hybrid)

	// Capture a real QUIC v1 Initial packet on a dedicated sink per SNI so retransmits never bleed across cases.
	captureQUIC := func(sni string) []byte {
		udpSink, lErr := net.ListenPacket("udp4", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("ListenPacket: %v", lErr)
		}
		defer udpSink.Close()
		pktCh := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 4096)
			_ = udpSink.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, rErr := udpSink.ReadFrom(buf)
			if rErr == nil && n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				pktCh <- cp
			}
		}()
		qCtx, qCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, _ = quic.DialAddr(qCtx, udpSink.LocalAddr().String(), &tls.Config{
			ServerName:         sni,
			NextProtos:         []string{"h3"},
			InsecureSkipVerify: true,
		}, &quic.Config{HandshakeIdleTimeout: 150 * time.Millisecond})
		qCancel()
		pkt := <-pktCh
		gotSNI, sErr := dpi.ExtractQUICInitialSNI(pkt)
		if sErr != nil || gotSNI != sni {
			t.Fatalf("captured QUIC packet SNI mismatch: got=%q err=%v want=%q", gotSNI, sErr, sni)
		}
		return pkt
	}

	var directUDPDials atomic.Int32
	udpEcho, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket echo: %v", err)
	}
	defer udpEcho.Close()
	sr.SetDialers(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "udp" {
			directUDPDials.Add(1)
			return net.Dial("udp", udpEcho.LocalAddr().String())
		}
		return dialOK(ctx, network, addr)
	}, dialOK)

	// 1) Direct site QUIC Initial -> MUST be forwarded (not dropped!).
	directQuic := captureQUIC("clean-quic.example.org")
	u1, u2 := net.Pipe()
	doneU1 := make(chan struct{})
	go func() {
		sr.HandleUDP(context.Background(), u2, tun.FlowMeta{
			Protocol: "udp",
			DstIP:    netip.MustParseAddr("198.51.100.90"),
			DstPort:  443,
		})
		close(doneU1)
	}()
	_, _ = u1.Write(directQuic)
	_ = u1.Close()
	<-doneU1
	if directUDPDials.Load() != 1 {
		t.Fatalf("expected Direct QUIC Initial to pass through (1 UDP dial), got %d", directUDPDials.Load())
	}

	// 2) Cached DpiBypass site QUIC Initial -> MUST still be dropped for instant TCP DPI-Bypass fallback!
	directUDPDials.Store(0)
	dpiQuic := captureQUIC("genuine-dpi.example.org")
	u3, u4 := net.Pipe()
	doneU2 := make(chan struct{})
	go func() {
		sr.HandleUDP(context.Background(), u4, tun.FlowMeta{
			Protocol: "udp",
			DstIP:    netip.MustParseAddr("198.51.100.91"),
			DstPort:  443,
		})
		close(doneU2)
	}()
	_, _ = u3.Write(dpiQuic)
	_ = u3.Close()
	<-doneU2
	if directUDPDials.Load() != 0 {
		t.Fatalf("expected DpiBypass QUIC Initial to be dropped for TCP fallback (0 dials), got %d", directUDPDials.Load())
	}

	// 3) Shared Google Anycast IP QUIC defense:
	//    When www.youtube.com and www.google.com share an IP (with www.google.com resolved last),
	//    unidentified UDP/443 packets (e.g. Short Header from a pre-existing QUIC session) MUST be
	//    dropped for TCP fallback when Content Shield is active, while explicit SNI www.google.com
	//    QUIC Initial packets STILL pass through untouched!
	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	dnsSrv := dns.NewServer(hybrid.DNS, ns, dns.NewUpstreamResolver(hybrid.DNS, nil), nil, nil)
	sharedGoogleIP := netip.MustParseAddr("142.250.187.174")
	dnsSrv.Correlation().Record(sharedGoogleIP, "www.youtube.com", 5*time.Minute, false)
	dnsSrv.Correlation().Record(sharedGoogleIP, "www.google.com", 5*time.Minute, false)

	ca, err := shield.NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}
	shEng := shield.NewEngine(hybrid.ContentShield, ns, nil)
	shEng.SetCertAuthority(ca)

	srWithShield := NewSmartRouter(hybrid, dnsSrv, cache, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "udp" {
			directUDPDials.Add(1)
			return net.Dial("udp", udpEcho.LocalAddr().String())
		}
		return dialOK(ctx, network, addr)
	}, dialOK, nil)
	srWithShield.SetContentShield(shEng)

	// 3a) Short Header UDP/443 packet to shared IP -> dropped (0 UDP dials -> TCP/443 fallback).
	directUDPDials.Store(0)
	u5, u6 := net.Pipe()
	doneU3 := make(chan struct{})
	go func() {
		srWithShield.HandleUDP(context.Background(), u6, tun.FlowMeta{
			Protocol: "udp",
			DstIP:    sharedGoogleIP,
			DstPort:  443,
		})
		close(doneU3)
	}()
	_, _ = u5.Write([]byte{0x43, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f})
	_ = u5.Close()
	<-doneU3
	if directUDPDials.Load() != 0 {
		t.Fatalf("expected Short Header QUIC to shared YouTube/Google IP to drop for TCP fallback, got %d dials", directUDPDials.Load())
	}

	// 3b) Explicit QUIC Initial with SNI=www.google.com to the SAME shared IP -> still passes through!
	directUDPDials.Store(0)
	googleQuic := captureQUIC("www.google.com")
	u7, u8 := net.Pipe()
	doneU4 := make(chan struct{})
	go func() {
		srWithShield.HandleUDP(context.Background(), u8, tun.FlowMeta{
			Protocol: "udp",
			DstIP:    sharedGoogleIP,
			DstPort:  443,
		})
		close(doneU4)
	}()
	_, _ = u7.Write(googleQuic)
	_ = u7.Close()
	<-doneU4
	if directUDPDials.Load() != 1 {
		t.Fatalf("expected explicit SNI=www.google.com QUIC Initial on shared IP to pass through (1 dial), got %d", directUDPDials.Load())
	}
}

func TestSmartHybridAntiFalseVPNEscalationAndDirectRecovery(t *testing.T) {
	// 1. ResidentialCatalog protects deepai.org and its API subdomains (api2.deepai.org).
	cat := NewResidentialCatalog(nil)
	for _, d := range []string{"deepai.org", "api2.deepai.org"} {
		if !cat.Match(d) {
			t.Fatalf("expected %s to match ResidentialCatalog", d)
		}
	}

	// 2. Parent-domain pinned overrides protect subdomains (and override stale unpinned subdomain escalations),
	//    while exact subdomain pins still take precedence over parent pins.
	dbPath := filepath.Join(t.TempDir(), "anti_vpn_routes.db")
	cache, err := OpenRouteCache(dbPath)
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	_ = cache.RecordObservation("api2.vpnblock.example.org", RouteAnycastTunnel, "escalated-anycast-tunnel", 15*time.Minute)
	if err := cache.SetOverride("vpnblock.example.org", RouteDirect); err != nil {
		t.Fatalf("SetOverride parent: %v", err)
	}
	rec, ok := cache.Get("api2.vpnblock.example.org")
	if !ok || !rec.Pinned || rec.Route != RouteDirect {
		t.Fatalf("expected parent Direct pin to protect api2.vpnblock.example.org, got ok=%v rec=%+v", ok, rec)
	}
	if err := cache.SetOverride("tunnel.vpnblock.example.org", RouteAnycastTunnel); err != nil {
		t.Fatalf("SetOverride child: %v", err)
	}
	childRec, ok := cache.Get("tunnel.vpnblock.example.org")
	if !ok || !childRec.Pinned || childRec.Route != RouteAnycastTunnel {
		t.Fatalf("expected exact child pin to override parent pin, got ok=%v rec=%+v", ok, childRec)
	}

	// 3. Startup auto-heal purges legacy 2-hour unpinned AnycastTunnel entries (>30m remaining TTL)
	//    while preserving fresh <=15m AnycastTunnel entries and pinned overrides.
	_ = cache.RecordObservation("legacy-2h.example.org", RouteAnycastTunnel, "escalated-anycast-tunnel", 2*time.Hour)
	_ = cache.RecordObservation("fresh-15m.example.org", RouteAnycastTunnel, "escalated-anycast-tunnel", 15*time.Minute)
	if err := cache.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	cache, err = OpenRouteCache(dbPath)
	if err != nil {
		t.Fatalf("re-open OpenRouteCache: %v", err)
	}
	defer cache.Close()

	if _, ok := cache.Get("legacy-2h.example.org"); ok {
		t.Fatal("expected legacy 2-hour unpinned AnycastTunnel entry to be auto-healed on startup")
	}
	if fresh, ok := cache.Get("fresh-15m.example.org"); !ok || fresh.Route != RouteAnycastTunnel {
		t.Fatalf("expected fresh 15m AnycastTunnel entry preserved, got ok=%v rec=%+v", ok, fresh)
	}
	if pin, ok := cache.Get("vpnblock.example.org"); !ok || !pin.Pinned || pin.Route != RouteDirect {
		t.Fatalf("expected pinned parent override preserved across restart, got ok=%v rec=%+v", ok, pin)
	}

	// 4. Cached DpiBypass failing (e.g. server rejects desynced/split requests) MUST recover via
	//    plain Direct BEFORE ever touching Cloudflare WARP AnycastTunnel, and evict stale DpiBypass!
	plainOnlyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen plainOnly: %v", err)
	}
	defer plainOnlyLn.Close()
	go func() {
		for {
			c, aErr := plainOnlyLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				n, _ := conn.Read(buf)
				first := string(buf[:n])
				// Reject DPI-desynced "hOsT:" or tiny fragmented first chunk; accept normal "Host:".
				if !strings.Contains(first, "Host: ") {
					return
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nDIRECT-OK"))
			}(c)
		}
	}()

	var tunnelDials atomic.Int32
	directPlainOnly := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial("tcp", plainOnlyLn.Addr().String())
	}
	countingTunnel := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tunnelDials.Add(1)
		return net.Dial("tcp", plainOnlyLn.Addr().String())
	}

	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	settings.DPI.SplitChunkDelayMs = 1
	sr := NewSmartRouter(settings, nil, cache, directPlainOnly, countingTunnel, nil)

	_ = cache.RecordObservation("strict-tls.example.org", RouteDpiBypass, "escalated-dpi-silent-drop", 45*time.Minute)
	runHTTPFlow := func(host string) string {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
				Protocol: "tcp",
				DstIP:    netip.MustParseAddr("198.51.100.120"),
				DstPort:  80,
			})
			close(done)
		}()
		_, _ = c1.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"))
		resp, _ := io.ReadAll(c1)
		_ = c1.Close()
		<-done
		return string(resp)
	}

	if resp := runHTTPFlow("strict-tls.example.org"); !strings.Contains(resp, "DIRECT-OK") {
		t.Fatalf("expected cached DpiBypass to recover via Direct, got %q", resp)
	}
	if tunnelDials.Load() != 0 {
		t.Fatalf("cached DpiBypass jumped to AnycastTunnel (%d dials) instead of trying Direct first!", tunnelDials.Load())
	}
	if _, stillCached := cache.Get("strict-tls.example.org"); stillCached {
		t.Fatal("expected stale unpinned DpiBypass record to be evicted after Direct recovery")
	}

	// 5. Unpinned cached AnycastTunnel recovery MUST prefer Direct over DPI-Bypass when Direct works!
	_ = cache.RecordObservation("recover-direct.example.org", RouteAnycastTunnel, "escalated-anycast-tunnel", 15*time.Minute)
	deadTunnel := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tunnelDials.Add(1)
		return nil, context.DeadlineExceeded
	}
	sr.SetDialers(directPlainOnly, deadTunnel)
	if resp := runHTTPFlow("recover-direct.example.org"); !strings.Contains(resp, "DIRECT-OK") {
		t.Fatalf("expected dead cached AnycastTunnel to recover via Direct, got %q", resp)
	}
	if _, stillCached := cache.Get("recover-direct.example.org"); stillCached {
		t.Fatal("expected stale unpinned AnycastTunnel record to be evicted upon Direct recovery")
	}

	// 6. Transient Direct TCP SYN timeout MUST retry Direct cleanly without caching DpiBypass or dialing VPN!
	tunnelDials.Store(0)
	var transientCalls atomic.Int32
	flakyOnceDirect := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if transientCalls.Add(1) <= 1 {
			return nil, context.DeadlineExceeded
		}
		return net.Dial("tcp", plainOnlyLn.Addr().String())
	}
	sr.SetDialers(flakyOnceDirect, countingTunnel)
	if resp := runHTTPFlow("transient-syn.example.org"); !strings.Contains(resp, "DIRECT-OK") {
		t.Fatalf("expected single TCP SYN timeout to succeed on Direct retry, got %q", resp)
	}
	if tunnelDials.Load() != 0 {
		t.Fatalf("single TCP SYN timeout dialed tunnel %d times", tunnelDials.Load())
	}
	if rec, cached := cache.Get("transient-syn.example.org"); cached {
		t.Fatalf("single TCP SYN timeout falsely polluted RouteCache with %+v", rec)
	}

	// 7. Recently-Direct domain MUST NOT switch mid-session onto AnycastTunnel on a single failure,
	//    but SHOULD escalate on a 2nd consecutive failure with short <=15m TTL!
	tunnelDials.Store(0)
	sr.SetDialers(directPlainOnly, countingTunnel)
	if resp := runHTTPFlow("affinity.example.org"); !strings.Contains(resp, "DIRECT-OK") {
		t.Fatalf("expected initial Direct flow to succeed, got %q", resp)
	}
	// Now simulate sudden Direct failure (RST/outage).
	sr.SetDialers(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("transient ISP drop")
	}, countingTunnel)

	// 1st failure on a recently-Direct domain -> suppressed (0 tunnel dials, nothing cached!).
	_ = runHTTPFlow("affinity.example.org")
	if tunnelDials.Load() != 0 {
		t.Fatalf("expected 1st failure on recently-Direct domain to suppress VPN escalation, got %d tunnel dials", tunnelDials.Load())
	}
	if rec, cached := cache.Get("affinity.example.org"); cached {
		t.Fatalf("1st failure on recently-Direct domain must not cache %+v", rec)
	}

	// 2nd consecutive failure within 90s -> confirmed outage/censorship -> escalates with <=15m TTL!
	if resp := runHTTPFlow("affinity.example.org"); !strings.Contains(resp, "DIRECT-OK") {
		t.Fatalf("expected 2nd consecutive failure to escalate via tunnel, got %q", resp)
	}
	if tunnelDials.Load() != 1 {
		t.Fatalf("expected 1 tunnel dial on 2nd consecutive failure, got %d", tunnelDials.Load())
	}
	escRec, ok := cache.Get("affinity.example.org")
	if !ok || escRec.Route != RouteAnycastTunnel {
		t.Fatalf("expected confirmed escalation cached as AnycastTunnel, got ok=%v rec=%+v", ok, escRec)
	}
	if rem := time.Until(escRec.ExpiresAtUTC); rem > 16*time.Minute {
		t.Fatalf("expected short <=15m TTL for auto-escalated AnycastTunnel, got %v", rem)
	}

	// 8. Unseen domain hitting a 1st-ever pure TCP connect timeout enters probation (served via tunnel
	//    without poisoning RouteCache) and only caches AnycastTunnel if a 2nd flow also times out.
	tunnelDials.Store(0)
	sr.SetDialers(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	}, countingTunnel)

	if resp := runHTTPFlow("unseen-timeout.example.org"); !strings.Contains(resp, "DIRECT-OK") {
		t.Fatalf("expected probation tunnel fallback on unseen timeout, got %q", resp)
	}
	if rec, cached := cache.Get("unseen-timeout.example.org"); cached {
		t.Fatalf("1st-ever pure TCP timeout must NOT cache AnycastTunnel yet, got %+v", rec)
	}
	// Reset global blip window so 2nd timeout for the same domain tests single-domain confirmation.
	sr.healthMu.Lock()
	sr.recentDialTimeouts = nil
	sr.healthMu.Unlock()

	if resp := runHTTPFlow("unseen-timeout.example.org"); !strings.Contains(resp, "DIRECT-OK") {
		t.Fatalf("expected 2nd consecutive unseen timeout to escalate, got %q", resp)
	}
	if rec, cached := cache.Get("unseen-timeout.example.org"); !cached || rec.Route != RouteAnycastTunnel {
		t.Fatalf("expected 2nd consecutive unseen timeout to cache AnycastTunnel, got cached=%v rec=%+v", cached, rec)
	}

	// 9. Global network blip (>=2 distinct domains timing out within 10s) MUST NOT poison RouteCache
	//    with AnycastTunnel even after repeated timeouts during the outage!
	_ = runHTTPFlow("blip-domain-a.example.org")
	_ = runHTTPFlow("blip-domain-b.example.org")
	_ = runHTTPFlow("blip-domain-b.example.org")
	if rec, cached := cache.Get("blip-domain-b.example.org"); cached {
		t.Fatalf("global network blip must not poison RouteCache with %+v", rec)
	}
}

func TestHandleTCPPreconnectYouTubeShieldAndClosedClientNoDial(t *testing.T) {
	ca, err := shield.NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}

	// Upstream mock YouTube TLS server returning player JSON with ads.
	ytUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"videoDetails":{"videoId":"preconnectOK"},"adPlacements":[{"id":"pre"}]}`))
	}))
	defer ytUpstream.Close()
	ytAddr := strings.TrimPrefix(ytUpstream.URL, "https://")

	// Upstream mock non-YouTube Google TLS server (direct pass-through on shared IP).
	googleUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("google-direct-ok"))
	}))
	defer googleUpstream.Close()
	googleAddr := strings.TrimPrefix(googleUpstream.URL, "https://")

	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	dnsSrv := dns.NewServer(settings.DNS, ns, dns.NewUpstreamResolver(settings.DNS, nil), nil, nil)
	shieldEng := shield.NewEngine(settings.ContentShield, ns, nil)
	shieldEng.SetCertAuthority(ca)
	shieldEng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	sharedIP := netip.MustParseAddr("142.250.187.174")
	dnsSrv.Correlation().Record(sharedIP, "www.youtube.com", 5*time.Minute, false)
	dnsSrv.Correlation().Record(sharedIP, "www.google.com", 5*time.Minute, false)

	var directDials atomic.Int32
	var routeToGoogle atomic.Bool
	directFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		directDials.Add(1)
		if routeToGoogle.Load() {
			return net.Dial("tcp", googleAddr)
		}
		return net.Dial("tcp", ytAddr)
	}

	cache, _ := OpenRouteCache(":memory:")
	defer cache.Close()
	sr := NewSmartRouter(settings, dnsSrv, cache, directFn, nil, nil)
	sr.SetContentShield(shieldEng)

	// 1. Immediately closed client preconnect socket -> MUST exit cleanly with ZERO upstream dials!
	cClosed1, cClosed2 := net.Pipe()
	doneClosed := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), cClosed2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    sharedIP,
			DstPort:  443,
		})
		close(doneClosed)
	}()
	_ = cClosed1.Close()
	<-doneClosed
	if directDials.Load() != 0 {
		t.Fatalf("closed client socket triggered %d wasted upstream dial(s)", directDials.Load())
	}

	// 2. Delayed Chrome preconnect (>250ms before ClientHello) to www.youtube.com on shared IP ->
	//    MUST still enter Content Shield (pruning adPlacements) instead of bypassing as smart-direct!
	c1, c2 := net.Pipe()
	doneYT := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    sharedIP,
			DstPort:  443,
		})
		close(doneYT)
	}()
	time.Sleep(350 * time.Millisecond)

	ytClient := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tc := tls.Client(c1, &tls.Config{ServerName: "www.youtube.com", RootCAs: ca.RootCertPool()})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}
	respYT, err := ytClient.Post("https://www.youtube.com/youtubei/v1/player", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("delayed preconnect YouTube POST failed: %v", err)
	}
	ytBody, _ := io.ReadAll(respYT.Body)
	respYT.Body.Close()
	ytClient.CloseIdleConnections()
	<-doneYT

	if strings.Contains(string(ytBody), "adPlacements") || !strings.Contains(string(ytBody), "preconnectOK") {
		t.Fatalf("delayed preconnect bypassed Content Shield: %s", string(ytBody))
	}

	// 3. Delayed Chrome preconnect (>250ms) to www.google.com on the SAME shared IP ->
	//    MUST pass straight through Direct untouched (never MITM'd by Content Shield!).
	routeToGoogle.Store(true)
	c3, c4 := net.Pipe()
	doneGoogle := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), c4, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    sharedIP,
			DstPort:  443,
		})
		close(doneGoogle)
	}()
	time.Sleep(350 * time.Millisecond)

	googleClient := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tc := tls.Client(c3, &tls.Config{ServerName: "www.google.com", InsecureSkipVerify: true})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}
	respG, err := googleClient.Get("https://www.google.com/")
	if err != nil {
		t.Fatalf("delayed preconnect www.google.com on shared IP failed: %v", err)
	}
	gBody, _ := io.ReadAll(respG.Body)
	respG.Body.Close()
	googleClient.CloseIdleConnections()
	<-doneGoogle

	if string(gBody) != "google-direct-ok" {
		t.Fatalf("unexpected www.google.com response on shared IP: %q", string(gBody))
	}
}

func TestSmartHybridYouTubeMediaAffinityPreventsWARPIPMismatch(t *testing.T) {
	cache, err := OpenRouteCache(":memory:")
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	defer cache.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nTUNNEL-OK"))
			}(c)
		}
	}()

	var tunnelDials atomic.Int32
	failingDirect := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	}
	workingTunnel := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tunnelDials.Add(1)
		return net.Dial("tcp", ln.Addr().String())
	}

	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	sr := NewSmartRouter(settings, nil, cache, failingDirect, workingTunnel, nil)

	runFlow := func(host string) string {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			sr.HandleTCP(context.Background(), c2, tun.FlowMeta{
				Protocol: "tcp",
				DstIP:    netip.MustParseAddr("212.156.168.14"),
				DstPort:  80,
			})
			close(done)
		}()
		_, _ = c1.Write([]byte("GET /videoplayback HTTP/1.1\r\nHost: " + host + "\r\n\r\n"))
		resp, _ := io.ReadAll(c1)
		_ = c1.Close()
		<-done
		return string(resp)
	}

	// 1. When www.youtube.com is on Direct (residential IP), googlevideo.com & *.c.youtube.com
	//    MUST NEVER escalate to AnycastTunnel on Direct timeouts (prevents HTTP 403 IP mismatch!).
	_ = runFlow("rr3---sn-u0g3uxax3-pnuy.googlevideo.com")
	_ = runFlow("rr4---sn-ajnv45-5i.c.youtube.com")
	if tunnelDials.Load() != 0 {
		t.Fatalf("expected 0 AnycastTunnel dials for googlevideo/c.youtube while www.youtube.com is Direct, got %d", tunnelDials.Load())
	}

	// 2. If www.youtube.com IS routed over AnycastTunnel (censored ISP), googlevideo.com MUST
	//    automatically follow onto AnycastTunnel so signed stream URLs match egress IP!
	_ = cache.RecordObservation("www.youtube.com", RouteAnycastTunnel, "escalated-anycast-tunnel", 15*time.Minute)
	if resp := runFlow("rr3---sn-u0g3uxax3-pnuy.googlevideo.com"); !strings.Contains(resp, "TUNNEL-OK") {
		t.Fatalf("expected googlevideo.com to follow www.youtube.com onto AnycastTunnel, got %q", resp)
	}
	if tunnelDials.Load() != 1 {
		t.Fatalf("expected 1 AnycastTunnel dial when www.youtube.com uses tunnel, got %d", tunnelDials.Load())
	}
}

func TestPostRestartQUICShortHeaderDropAndTLSSNIBackfill(t *testing.T) {
	ca, err := shield.NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}
	cache, err := OpenRouteCache(":memory:")
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	defer cache.Close()

	settings := config.DefaultSettings()
	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	dnsSrv := dns.NewServer(settings.DNS, ns, dns.NewUpstreamResolver(settings.DNS, nil), nil, nil)
	shieldEng := shield.NewEngine(settings.ContentShield, ns, nil)
	shieldEng.SetCertAuthority(ca)
	shieldEng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	ytUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ytUpstream.Close()
	upAddr := strings.TrimPrefix(ytUpstream.URL, "https://")

	var udpDials atomic.Int32
	sr := NewSmartRouter(settings, dnsSrv, cache,
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				udpDials.Add(1)
				return nil, context.DeadlineExceeded
			}
			return net.Dial("tcp", upAddr)
		},
		nil,
		nil,
	)
	sr.SetContentShield(shieldEng)

	// 1. Pre-existing QUIC 1-RTT Short-Header UDP/443 flow right after service restart (empty
	//    CorrelationTable) MUST be dropped without dialing upstream so Chrome cannot keep an
	//    unfiltered HTTP/3 YouTube session alive across restarts!
	staleIP := netip.MustParseAddr("142.250.187.206")
	shortHdr := make([]byte, 48)
	shortHdr[0] = 0x43 // QUIC 1-RTT Short Header (Form=0, Fixed=1)
	c1, c2 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		sr.HandleUDP(context.Background(), c2, tun.FlowMeta{
			Protocol: "udp",
			DstIP:    staleIP,
			DstPort:  443,
		})
		close(done1)
	}()
	_, _ = c1.Write(shortHdr)
	_ = c1.Close()
	<-done1
	if udpDials.Load() != 0 {
		t.Fatalf("expected pre-existing QUIC Short-Header flow on UDP/443 to be dropped, got %d upstream UDP dial(s)", udpDials.Load())
	}

	// 2. TLS SNI backfill on HandleTCP: when a browser connects to a cached IP with SNI=www.youtube.com
	//    without re-querying DNS, HandleTCP MUST backfill CorrelationTable so HandleUDP knows that IP!
	cachedIP := netip.MustParseAddr("142.250.185.110")
	t1, t2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		sr.HandleTCP(context.Background(), t2, tun.FlowMeta{
			Protocol: "tcp",
			DstIP:    cachedIP,
			DstPort:  443,
		})
		close(done2)
	}()
	tc := tls.Client(t1, &tls.Config{ServerName: "www.youtube.com", RootCAs: ca.RootCertPool()})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake with Content Shield failed: %v", err)
	}
	_ = tc.Close()
	<-done2

	if dom, ok := dnsSrv.Correlation().FindDomainForIP(cachedIP, shield.IsYouTubeFilteredHost); !ok || dom != "www.youtube.com" {
		t.Fatalf("expected HandleTCP TLS SNI to backfill CorrelationTable with www.youtube.com, got ok=%v dom=%q", ok, dom)
	}
}

func TestSmartHybridCircuitBreakerHalfOpenDoesNotWedge(t *testing.T) {
	settings := config.DefaultSettings()
	settings.Mode = config.ModeSmartHybrid
	settings.ContentShield.Enabled = false

	dnsSrv := dns.NewServer(settings.DNS, dns.NewNetShield(config.NetShieldOff), dns.NewUpstreamResolver(settings.DNS, nil), nil, nil)
	cache, err := OpenRouteCache(":memory:")
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	defer cache.Close()

	domain := "cached-tunnel.example"
	dstIP := netip.MustParseAddr("198.51.100.42")
	dnsSrv.Correlation().Record(dstIP, domain, 5*time.Minute, false)
	cache.RecordObservation(domain, RouteAnycastTunnel, "test", 5*time.Minute)
	rec, hasCached := cache.Get(domain)
	if !hasCached {
		t.Fatal("expected cached route record")
	}

	var directDials, tunnelDials atomic.Int32
	directFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		directDials.Add(1)
		c1, c2 := net.Pipe()
		go func() { _ = c2.Close() }()
		return c1, nil
	}
	tunnelFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tunnelDials.Add(1)
		c1, c2 := net.Pipe()
		go func() { _ = c2.Close() }()
		return c1, nil
	}

	sr := NewSmartRouter(settings, dnsSrv, cache, directFn, tunnelFn, nil)
	meta := tun.FlowMeta{Protocol: "udp", DstIP: dstIP, DstPort: 443}
	split := compileSplitTunnel(settings.SplitTunnel)

	// 1. Open breaker, expire cooldown, confirm decideRoute() does NOT claim half-open slot.
	sr.recordTunnelFailure()
	sr.recordTunnelFailure()
	sr.tunHealthMu.Lock()
	sr.tunCircuitOpenTil = time.Now().Add(-time.Second)
	sr.tunHealthMu.Unlock()

	decision, _, _ := sr.decideRoute(domain, meta, settings, rec, hasCached, &split)
	if decision != RouteAnycastTunnel {
		t.Fatalf("expected decideRoute to allow half-open tunnel probe, got %s", decision)
	}
	sr.tunHealthMu.Lock()
	probing := sr.tunHalfOpenProbing
	sr.tunHealthMu.Unlock()
	if probing {
		t.Fatal("decideRoute must be read-only and must not set tunHalfOpenProbing")
	}

	// 2. HandleUDP must claim the single probe slot once, dial tunnelFn, and close the breaker.
	u1, u2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		sr.HandleUDP(context.Background(), u2, meta)
		close(done)
	}()
	_, _ = u1.Write([]byte{0x01, 0x02, 0x03})
	_ = u1.Close()
	<-done

	if tunnelDials.Load() != 1 {
		t.Fatalf("expected HandleUDP half-open probe to dial tunnelFn once, got %d (direct=%d)", tunnelDials.Load(), directDials.Load())
	}
	sr.tunHealthMu.Lock()
	openTil := sr.tunCircuitOpenTil
	probing = sr.tunHalfOpenProbing
	sr.tunHealthMu.Unlock()
	if !openTil.IsZero() || probing {
		t.Fatalf("expected breaker fully closed after successful UDP probe, openTil=%v probing=%v", openTil, probing)
	}

	// 3. Content Shield trackedTunnel must also succeed after decideRoute() on an expired cooldown.
	sr.recordTunnelFailure()
	sr.recordTunnelFailure()
	sr.tunHealthMu.Lock()
	sr.tunCircuitOpenTil = time.Now().Add(-time.Second)
	sr.tunHealthMu.Unlock()

	tcpMeta := tun.FlowMeta{Protocol: "tcp", DstIP: dstIP, DstPort: 443}
	decision, allowEsc, _ := sr.decideRoute(domain, tcpMeta, settings, rec, hasCached, &split)
	dialers := sr.makeShieldUpstreamDialers(decision, allowEsc, settings, directFn, tunnelFn, nil)
	if len(dialers) == 0 {
		t.Fatal("expected non-empty shield dialers")
	}
	conn, err := dialers[0](context.Background(), "tcp", "198.51.100.42:443")
	if err != nil {
		t.Fatalf("expected trackedTunnel half-open probe to succeed, got %v", err)
	}
	_ = conn.Close()
	if tunnelDials.Load() != 2 {
		t.Fatalf("expected trackedTunnel half-open probe to dial tunnelFn (total 2), got %d", tunnelDials.Load())
	}

	// 4. Suppressed Step-3 escalation for a recently-Direct domain must not leave tunHalfOpenProbing stuck.
	sr.recordTunnelFailure()
	sr.recordTunnelFailure()
	sr.tunHealthMu.Lock()
	sr.tunCircuitOpenTil = time.Now().Add(-time.Second)
	sr.tunHealthMu.Unlock()

	recentDom := "recent-direct.example"
	sr.recordDirectSuccess(recentDom)
	failDirect := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	_, _, _, _ = sr.dialWithSelfHealing(
		context.Background(), "198.51.100.43:443", nil, recentDom, nil, false,
		RouteDirect, true, "smart-direct", settings, failDirect, tunnelFn,
	)
	sr.tunHealthMu.Lock()
	probing = sr.tunHalfOpenProbing
	sr.tunHealthMu.Unlock()
	if probing {
		t.Fatal("suppressed escalation must not leave tunHalfOpenProbing stuck true")
	}
}
