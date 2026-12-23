package dns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	mdns "github.com/miekg/dns"
)

func TestNetShieldCategoryPrecedenceRegression(t *testing.T) {
	ns := NewNetShield(config.NetShieldMalwareAdsAndTrackers)

	// Simulate an Ads feed attempting to overwrite google-analytics.com (which is a Tracker).
	adFeed := "0.0.0.0 google-analytics.com\n||www.google-analytics.com^\n||doubleclick.net^\n"
	if _, err := ns.LoadList(strings.NewReader(adFeed), CategoryAdvertisement, ""); err != nil {
		t.Fatalf("LoadList failed: %v", err)
	}

	// Regression check: www.google-analytics.com MUST remain Tracker, never downgraded to Advertisement.
	blocked, cat := ns.ShouldBlock("www.google-analytics.com")
	if !blocked || cat != CategoryTracker {
		t.Fatalf("expected www.google-analytics.com blocked as Tracker, got blocked=%v cat=%s", blocked, cat)
	}

	// Higher-severity malware feed MUST upgrade a previously Advertisement domain.
	if added := ns.Insert("doubleclick.net", CategoryMalwareAndPhishing); added {
		t.Fatal("expected upgrade of existing node, not new insert")
	}
	if got := ns.Lookup("sub.doubleclick.net"); got != CategoryMalwareAndPhishing {
		t.Fatalf("expected MalwareAndPhishing precedence, got %s", got)
	}

	// SHA-256 verification test.
	feedBody := "||tracker.example.test^\n"
	sum := sha256.Sum256([]byte(feedBody))
	goodHex := hex.EncodeToString(sum[:])
	if _, err := ns.LoadList(strings.NewReader(feedBody), CategoryTracker, "deadbeef"); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
	if _, err := ns.LoadList(strings.NewReader(feedBody), CategoryTracker, goodHex); err != nil {
		t.Fatalf("expected valid SHA-256 to succeed: %v", err)
	}
}

func TestNetShield100kDomainSubMillisecondLookup(t *testing.T) {
	ns := NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	var b strings.Builder
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&b, "0.0.0.0 d%d.zone%d.example-ad-net.test\n", i, i%500)
	}
	if _, err := ns.LoadList(strings.NewReader(b.String()), CategoryAdvertisement, ""); err != nil {
		t.Fatalf("LoadList 100k failed: %v", err)
	}

	if ns.Stats().DomainCount < 100000 {
		t.Fatalf("expected >=100000 domains loaded, got %d", ns.Stats().DomainCount)
	}

	queries := []string{
		"sub.d99999.zone499.example-ad-net.test",
		"d42424.zone424.example-ad-net.test",
		"clean.github.com",
		"www.google-analytics.com",
	}

	const iterations = 10000
	start := time.Now()
	for i := 0; i < iterations; i++ {
		_ = ns.Lookup(queries[i%len(queries)])
	}
	elapsed := time.Since(start)
	avg := elapsed / iterations
	if avg >= time.Millisecond {
		t.Fatalf("average lookup %v exceeded 1ms budget across 100k domains", avg)
	}
	t.Logf("100k+ domain Radix NetShield avg lookup: %v (%d total domains)", avg, ns.Stats().DomainCount)
}

func TestRealUDPTCPDNSServerBogonRejectionAndECH(t *testing.T) {
	// Mock primary DoH server returns poisoned bogon IP (192.168.1.1) for public domain.
	poisonDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := new(mdns.Msg)
		_ = req.Unpack(body)
		resp := new(mdns.Msg)
		resp.SetReply(req)
		resp.Answer = append(resp.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120},
			A:   net.ParseIP("192.168.1.1"),
		})
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer poisonDoH.Close()

	// Mock secondary DoH server returns genuine public IP + Type 65 HTTPS (ECH) record.
	cleanDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := new(mdns.Msg)
		_ = req.Unpack(body)
		resp := new(mdns.Msg)
		resp.SetReply(req)
		q := req.Question[0]
		switch q.Qtype {
		case mdns.TypeA:
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300},
				A:   net.ParseIP("93.184.216.34"),
			})
		case mdns.TypeHTTPS:
			rr, _ := mdns.NewRR(q.Name + ` 300 IN HTTPS 1 . alpn="h2,h3"`)
			resp.Answer = append(resp.Answer, rr)
		}
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer cleanDoH.Close()

	cfg := config.DnsConfig{
		Protocol:          config.DnsProtocolDoH,
		PrimaryEndpoint:   poisonDoH.URL,
		SecondaryEndpoint: cleanDoH.URL,
		EnableECH:         true,
		RejectBogons:      true,
		BlockResponseMode: "ZeroIP",
	}

	srv := NewServer(cfg, NewNetShield(config.NetShieldMalwareAdsAndTrackers), NewUpstreamResolver(cfg, nil), nil, nil)
	ctx := context.Background()
	udpAddr, tcpAddr, err := srv.StartLocal(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartLocal failed: %v", err)
	}
	defer srv.StopLocal()

	// 1. Real UDP DNS query: must reject primary bogon 192.168.1.1 and fail over to 93.184.216.34!
	udpClient := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
	q := new(mdns.Msg)
	q.SetQuestion("example.com.", mdns.TypeA)
	ans, _, err := udpClient.Exchange(q, udpAddr)
	if err != nil {
		t.Fatalf("UDP exchange failed: %v", err)
	}
	if len(ans.Answer) != 1 || ans.Answer[0].(*mdns.A).A.String() != "93.184.216.34" {
		t.Fatalf("expected failover IP 93.184.216.34, got %+v", ans.Answer)
	}
	if dom, ok := srv.Correlation().LookupIP(netip.MustParseAddr("93.184.216.34")); !ok || dom != "example.com" {
		t.Fatalf("correlation lookup failed: dom=%q ok=%v", dom, ok)
	}
	if !srv.Correlation().WasPoisoned("example.com") {
		t.Fatal("expected example.com to be flagged poisoned after primary bogon rejection")
	}

	// 2. Real TCP DNS query for blocked tracker: must return 0.0.0.0 and increment TrackersBlocked.
	tcpClient := &mdns.Client{Net: "tcp", Timeout: 3 * time.Second}
	qBlk := new(mdns.Msg)
	qBlk.SetQuestion("www.google-analytics.com.", mdns.TypeA)
	ansBlk, _, err := tcpClient.Exchange(qBlk, tcpAddr)
	if err != nil {
		t.Fatalf("TCP exchange failed: %v", err)
	}
	if len(ansBlk.Answer) != 1 || !ansBlk.Answer[0].(*mdns.A).A.Equal(net.IPv4zero) {
		t.Fatalf("expected 0.0.0.0 block response, got %+v", ansBlk.Answer)
	}
	if srv.NetShield().Stats().TrackersBlocked != 1 {
		t.Fatalf("expected TrackersBlocked=1, got %+v", srv.NetShield().Stats())
	}

	// 3. ECH HTTPS (Type 65) query over UDP.
	qEch := new(mdns.Msg)
	qEch.SetQuestion("example.com.", mdns.TypeHTTPS)
	ansEch, _, err := udpClient.Exchange(qEch, udpAddr)
	if err != nil {
		t.Fatalf("ECH query failed: %v", err)
	}
	if len(ansEch.Answer) != 1 || ansEch.Answer[0].Header().Rrtype != mdns.TypeHTTPS {
		t.Fatalf("expected HTTPS Type 65 answer, got %+v", ansEch.Answer)
	}
}

func TestNetShieldAllowlistPathRejectionCanariesAndSurrogates(t *testing.T) {
	ns := NewNetShield(config.NetShieldMalwareAdsAndTrackers)

	// Path-scoped & modifier Adblock rules must NEVER over-block root domains!
	trickyList := strings.Join([]string{
		"||youtube.com/pagead/adview^",
		"||google.com^$third-party",
		"||real-ad-server.example^",
		"||also-blocked.example^$important",
		"@@||also-blocked.example^",
		"||www.youtube.com^", // Protected by infrastructure allowlist!
	}, "\n")
	if _, err := ns.LoadList(strings.NewReader(trickyList), CategoryAdvertisement, ""); err != nil {
		t.Fatalf("LoadList failed: %v", err)
	}
	if blocked, _ := ns.ShouldBlock("www.youtube.com"); blocked {
		t.Fatal("www.youtube.com must never be blocked at DNS level")
	}
	if blocked, _ := ns.ShouldBlock("rr1---sn-abc.googlevideo.com"); blocked {
		t.Fatal("googlevideo.com must never be blocked at DNS level")
	}
	if blocked, _ := ns.ShouldBlock("google.com"); blocked {
		t.Fatal("third-party modifier rule over-blocked google.com")
	}
	if blocked, _ := ns.ShouldBlock("also-blocked.example"); blocked {
		t.Fatal("@@|| exception rule failed to allow also-blocked.example")
	}
	if blocked, _ := ns.ShouldBlock("sub.real-ad-server.example"); !blocked {
		t.Fatal("expected pure DNS adblock rule real-ad-server.example to block subdomains")
	}

	// Verify shared Anycast IP correlation retains earlier domains for predicate matching.
	corr := NewCorrelationTable(64)
	sharedIP := netip.MustParseAddr("142.250.187.174")
	corr.Record(sharedIP, "www.youtube.com", 5*time.Minute, false)
	corr.Record(sharedIP, "www.google.com", 5*time.Minute, false)
	if latest, ok := corr.LookupIP(sharedIP); !ok || latest != "www.google.com" {
		t.Fatalf("expected LookupIP to return latest domain www.google.com, got %q ok=%v", latest, ok)
	}
	if yt, ok := corr.FindDomainForIP(sharedIP, func(d string) bool { return d == "www.youtube.com" }); !ok || yt != "www.youtube.com" {
		t.Fatalf("expected FindDomainForIP to still find shared www.youtube.com, got %q ok=%v", yt, ok)
	}

	// Verify DNS server DoH canary NXDOMAIN, VirtualSurrogateIP routing, and YouTube TypeHTTPS strip.
	cfg := config.DefaultSettings().DNS
	srv := NewServer(cfg, ns, NewUpstreamResolver(cfg, nil), nil, nil)
	srv.SetContentShieldHooks(
		func() bool { return true },
		func(d string) bool { return d == "static.doubleclick.net" },
		func(d string) bool { return d == "www.youtube.com" },
	)

	// 1. Firefox DoH canary -> NXDOMAIN
	qCanary := new(mdns.Msg)
	qCanary.SetQuestion("use-application-dns.net.", mdns.TypeA)
	ansCanary := srv.HandleMsg(context.Background(), qCanary)
	if ansCanary.Rcode != mdns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for DoH canary, got rcode=%d", ansCanary.Rcode)
	}

	// 2. Surrogate-managed blocked host -> 10.64.0.3 (NOT 0.0.0.0!)
	qSurr := new(mdns.Msg)
	qSurr.SetQuestion("static.doubleclick.net.", mdns.TypeA)
	ansSurr := srv.HandleMsg(context.Background(), qSurr)
	if len(ansSurr.Answer) != 1 || ansSurr.Answer[0].(*mdns.A).A.String() != VirtualSurrogateIP {
		t.Fatalf("expected %s for surrogate host, got %+v", VirtualSurrogateIP, ansSurr.Answer)
	}

	// 3. YouTube TypeHTTPS (Type 65) -> empty NOERROR so browser connects via TCP/443 SNI without ECH/QUIC bypass.
	qYT := new(mdns.Msg)
	qYT.SetQuestion("www.youtube.com.", mdns.TypeHTTPS)
	ansYT := srv.HandleMsg(context.Background(), qYT)
	if ansYT.Rcode != mdns.RcodeSuccess || len(ansYT.Answer) != 0 {
		t.Fatalf("expected empty NOERROR for www.youtube.com TypeHTTPS, got rcode=%d answers=%d", ansYT.Rcode, len(ansYT.Answer))
	}

	// 4. Feed disk persistence & offline reload round-trip.
	cacheDir := t.TempDir()
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("||persisted-ad-domain.test^\n"))
	}))
	defer feedSrv.Close()

	res := ns.UpdateFromFeedsCached(context.Background(), []FilterFeed{
		{ID: "test-feed", Name: "Test Feed", URL: feedSrv.URL, Category: CategoryAdvertisement},
	}, nil, cacheDir)
	if res.FeedsSucceeded != 1 || res.DomainsAdded != 1 {
		t.Fatalf("unexpected feed update result: %+v", res)
	}

	nsReloaded := NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	files, added := nsReloaded.LoadCachedFeeds(cacheDir)
	if files != 1 || added != 1 {
		t.Fatalf("expected 1 cached feed / 1 domain reloaded, got files=%d added=%d", files, added)
	}
	if blocked, _ := nsReloaded.ShouldBlock("persisted-ad-domain.test"); !blocked {
		t.Fatal("persisted-ad-domain.test not blocked after reload from disk cache")
	}
}

func TestDNSCacheSingleflightServeStaleHedgedFailoverAndLockFreeNetShield(t *testing.T) {
	// 1. Cache hit + singleflight coalescing + RFC 8767 Serve-Stale.
	var hits atomic.Int32
	var failUpstream atomic.Bool
	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failUpstream.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		time.Sleep(30 * time.Millisecond)
		body, _ := io.ReadAll(r.Body)
		req := new(mdns.Msg)
		_ = req.Unpack(body)
		resp := new(mdns.Msg)
		resp.SetReply(req)
		resp.Answer = append(resp.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 1},
			A:   net.ParseIP("93.184.216.34"),
		})
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer doh.Close()

	cfg := config.DnsConfig{
		Protocol:          config.DnsProtocolDoH,
		PrimaryEndpoint:   doh.URL,
		SecondaryEndpoint: doh.URL,
		RejectBogons:      true,
		BlockResponseMode: "ZeroIP",
	}
	srv := NewServer(cfg, NewNetShield(config.NetShieldMalwareAdsAndTrackers), NewUpstreamResolver(cfg, nil), nil, nil)

	// 16 concurrent identical queries MUST coalesce into 1 upstream DoH round-trip!
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := new(mdns.Msg)
			q.SetQuestion("coalesce.example.com.", mdns.TypeA)
			ans := srv.HandleMsg(context.Background(), q)
			if len(ans.Answer) != 1 || ans.Answer[0].(*mdns.A).A.String() != "93.184.216.34" {
				t.Errorf("unexpected singleflight DNS answer: %+v", ans.Answer)
			}
		}()
	}
	wg.Wait()
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced upstream DoH request for 16 concurrent queries, got %d", got)
	}

	// Second query hits cache with zero extra upstream requests and records domain->IPs.
	q2 := new(mdns.Msg)
	q2.SetQuestion("coalesce.example.com.", mdns.TypeA)
	_ = srv.HandleMsg(context.Background(), q2)
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit (hits=1), got %d", hits.Load())
	}
	if ips := srv.Correlation().LookupDomainIPs("coalesce.example.com"); len(ips) == 0 {
		t.Fatal("expected correlation domain->IPs populated")
	}

	// Force cache expiry (TTL=1s clamped to min 10s, so manually expire entry) and fail upstream -> RFC 8767 Serve-Stale!
	srv.cacheMu.Lock()
	for k, e := range srv.cache {
		e.expiresAt = time.Now().Add(-1 * time.Second)
		e.staleUntil = time.Now().Add(2 * time.Minute)
		srv.cache[k] = e
	}
	srv.cacheMu.Unlock()
	failUpstream.Store(true)

	staleAns := srv.HandleMsg(context.Background(), q2)
	if len(staleAns.Answer) != 1 || staleAns.Answer[0].(*mdns.A).A.String() != "93.184.216.34" {
		t.Fatalf("expected RFC 8767 Serve-Stale fallback answer, got %+v", staleAns.Answer)
	}

	// 2. Hedged failover: stalled primary (1.5s) MUST be beaten by healthy secondary in <800ms!
	slowPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(1500 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer slowPrimary.Close()
	fastSecondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := new(mdns.Msg)
		_ = req.Unpack(body)
		resp := new(mdns.Msg)
		resp.SetReply(req)
		resp.Answer = append(resp.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.1.1.1"),
		})
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer fastSecondary.Close()

	hedgeCfg := config.DnsConfig{
		Protocol:          config.DnsProtocolDoH,
		PrimaryEndpoint:   slowPrimary.URL,
		SecondaryEndpoint: fastSecondary.URL,
		RejectBogons:      true,
	}
	up := NewUpstreamResolver(hedgeCfg, nil)
	qh := new(mdns.Msg)
	qh.SetQuestion("hedged.example.com.", mdns.TypeA)
	start := time.Now()
	hResp, _, hErr := up.Resolve(context.Background(), qh)
	elapsed := time.Since(start)
	if hErr != nil || len(hResp.Answer) != 1 {
		t.Fatalf("hedged Resolve failed: err=%v resp=%+v", hErr, hResp)
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("expected hedged failover to beat 1.5s stalled primary in <900ms, took %v", elapsed)
	}

	// 3. Lock-free CoW NetShield concurrent readers + writer LoadList stress test.
	ns := NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	var stopReaders atomic.Bool
	var rwg sync.WaitGroup
	for i := 0; i < 4; i++ {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			for !stopReaders.Load() {
				_ = ns.Lookup("www.google-analytics.com")
				_ = ns.Lookup("clean.example.org")
			}
		}()
	}
	var feed strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&feed, "||cow-stress-%d.ads.test^\n", i)
	}
	if _, err := ns.LoadList(strings.NewReader(feed.String()), CategoryAdvertisement, ""); err != nil {
		t.Fatalf("concurrent LoadList failed: %v", err)
	}
	stopReaders.Store(true)
	rwg.Wait()
	if got := ns.Lookup("sub.cow-stress-1999.ads.test"); got != CategoryAdvertisement {
		t.Fatalf("expected CoW snapshot to contain cow-stress-1999.ads.test, got %s", got)
	}
}

func TestCorrelationTableMergesIPv4AndIPv6InsteadOfOverwriting(t *testing.T) {
	ct := NewCorrelationTable(1024)
	v4 := netip.MustParseAddr("142.251.155.4")
	v6 := netip.MustParseAddr("2001:4860:4826:400::")

	// Windows resolves A and AAAA concurrently: AAAA arriving after A MUST NOT wipe out A!
	ct.RecordDomainIPs("www.youtube.com", []netip.Addr{v4}, 2*time.Minute)
	ct.RecordDomainIPs("www.youtube.com", []netip.Addr{v6}, 2*time.Minute)

	ips := ct.LookupDomainIPs("www.youtube.com")
	var hasV4, hasV6 bool
	for _, ip := range ips {
		if ip == v4 {
			hasV4 = true
		}
		if ip == v6 {
			hasV6 = true
		}
	}
	if !hasV4 || !hasV6 {
		t.Fatalf("expected CorrelationTable to preserve both IPv4 and IPv6, got %v", ips)
	}
}

func TestDNSServerDisableAAAASuppressesIPv6WhilePreservingIPv4(t *testing.T) {
	var upstreamCalls atomic.Int32
	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		req := new(mdns.Msg)
		_ = req.Unpack(body)
		resp := new(mdns.Msg)
		resp.SetReply(req)
		q := req.Question[0]
		switch q.Qtype {
		case mdns.TypeA:
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("142.251.155.4"),
			})
		case mdns.TypeAAAA:
			resp.Answer = append(resp.Answer, &mdns.AAAA{
				Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("2001:4860:4826:400::"),
			})
		}
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer doh.Close()

	cfg := config.DnsConfig{
		Protocol:        config.DnsProtocolDoH,
		PrimaryEndpoint: doh.URL,
		RejectBogons:    true,
	}
	srv := NewServer(cfg, NewNetShield(config.NetShieldMalwareAdsAndTrackers), NewUpstreamResolver(cfg, nil), nil, nil)
	srv.SetDisableAAAA(true)

	// AAAA query MUST return clean empty NOERROR without querying upstream!
	q6 := new(mdns.Msg)
	q6.SetQuestion("www.youtube.com.", mdns.TypeAAAA)
	ans6 := srv.HandleMsg(context.Background(), q6)
	if ans6.Rcode != mdns.RcodeSuccess || len(ans6.Answer) != 0 {
		t.Fatalf("expected empty NOERROR for AAAA when disableAAAA=true, got rcode=%d answers=%v", ans6.Rcode, ans6.Answer)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls for suppressed AAAA, got %d", upstreamCalls.Load())
	}

	// A query MUST still resolve normally!
	q4 := new(mdns.Msg)
	q4.SetQuestion("www.youtube.com.", mdns.TypeA)
	ans4 := srv.HandleMsg(context.Background(), q4)
	if len(ans4.Answer) != 1 || ans4.Answer[0].(*mdns.A).A.String() != "142.251.155.4" {
		t.Fatalf("expected normal IPv4 A answer, got %+v", ans4.Answer)
	}
}
