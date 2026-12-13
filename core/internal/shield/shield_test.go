//go:build windows

package shield

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"golang.org/x/net/http2"
)

func TestPruneYouTubeJSONStripsVideoFeedAndEnforcementAds(t *testing.T) {
	input := `{
		"videoDetails": {"videoId": "dQw4w9WgXcQ", "lengthSeconds": "213"},
		"playabilityStatus": {
			"status": "OK",
			"errorScreen": {
				"enforcementMessageViewModel": {"headline": "Ad blockers violate YouTube Terms of Service"}
			}
		},
		"adPlacements": [{"adPlacementRenderer": {"config": "preroll"}}],
		"playerAds": [{"playerLegacyDesktopWatchAdsRenderer": {}}],
		"adSlots": [{"adSlotRenderer": {"fulfillmentContent": {}}}],
		"adBreakParams": "opaque-break-token",
		"adBreakHeartbeatParams": "opaque-hb",
		"streamingData": {"serverAbrStreamingUrl": "https://rr1---sn-abc.googlevideo.com/videoplayback"},
		"contents": {
			"twoColumnBrowseResultsRenderer": {
				"tabs": [{
					"tabRenderer": {
						"content": {
							"richGridRenderer": {
								"contents": [
									{"richItemRenderer": {"content": {"videoRenderer": {"videoId": "realVideo1"}}}},
									{"richItemRenderer": {"content": {"adSlotRenderer": {"adId": "sponsor1"}}}},
									{"richItemRenderer": {"content": {"inFeedAdLayoutRenderer": {"adId": "sponsor2"}}}},
									{"richItemRenderer": {"content": {"videoRenderer": {"videoId": "realVideo2"}}}}
								]
							}
						}
					}
				}]
			}
		}
	}`

	out, removed, changed := PruneYouTubeJSON([]byte(input))
	if !changed || removed < 7 {
		t.Fatalf("expected >=7 ad/enforcement entries pruned, got changed=%v removed=%d", changed, removed)
	}
	s := string(out)
	for _, forbidden := range []string{
		"adPlacements",
		"playerAds",
		"adSlots",
		"adBreakParams",
		"adBreakHeartbeatParams",
		"adSlotRenderer",
		"inFeedAdLayoutRenderer",
		"enforcementMessageViewModel",
		"sponsor1",
		"sponsor2",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("pruned JSON still contains %q: %s", forbidden, s)
		}
	}
	for _, mustKeep := range []string{
		"dQw4w9WgXcQ",
		"realVideo1",
		"realVideo2",
		"serverAbrStreamingUrl",
	} {
		if !strings.Contains(s, mustKeep) {
			t.Fatalf("pruned JSON accidentally stripped legitimate field %q: %s", mustKeep, s)
		}
	}
}

func TestFilterYouTubeHTMLPrunesInlineBlobsAndUsesCSPNonce(t *testing.T) {
	html := `<!doctype html><html><head><title>YouTube</title>` +
		`<script nonce="AbCdEf123456-_==">var ytInitialPlayerResponse = {"videoDetails":{"videoId":"abc123"},"adPlacements":[{"id":1}],"playerAds":[{"id":2}]};</script>` +
		`<script nonce="AbCdEf123456-_==">var ytInitialData = {"contents":[{"richItemRenderer":{"content":{"adSlotRenderer":{"id":"ad1"}}}},{"richItemRenderer":{"content":{"videoRenderer":{"videoId":"keep1"}}}}]};</script>` +
		`</head><body><div id="movie_player"></div></body></html>`

	out, removed, changed := FilterYouTubeHTML([]byte(html), "script-src 'nonce-AbCdEf123456-_=='")
	if !changed || removed < 3 {
		t.Fatalf("expected HTML filtering with >=3 removals, got changed=%v removed=%d", changed, removed)
	}
	s := string(out)
	if strings.Contains(s, "adPlacements") || strings.Contains(s, "playerAds") || strings.Contains(s, "adSlotRenderer") {
		t.Fatalf("filtered HTML still contains ad payloads: %s", s)
	}
	if !strings.Contains(s, `videoId":"abc123`) || !strings.Contains(s, `videoId":"keep1`) {
		t.Fatalf("filtered HTML lost legitimate video metadata: %s", s)
	}
	if !strings.Contains(s, `<style nonce="AbCdEf123456-_==">`) || !strings.Contains(s, `<script nonce="AbCdEf123456-_==">`) {
		t.Fatalf("injected cosmetic/passive shield missing exact CSP nonce: %s", s)
	}
	// Undetectability invariant: passive script MUST NEVER monkey-patch fetch/XHR/JSON.parse!
	if strings.Contains(youtubePassiveShieldJS, "window.fetch=") || strings.Contains(youtubePassiveShieldJS, "JSON.parse=") {
		t.Fatal("passive shield script violates zero-monkey-patch undetectability invariant")
	}
}

func TestEndToEndYouTubeHTTP2AndSurrogateTLS(t *testing.T) {
	ca, err := NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}

	// Upstream mock YouTube HTTP/2 TLS server returning gzipped player JSON + watch HTML + watchtime stat.
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":443"; ma=2592000`)
		switch r.URL.Path {
		case "/youtubei/v1/player":
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(`{"videoDetails":{"videoId":"vid42"},"adPlacements":[{"p":1}],"adSlots":[{"s":1}]}`))
			_ = gz.Close()
		case "/watch":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><script nonce="n123">var ytInitialPlayerResponse = {"videoDetails":{"videoId":"vid42"},"playerAds":[1]};</script></head><body>ok</body></html>`))
		case "/api/stats/watchtime":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	eng := NewEngine(config.DefaultSettings().ContentShield, ns, nil)
	eng.SetCertAuthority(ca)
	eng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	// 1. Test YouTube HTTP/2 MITM proxy (strips ads, neutralizes /pagead/id, keeps /api/stats/watchtime, strips Alt-Svc).
	cClient, cServer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstreamAddr := strings.TrimPrefix(upstream.URL, "https://")
	go eng.HandleYouTubeTLS(ctx, cServer, "www.youtube.com", upstreamAddr, "", func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial(network, addr)
	})

	dialPipeOnce := func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
		tc := tls.Client(cClient, &tls.Config{
			ServerName: "www.youtube.com",
			RootCAs:    ca.RootCertPool(),
			NextProtos: []string{"h2"},
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return tc, nil
	}

	h2Client := &http.Client{
		Transport: &http2.Transport{
			DialTLSContext: dialPipeOnce,
		},
	}

	// Player JSON endpoint -> adPlacements/adSlots pruned, videoId intact, Alt-Svc stripped!
	resp, err := h2Client.Post("https://www.youtube.com/youtubei/v1/player", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /youtubei/v1/player failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("expected Alt-Svc stripped to prevent QUIC bypass, got %q", resp.Header.Get("Alt-Svc"))
	}
	if strings.Contains(string(body), "adPlacements") || strings.Contains(string(body), "adSlots") {
		t.Fatalf("ad keys leaked through YouTube HTTP/2 shield: %s", string(body))
	}
	if !strings.Contains(string(body), "vid42") {
		t.Fatalf("missing videoDetails in pruned response: %s", string(body))
	}

	// First-party /pagead/id canary -> served locally with 200 OK JSON!
	respID, err := h2Client.Get("https://www.youtube.com/pagead/id")
	if err != nil {
		t.Fatalf("GET /pagead/id failed: %v", err)
	}
	idBody, _ := io.ReadAll(respID.Body)
	respID.Body.Close()
	if respID.StatusCode != http.StatusOK || !strings.Contains(string(idBody), `"id":"0"`) {
		t.Fatalf("unexpected /pagead/id response: status=%d body=%q", respID.StatusCode, string(idBody))
	}

	// Watch HTML -> inline playerAds pruned & CSP nonce style/script injected!
	respWatch, err := h2Client.Get("https://www.youtube.com/watch?v=vid42")
	if err != nil {
		t.Fatalf("GET /watch failed: %v", err)
	}
	watchBody, _ := io.ReadAll(respWatch.Body)
	respWatch.Body.Close()
	if strings.Contains(string(watchBody), "playerAds") || !strings.Contains(string(watchBody), `nonce="n123"`) {
		t.Fatalf("unexpected filtered watch HTML: %s", string(watchBody))
	}

	if ns.Stats().AdsBlocked == 0 {
		t.Fatalf("expected NetShield AdsBlocked counter to increment from YouTube Content Shield, got %+v", ns.Stats())
	}

	// 2. Test Virtual Surrogate Responder: static.doubleclick.net/instream/ad_status.js -> 200 OK google_ad_status=1!
	sClient, sServer := net.Pipe()
	go eng.HandleSurrogateTCP(ctx, sServer, "static.doubleclick.net", true, "")

	surrClient := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tc := tls.Client(sClient, &tls.Config{
					ServerName: "static.doubleclick.net",
					RootCAs:    ca.RootCertPool(),
					NextProtos: []string{"http/1.1"},
				})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}
	respSurr, err := surrClient.Get("https://static.doubleclick.net/instream/ad_status.js")
	if err != nil {
		t.Fatalf("GET ad_status.js surrogate failed: %v", err)
	}
	surrBody, _ := io.ReadAll(respSurr.Body)
	respSurr.Body.Close()
	if respSurr.StatusCode != http.StatusOK || !strings.Contains(string(surrBody), "window.google_ad_status = 1") {
		t.Fatalf("unexpected ad_status.js surrogate: status=%d body=%q", respSurr.StatusCode, string(surrBody))
	}

	// 3. Test non-script fetch() probe to pagead2.googlesyndication.com -> aborted cleanly (network error)!
	pClient, pServer := net.Pipe()
	go eng.HandleSurrogateTCP(ctx, pServer, "pagead2.googlesyndication.com", true, "")
	probeClient := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tc := tls.Client(pClient, &tls.Config{
					ServerName: "pagead2.googlesyndication.com",
					RootCAs:    ca.RootCertPool(),
					NextProtos: []string{"http/1.1"},
				})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}
	probeReq, _ := http.NewRequest(http.MethodGet, "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", nil)
	probeReq.Header.Set("Sec-Fetch-Dest", "empty")
	if probeResp, pErr := probeClient.Do(probeReq); pErr == nil {
		probeResp.Body.Close()
		t.Fatalf("expected non-script fetch() probe to abort as network block, got HTTP %d", probeResp.StatusCode)
	}
}

func TestH2ColdDialCoalescingAndCATrustCache(t *testing.T) {
	ca, err := NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}
	// Verify CA trust cache invalidation & repeated calls do not panic or allocate store scans.
	_ = ca.IsInstalledInMachineRoot()
	first := ca.IsInstalledInMachineRoot()
	ca.InvalidateTrustCache()
	if second := ca.IsInstalledInMachineRoot(); second != first {
		t.Fatalf("CA trust state changed unexpectedly: %v -> %v", first, second)
	}

	// Upstream HTTP/2 TLS server with artificial 40ms dial delay to expose cold-start race.
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	eng := NewEngine(config.DefaultSettings().ContentShield, ns, nil)
	eng.SetCertAuthority(ca)
	eng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	var dialCount atomic.Int32
	slowDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCount.Add(1)
		time.Sleep(40 * time.Millisecond)
		return net.Dial(network, upAddr)
	}

	// 8 concurrent cold-start callers requesting the same host MUST coalesce into 1 upstream H2 dial!
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rt := eng.newUpstreamRoundTripper(context.Background(), "www.youtube.com", upAddr, []UpstreamDialFunc{slowDial})
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://www.youtube.com/test", nil)
			resp, err := rt.RoundTrip(req)
			if err != nil || resp == nil {
				t.Errorf("RoundTrip failed: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}
	wg.Wait()
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced upstream H2 dial for 8 concurrent callers, got %d", got)
	}
}

func TestLiveYouTubeContentShieldAndPublicFeeds(t *testing.T) {
	if os.Getenv("AEGIS_LIVE_VERIFY") != "1" {
		t.Skip("set AEGIS_LIVE_VERIFY=1 to run live YouTube + community feed verification")
	}

	ca, err := NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}
	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	eng := NewEngine(config.DefaultSettings().ContentShield, ns, nil)
	eng.SetCertAuthority(ca)

	// 1. Live YouTube /watch through real uTLS HelloChrome_Auto + HTTP/2!
	cClient, cServer := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	go eng.HandleYouTubeTLS(ctx, cServer, "www.youtube.com", "www.youtube.com:443", "", func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 8 * time.Second}
		return d.DialContext(ctx, network, addr)
	})

	h2Client := &http.Client{
		Transport: &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
				tc := tls.Client(cClient, &tls.Config{
					ServerName: "www.youtube.com",
					RootCAs:    ca.RootCertPool(),
					NextProtos: []string{"h2"},
				})
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		},
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/watch?v=dQw4w9WgXcQ", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := h2Client.Do(req)
	if err != nil {
		t.Fatalf("LIVE YouTube /watch through uTLS/HTTP2 Content Shield failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read live YouTube body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("live YouTube returned HTTP %d", resp.StatusCode)
	}
	s := string(body)
	t.Logf("LIVE YouTube /watch: HTTP %d, proto=%s, len=%d, Alt-Svc=%q, AdsBlocked=%d",
		resp.StatusCode, resp.Proto, len(s), resp.Header.Get("Alt-Svc"), ns.Stats().AdsBlocked)

	if resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("Alt-Svc header was not stripped: %q", resp.Header.Get("Alt-Svc"))
	}
	if !strings.Contains(s, "ytInitialPlayerResponse") {
		t.Fatal("live YouTube watch page missing ytInitialPlayerResponse")
	}
	if strings.Contains(s, `"adPlacements":[`) || strings.Contains(s, `"playerAds":[`) || strings.Contains(s, `"adSlots":[`) {
		t.Fatalf("LIVE YouTube HTML STILL CONTAINS UNPRUNED AD PAYLOADS! (check marker/format!)")
	}
	if !strings.Contains(s, "ytd-ad-slot-renderer") || !strings.Contains(s, "window.google_ad_status=1") {
		t.Fatal("cosmetic CSS / passive shield script was not injected into live YouTube HTML")
	}
	if !strings.Contains(s, `<style nonce="`) {
		t.Log("WARNING: live YouTube HTML did not carry a matching CSP nonce attribute on <style>")
	}

	// 2. Live DefaultPublicFeeds download + cache + zero-false-positive check!
	cacheDir := t.TempDir()
	res := ns.UpdateFromFeedsCached(ctx, nil, nil, cacheDir)
	t.Logf("LIVE NetShield Feeds: succeeded=%d failed=%d added=%d total=%d errors=%v",
		res.FeedsSucceeded, res.FeedsFailed, res.DomainsAdded, res.TotalDomains, res.Errors)
	if res.FeedsSucceeded < 3 || res.TotalDomains < 50000 {
		t.Fatalf("expected >=3 live feeds and >=50k domains, got %+v", res)
	}
	for _, mustAllow := range []string{
		"www.youtube.com",
		"m.youtube.com",
		"music.youtube.com",
		"youtubei.googleapis.com",
		"rr1---sn-4g5e6ns7.googlevideo.com",
		"i.ytimg.com",
		"yt3.ggpht.com",
		"accounts.google.com",
		"jnn-pa.googleapis.com",
		"github.com",
		"discord.com",
	} {
		if blk, cat := ns.CheckBlocked(mustAllow); blk {
			t.Fatalf("FALSE POSITIVE after loading live feeds: %s was blocked as %s!", mustAllow, cat)
		}
	}
	for _, mustBlock := range []string{
		"doubleclick.net",
		"ad.doubleclick.net",
		"pagead2.googlesyndication.com",
		"googleads.g.doubleclick.net",
		"adservice.google.com",
		"ads.youtube.com",
		"fundingchoicesmessages.google.com",
		"btloader.com",
		"getadmiral.com",
		"pixel.facebook.com",
		"analytics.tiktok.com",
		"ads.tiktok.com",
		"hotjar.com",
		"mixpanel.com",
		"events.data.microsoft.com",
	} {
		if blk, _ := ns.CheckBlocked(mustBlock); !blk {
			t.Fatalf("expected %s to be blocked after loading live feeds!", mustBlock)
		}
	}
}
