//go:build windows

package shield

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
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
			"status": "OK"
		},
		"auxiliaryUi": {
			"messageRenderers": {
				"bkaEnforcementMessageViewModel": {
					"displayType": "ENFORCEMENT_MESSAGE_VIEW_MODEL_DISPLAY_TYPE_PLAYER"
				}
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
	if !changed || removed < 5 {
		t.Fatalf("expected >=5 ad entries pruned, got changed=%v removed=%d", changed, removed)
	}
	s := string(out)
	for _, forbidden := range []string{
		"adPlacements",
		"playerAds",
		"adSlots",
		"adSlotRenderer",
		"inFeedAdLayoutRenderer",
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
		"adBreakParams",
		"adBreakHeartbeatParams",
		"bkaEnforcementMessageViewModel",
	} {
		if !strings.Contains(s, mustKeep) {
			t.Fatalf("pruned JSON accidentally stripped signed/SSDAI field %q: %s", mustKeep, s)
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
			rt := eng.newUpstreamRoundTripper(context.Background(), "www.youtube.com", upAddr, "", []UpstreamDialFunc{slowDial})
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

func TestPruneYouTubeJSONModernViewModelAndSponsoredLockupCards(t *testing.T) {
	input := `{
		"contents": {
			"twoColumnBrowseResultsRenderer": {
				"tabs": [{
					"tabRenderer": {
						"content": {
							"richGridRenderer": {
								"contents": [
									{
										"richItemRenderer": {
											"content": {
												"lockupViewModel": {
													"contentId": "organicVid1",
													"metadata": {
														"lockupMetadataViewModel": {
															"title": {"content": "Organic Video"},
															"badges": [{"metadataBadgeRenderer": {"style": "BADGE_STYLE_TYPE_SIMPLE", "label": "4K"}}]
														}
													}
												}
											}
										}
									},
									{
										"richItemRenderer": {
											"content": {
												"lockupViewModel": {
													"contentId": "sponsoredAd1",
													"metadata": {
														"feedAdMetadataViewModel": {
															"advertiserName": "Garanti BBVA",
															"adBadge": {"adBadgeViewModel": {"label": "Sponsorlu"}}
														}
													}
												}
											}
										}
									},
									{
										"richItemRenderer": {
											"content": {
												"lockupViewModel": {
													"contentId": "sponsoredAd2",
													"metadata": {
														"lockupMetadataViewModel": {
															"badges": [{"badgeViewModel": {"badgeStyle": "BADGE_STYLE_TYPE_AD", "label": "Sponsorlu"}}]
														}
													}
												}
											}
										}
									},
									{
										"richSectionRenderer": {
											"content": {
												"brandVideoShelfRenderer": {"id": "brandShelfAd"}
											}
										}
									},
									{
										"richGridRowRenderer": {
											"contents": [
												{"richItemRenderer": {"content": {"adAvatarLockupViewModel": {"id": "avatarAdOnlyRow"}}}}
											]
										}
									},
									{
										"richItemRenderer": {
											"content": {
												"videoRenderer": {"videoId": "organicVid2"}
											}
										}
									}
								]
							}
						}
					}
				}]
			}
		}
	}`

	out, removed, changed := PruneYouTubeJSON([]byte(input))
	if !changed || removed < 4 {
		t.Fatalf("expected >=4 modern ad cards pruned, got changed=%v removed=%d", changed, removed)
	}
	s := string(out)
	for _, forbidden := range []string{
		"sponsoredAd1",
		"sponsoredAd2",
		"Garanti BBVA",
		"feedAdMetadataViewModel",
		"adBadgeViewModel",
		"brandShelfAd",
		"avatarAdOnlyRow",
		"richGridRowRenderer",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("pruned JSON still contains modern ad marker %q: %s", forbidden, s)
		}
	}
	for _, mustKeep := range []string{"organicVid1", "Organic Video", "organicVid2", "BADGE_STYLE_TYPE_SIMPLE"} {
		if !strings.Contains(s, mustKeep) {
			t.Fatalf("pruned JSON stripped legitimate organic video %q: %s", mustKeep, s)
		}
	}

	// Verify previously missed scan-token key (videoDisplayFullButtonedRenderer alone) is pruned.
	solo := `{"items":[{"videoDisplayFullButtonedRenderer":{"title":"promo"}},{"videoRenderer":{"videoId":"keepSolo"}}]}`
	outSolo, remSolo, chgSolo := PruneYouTubeJSON([]byte(solo))
	if !chgSolo || remSolo == 0 || strings.Contains(string(outSolo), "videoDisplayFullButtonedRenderer") || !strings.Contains(string(outSolo), "keepSolo") {
		t.Fatalf("failed to prune standalone videoDisplayFullButtonedRenderer: changed=%v rem=%d out=%s", chgSolo, remSolo, string(outSolo))
	}
}

func TestFilterYouTubeHTMLMobileEscapedStringAndModernCosmeticCSS(t *testing.T) {
	// Mobile m.youtube.com embeds ytInitialData as a single-quoted \x7b-escaped JS string.
	html := `<!doctype html><html><head><style nonce="StyleNonce99">body{}</style>` +
		`<script>var ytInitialData='\x7b\x22contents\x22:[\x7b\x22adSlotRenderer\x22:\x7b\x22id\x22:\x22mobAd\x22\x7d\x7d,\x7b\x22videoRenderer\x22:\x7b\x22videoId\x22:\x22mobKeep\x22,\x22title\x22:\x22a</script>b\x22\x7d\x7d]\x7d';</script>` +
		`</head><body></body></html>`

	out, removed, changed := FilterYouTubeHTML([]byte(html), "")
	if !changed || removed < 1 {
		t.Fatalf("expected mobile escaped ytInitialData to be pruned, got changed=%v removed=%d", changed, removed)
	}
	s := string(out)
	if strings.Contains(s, "mobAd") || strings.Contains(s, "adSlotRenderer") {
		t.Fatalf("mobile escaped ytInitialData still contains ad: %s", s)
	}
	if !strings.Contains(s, "mobKeep") {
		t.Fatalf("mobile escaped ytInitialData lost organic video: %s", s)
	}
	if strings.Contains(s, `a</script>b`) {
		t.Fatalf("re-encoded JS string failed to escape </script>: %s", s)
	}
	if !strings.Contains(s, `<style nonce="StyleNonce99">`) {
		t.Fatalf("failed to extract CSP nonce from <style nonce=...>: %s", s)
	}
	for _, mustHave := range []string{
		"ytd-rich-item-renderer:has(feed-ad-metadata-view-model)",
		"yt-lockup-view-model:has(.yt-badge-shape--ad)",
		"ad-slot-renderer",
	} {
		if !strings.Contains(s, mustHave) {
			t.Fatalf("modern cosmetic CSS missing %q", mustHave)
		}
	}
	// Anti-adblock undetectability invariant: generic bait classes AND YouTube's kevlar_base
	// yHN/xUv DOM bait targets (#player-ads, #masthead-ad, ytd-enforcement-message-view-model)
	// MUST NEVER be hidden via CSS.
	for _, forbiddenBait := range []string{
		".adsbox",
		".ad-banner",
		".adsbygoogle",
		"#player-ads",
		"#masthead-ad",
		"ytd-enforcement-message-view-model",
	} {
		if strings.Contains(youtubeCosmeticCSS, forbiddenBait) {
			t.Fatalf("cosmetic CSS contains detectable bait selector %q", forbiddenBait)
		}
	}

	// Verify HTML path classifier strips zstd on non-standard YouTube HTML paths while skipping static assets.
	if !isLikelyYouTubeHTMLPath(http.MethodGet, "/gaming", "*/*") || !isLikelyYouTubeHTMLPath(http.MethodGet, "/tv", "*/*") {
		t.Fatal("expected /gaming and /tv to be classified as filterable HTML paths")
	}
	if isLikelyYouTubeHTMLPath(http.MethodGet, "/s/player/abc/base.js", "*/*") || isLikelyYouTubeHTMLPath(http.MethodGet, "/favicon.ico", "*/*") {
		t.Fatal("static assets must not be classified as HTML paths")
	}
}

func TestH2PoolSurvivesClientStreamCancellation(t *testing.T) {
	ca, err := NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}

	slowStarted := make(chan struct{}, 2)
	releaseSlow := make(chan struct{})
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cancel-me":
			select {
			case slowStarted <- struct{}{}:
			default:
			}
			<-r.Context().Done()
		case "/sibling":
			select {
			case slowStarted <- struct{}{}:
			default:
			}
			<-releaseSlow
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("sibling-ok"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("warm"))
		}
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	eng := NewEngine(config.DefaultSettings().ContentShield, ns, nil)
	eng.SetCertAuthority(ca)
	eng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	var dials atomic.Int32
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return net.Dial(network, upAddr)
	}
	rt := eng.newUpstreamRoundTripper(context.Background(), "www.youtube.com", upAddr, "", []UpstreamDialFunc{dialFn})

	// 1. Warm the shared HTTP/2 connection.
	warmReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://www.youtube.com/warm", nil)
	warmResp, err := rt.RoundTrip(warmReq)
	if err != nil {
		t.Fatalf("warm RoundTrip failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, warmResp.Body)
	warmResp.Body.Close()

	// 2. Launch a sibling stream and a client-canceled stream concurrently on the SAME pooled conn.
	siblingErr := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://www.youtube.com/sibling", nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			siblingErr <- err
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "sibling-ok" {
			siblingErr <- io.ErrUnexpectedEOF
			return
		}
		siblingErr <- nil
	}()

	cancelCtx, cancelReq := context.WithCancel(context.Background())
	cancelDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(cancelCtx, http.MethodGet, "https://www.youtube.com/cancel-me", nil)
		_, err := rt.RoundTrip(req)
		cancelDone <- err
	}()

	// Wait until both streams are active upstream, then cancel ONE stream.
	<-slowStarted
	<-slowStarted
	cancelReq()
	<-cancelDone
	close(releaseSlow)

	if err := <-siblingErr; err != nil {
		t.Fatalf("client cancellation tore down shared HTTP/2 connection for sibling stream: %v", err)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected shared HTTP/2 connection to remain pooled (1 dial total), got %d dials", got)
	}
}

func TestYouTubePlaybackIntegrityAndUnknownLengthH2PostRetry(t *testing.T) {
	// 1. Playback attestation, tracking, and Innertube ad_break (which is pruned upstream with
	//    genuine responseContext) MUST pass through HandleFirstPartyYouTubeAdPath untouched.
	for _, mustPass := range []string{
		"/api/stats/atr?ns=yt&ver=2",
		"/ptracking?html5=1&video_id=abc",
		"/api/stats/watchtime?docid=abc",
		"/api/stats/playback?docid=abc",
		"/api/stats/qoe?docid=abc",
		"/youtubei/v1/att/get",
		"/youtubei/v1/player/ad_break",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://www.youtube.com"+mustPass, nil)
		if handled, _ := HandleFirstPartyYouTubeAdPath(rec, req); handled {
			t.Fatalf("expected playback-integrity path %s to pass through untouched, but it was intercepted locally", mustPass)
		}
	}
	if !IsYouTubeJSONEndpoint("/youtubei/v1/player/ad_break") || !IsYouTubeJSONEndpoint("/youtubei/v1/ad_break") {
		t.Fatal("expected ad_break Innertube endpoints to be pruned via IsYouTubeJSONEndpoint")
	}
	for _, mustIntercept := range []string{
		"/pagead/id",
		"/api/stats/ads",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "https://www.youtube.com"+mustIntercept, nil)
		if handled, _ := HandleFirstPartyYouTubeAdPath(rec, req); !handled {
			t.Fatalf("expected ad-only path %s to be handled locally", mustIntercept)
		}
	}

	// 2. Passive shield script must guard SSAP/SABR main videos, support 3037019 recovery, and avoid monkey-patching.
	if !strings.Contains(youtubePassiveShieldJS, "v.readyState>=2") ||
		!strings.Contains(youtubePassiveShieldJS, "v.duration<=180") ||
		!strings.Contains(youtubePassiveShieldJS, "support.google.com/youtube/answer/3037019") ||
		!strings.Contains(youtubePassiveShieldJS, "SSAP, AD") {
		t.Fatalf("passive shield script missing SSAP/3037019 recovery guards: %s", youtubePassiveShieldJS)
	}

	// 3. Attestation, CDN redirect, and playback stats domains must stay allowlisted in NetShield even if added to a feed.
	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	ns.Insert("waa-pa.clients6.google.com", dns.CategoryTracker)
	ns.Insert("youtubei-att.googleapis.com", dns.CategoryTracker)
	ns.Insert("s.youtube.com", dns.CategoryTracker)
	ns.Insert("c.youtube.com", dns.CategoryAdvertisement)
	for _, protected := range []string{
		"waa-pa.clients6.google.com",
		"youtubei-att.googleapis.com",
		"s.youtube.com",
		"jnn-pa.googleapis.com",
		"rr3---sn-nv47lnsy.c.youtube.com",
	} {
		if blk, cat := ns.CheckBlocked(protected); blk {
			t.Fatalf("expected %s to remain protected by NetShield allowlist, got blocked as %s", protected, cat)
		}
	}

	// 4. Streaming HTTP/2 POST /youtubei/v1/player (ContentLength == -1) MUST transparently retry on
	//    a stale/closed pooled H2 connection instead of returning 502 Bad Gateway!
	ca, err := NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/youtubei/v1/player" {
			if !strings.Contains(string(body), `"videoId":"retryOK"`) {
				http.Error(w, "missing POST body on retry", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"videoDetails":{"videoId":"retryOK"},"adPlacements":[{"p":1}]}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	eng := NewEngine(config.DefaultSettings().ContentShield, ns, nil)
	eng.SetCertAuthority(ca)
	eng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	var upstreamConns sync.Mutex
	var firstRawConn net.Conn
	var dialCount atomic.Int32
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		n := dialCount.Add(1)
		c, dErr := net.Dial(network, upAddr)
		if dErr == nil && n == 1 {
			upstreamConns.Lock()
			firstRawConn = c
			upstreamConns.Unlock()
		}
		return c, dErr
	}

	cClient, cServer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go eng.HandleYouTubeTLS(ctx, cServer, "www.youtube.com", upAddr, "", dialFn)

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

	// Warm pooled H2 connection.
	warmResp, err := h2Client.Get("https://www.youtube.com/warm")
	if err != nil {
		t.Fatalf("warm GET failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, warmResp.Body)
	warmResp.Body.Close()

	// Kill the pooled upstream TCP socket to simulate an idle GFE GOAWAY/reset.
	upstreamConns.Lock()
	if firstRawConn != nil {
		_ = firstRawConn.Close()
	}
	upstreamConns.Unlock()
	time.Sleep(20 * time.Millisecond)

	// Send an HTTP/2 POST with ContentLength == -1 (chunked/streamed body via io.Pipe).
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte(`{"videoId":"retryOK"}`))
		_ = pw.Close()
	}()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.youtube.com/youtubei/v1/player", pr)
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")

	resp, err := h2Client.Do(req)
	if err != nil {
		t.Fatalf("streamed POST /youtubei/v1/player failed after stale H2 eviction: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 after transparent stale-H2 retry, got HTTP %d body=%q", resp.StatusCode, string(respBody))
	}
	if strings.Contains(string(respBody), "adPlacements") || !strings.Contains(string(respBody), "retryOK") {
		t.Fatalf("unexpected retried player JSON: %s", string(respBody))
	}
	if dialCount.Load() < 2 {
		t.Fatalf("expected fresh upstream redial on stale H2 conn, got %d dial(s)", dialCount.Load())
	}
}

func TestYouTubeAntiAdblockUnplayable3037019TransparentRecovery(t *testing.T) {
	unplayable3037019 := `{"playabilityStatus":{"status":"UNPLAYABLE","errorScreen":{"playerErrorMessageRenderer":{"reason":{"simpleText":"Bir hata oluştu. Lütfen daha sonra tekrar deneyin."},"subreason":{"runs":[{"text":"282054944"},{"navigationEndpoint":{"urlEndpoint":{"url":"https://support.google.com/youtube/answer/3037019"}}}]}}}}}`
	captchaUnplayable := `{"playabilityStatus":{"status":"UNPLAYABLE","errorScreen":{"playerErrorMessageRenderer":{"playerCaptchaViewModel":{},"subreason":{"runs":[{"navigationEndpoint":{"urlEndpoint":{"url":"https://support.google.com/youtube/answer/3037019"}}}]}}}}}`
	normalOK := `{"playabilityStatus":{"status":"OK"},"videoDetails":{"videoId":"zokvi67Yko0"}}`

	if !IsYouTubeAntiAdblockUnplayable([]byte(unplayable3037019)) {
		t.Fatal("expected UNPLAYABLE + answer/3037019 payload to be detected")
	}
	if IsYouTubeAntiAdblockUnplayable([]byte(captchaUnplayable)) {
		t.Fatal("must NEVER treat a CAPTCHA challenge as anti-adblock UNPLAYABLE")
	}
	if IsYouTubeAntiAdblockUnplayable([]byte(normalOK)) {
		t.Fatal("healthy OK response must not be classified as UNPLAYABLE")
	}

	// End-to-end HTTP/2 test: upstream returns UNPLAYABLE (3037019) for default and CHANNEL requests,
	// then succeeds on strategy 2 (params=oAEBogYBLg). Proxy must transparently recover and return
	// HTTP 200 status=OK with adPlacements pruned!
	ca, err := NewInMemoryCA()
	if err != nil {
		t.Fatalf("NewInMemoryCA: %v", err)
	}
	var attempts atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sBody := string(body)
		attempts.Add(1)
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		if strings.Contains(sBody, `"params":"oAEBogYBLg"`) && strings.Contains(sBody, "#reloadxhr") {
			_, _ = w.Write([]byte(`{"playabilityStatus":{"status":"OK"},"videoDetails":{"videoId":"zokvi67Yko0"},"streamingData":{"serverAbrStreamingUrl":"https://rr1---sn-test.googlevideo.com/videoplayback"},"adPlacements":[{"p":1}]}`))
			return
		}
		_, _ = w.Write([]byte(unplayable3037019))
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	ns := dns.NewNetShield(config.NetShieldMalwareAdsAndTrackers)
	eng := NewEngine(config.DefaultSettings().ContentShield, ns, nil)
	eng.SetCertAuthority(ca)
	eng.SetUpstreamTLSForTesting(&tls.Config{InsecureSkipVerify: true})

	cClient, cServer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go eng.HandleYouTubeTLS(ctx, cServer, "www.youtube.com", upAddr, "", func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial(network, upAddr)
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

	reqBody := `{"videoId":"zokvi67Yko0","context":{"client":{"clientName":"WEB","clientVersion":"2.20261210"}},"playbackContext":{"contentPlaybackContext":{"referer":"https://www.youtube.com/watch?v=zokvi67Yko0"}}}`
	resp, err := h2Client.Post("https://www.youtube.com/youtubei/v1/player?prettyPrint=false", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST /youtubei/v1/player failed: %v", err)
	}
	respBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	respStr := string(respBytes)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 after transparent UNPLAYABLE recovery, got %d", resp.StatusCode)
	}
	if !strings.Contains(respStr, `"status":"OK"`) || !strings.Contains(respStr, "serverAbrStreamingUrl") {
		t.Fatalf("expected recovered playable OK response, got: %s", respStr)
	}
	if strings.Contains(respStr, "adPlacements") || strings.Contains(respStr, "UNPLAYABLE") {
		t.Fatalf("recovered response still contained ads or UNPLAYABLE: %s", respStr)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 upstream attempts (default -> channel -> oaeb), got %d", got)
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

func TestUpstreamPoolKeyIsolatesPoliciesAndCoalescesLeaderFailure(t *testing.T) {
	eng := NewEngine(config.DefaultSettings().ContentShield, nil, nil)
	rtDirect := eng.newUpstreamRoundTripper(context.Background(), "www.youtube.com", "198.51.100.10:443", "SmartHybrid|Direct|true|true|true", nil)
	rtTunnel := eng.newUpstreamRoundTripper(context.Background(), "www.youtube.com", "198.51.100.10:443", "SmartHybrid|AnycastTunnel|true|true|true", nil)
	if rtDirect.poolKey == rtTunnel.poolKey {
		t.Fatalf("expected distinct pool keys for different route policies, both got %q", rtDirect.poolKey)
	}

	var dials atomic.Int32
	failDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		time.Sleep(40 * time.Millisecond)
		return nil, errors.New("upstream unreachable")
	}
	rt := eng.newUpstreamRoundTripper(context.Background(), "www.youtube.com", "198.51.100.10:443", "SmartHybrid|Direct|true|false|false", []UpstreamDialFunc{failDial})

	const n = 5
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://www.youtube.com/", nil)
			_, errs[idx] = rt.RoundTrip(req)
		}(i)
	}
	wg.Wait()

	if got := dials.Load(); got != 1 {
		t.Fatalf("expected coalesced waiters to share 1 failed leader dial (no thundering herd), got %d dials", got)
	}
	for i, err := range errs {
		if err == nil {
			t.Fatalf("expected request %d to fail with leader error", i)
		}
	}
}
