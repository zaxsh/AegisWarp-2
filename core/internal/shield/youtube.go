package shield

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
)

// youtubeFilteredHosts is the exact, strictly scoped set of YouTube first-party HTML/API hosts
// inspected by Content Shield. Video CDN media (*.googlevideo.com), thumbnails (*.ytimg.com,
// *.ggpht.com), and authentication (accounts.google.com, accounts.youtube.com) are NEVER intercepted.
var youtubeFilteredHosts = map[string]struct{}{
	"www.youtube.com":          {},
	"m.youtube.com":            {},
	"music.youtube.com":        {},
	"tv.youtube.com":           {},
	"www.youtube-nocookie.com": {},
	"youtubei.googleapis.com":  {},
}

// IsYouTubeFilteredHost reports whether host is a first-party YouTube HTML/API host eligible
// for surgical ad & anti-adblock filtering.
func IsYouTubeFilteredHost(host string) bool {
	h := dns.NormalizeDomain(host)
	_, ok := youtubeFilteredHosts[h]
	return ok
}

// IsYouTubeJSONEndpoint reports whether path is an Innertube JSON API endpoint whose response
// may contain embedded video ads, feed/Shorts sponsored cards, or anti-adblock enforcement models.
func IsYouTubeJSONEndpoint(path string) bool {
	p := strings.ToLower(path)
	for _, prefix := range []string{
		"/youtubei/v1/player",
		"/youtubei/v1/get_watch",
		"/youtubei/v1/next",
		"/youtubei/v1/browse",
		"/youtubei/v1/search",
		"/youtubei/v1/reel/reel_item_watch",
		"/youtubei/v1/reel/reel_watch_sequence",
		"/youtubei/v1/guide",
		"/youtubei/v1/home",
		"/youtubei/v1/music/",
	} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// HandleFirstPartyYouTubeAdPath handles YouTube's first-party ad/canary/ad-break requests
// locally with realistic 200 OK / 204 No Content responses so zero ad telemetry leaves the machine
// and zero network errors trigger YouTube's anti-adblock detector.
// Watch history (/api/stats/watchtime, /api/stats/playback, /api/stats/qoe) and attestation
// (/youtubei/v1/att/*) are intentionally left completely untouched.
func HandleFirstPartyYouTubeAdPath(w http.ResponseWriter, r *http.Request) (bool, dns.Category) {
	p := strings.ToLower(r.URL.Path)

	// Explicitly never touch playback integrity, watch history, QoE, or BotGuard attestation.
	if strings.HasPrefix(p, "/api/stats/watchtime") ||
		strings.HasPrefix(p, "/api/stats/playback") ||
		strings.HasPrefix(p, "/api/stats/qoe") ||
		strings.HasPrefix(p, "/youtubei/v1/att/") ||
		strings.HasPrefix(p, "/generate_204") {
		return false, dns.CategoryNone
	}

	writeCORS := func() {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Cache-Control", "no-store")
	}

	switch {
	case p == "/pagead/id" || strings.HasPrefix(p, "/pagead/id?"):
		writeCORS()
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(")]}'\n{\"id\":\"0\"}"))
		return true, dns.CategoryAdvertisement

	case strings.HasPrefix(p, "/youtubei/v1/player/ad_break") || strings.HasPrefix(p, "/youtubei/v1/ad_break"):
		writeCORS()
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"playerAds":[],"adPlacements":[],"adSlots":[]}`))
		return true, dns.CategoryAdvertisement

	case strings.HasPrefix(p, "/get_midroll_info"):
		writeCORS()
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
		return true, dns.CategoryAdvertisement

	case strings.HasPrefix(p, "/pagead/js/"):
		writeCORS()
		w.Header().Set("Content-Type", "application/javascript; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("/* */\n"))
		return true, dns.CategoryAdvertisement

	case strings.HasPrefix(p, "/pagead/adview") ||
		strings.HasPrefix(p, "/pagead/paralleladview") ||
		strings.HasPrefix(p, "/pagead/interaction/") ||
		strings.HasPrefix(p, "/pagead/conversion/") ||
		strings.HasPrefix(p, "/pagead/viewthroughconversion/") ||
		strings.HasPrefix(p, "/pagead/lvz") ||
		strings.HasPrefix(p, "/api/stats/ads") ||
		strings.HasPrefix(p, "/api/stats/atr") ||
		strings.HasPrefix(p, "/ptracking") ||
		strings.HasPrefix(p, "/pcs/activeview"):
		writeCORS()
		w.WriteHeader(http.StatusNoContent)
		return true, dns.CategoryAdvertisement
	}

	return false, dns.CategoryNone
}

// Keys deleted from every JSON object in YouTube player/browse/next/search responses.
var youtubePruneKeys = map[string]struct{}{
	"adPlacements":                 {},
	"playerAds":                    {},
	"adSlots":                      {},
	"adBreakParams":                {},
	"adBreakHeartbeatParams":       {},
	"adBreaks":                     {},
	"adSafetyReason":               {},
	"adThrottled":                  {},
	"enforcementMessageViewModel":  {},
	"bkaEnforcementMessageViewModel": {},
	"adSlotRenderer":                       {},
	"promotedSparklesWebRenderer":          {},
	"promotedSparklesTextSearchRenderer":   {},
	"inFeedAdLayoutRenderer":               {},
	"displayAdRenderer":                    {},
	"bannerPromoRenderer":                  {},
	"statementBannerRenderer":              {},
	"brandVideoSingletonRenderer":          {},
	"brandVideoShelfRenderer":              {},
	"actionCompanionAdRenderer":            {},
	"playerLegacyDesktopWatchAdsRenderer":  {},
	"promotedVideoRenderer":                {},
	"compactPromotedVideoRenderer":         {},
	"compactPromotedItemRenderer":          {},
	"mealbarPromoRenderer":                 {},
	"interstitialPodRenderer":              {},
	"sparklesTextSearchRenderer":           {},
	"pyvRenderer":                          {},
	"searchPyvRenderer":                    {},
	"linearAdSequenceRenderer":             {},
	"instreamVideoAdRenderer":              {},
	"linearVideoAdRenderer":                {},
	"playerBytesAdLayoutRenderer":          {},
	"playerBytesSequentialLayoutRenderer":  {},
	"fullWidthPortraitImageAdRenderer":     {},
	"videoDisplayFullButtonedRenderer":     {},
}

// Array-item wrapper keys: if a JSON object in a list contains ANY of these keys
// (directly or inside richItemRenderer.content), the entire list entry is dropped cleanly
// so YouTube's grid/feed has ZERO blank ad placeholders.
var youtubeAdItemMarkerKeys = map[string]struct{}{
	"adSlotRenderer":                       {},
	"promotedSparklesWebRenderer":          {},
	"promotedSparklesTextSearchRenderer":   {},
	"inFeedAdLayoutRenderer":               {},
	"displayAdRenderer":                    {},
	"bannerPromoRenderer":                  {},
	"statementBannerRenderer":              {},
	"brandVideoSingletonRenderer":          {},
	"brandVideoShelfRenderer":              {},
	"actionCompanionAdRenderer":            {},
	"playerLegacyDesktopWatchAdsRenderer":  {},
	"promotedVideoRenderer":                {},
	"compactPromotedVideoRenderer":         {},
	"compactPromotedItemRenderer":          {},
	"mealbarPromoRenderer":                 {},
	"interstitialPodRenderer":              {},
	"sparklesTextSearchRenderer":           {},
	"pyvRenderer":                          {},
	"searchPyvRenderer":                    {},
	"fullWidthPortraitImageAdRenderer":     {},
	"enforcementMessageViewModel":          {},
	"bkaEnforcementMessageViewModel":       {},
}

// PruneYouTubeJSON recursively strips ad scheduling payloads, sponsored feed cards,
// and anti-adblock enforcement modals from YouTube Innertube JSON responses (object or array),
// preserving exact 64-bit numbers and optional XSSI prefixes.
func PruneYouTubeJSON(raw []byte) ([]byte, int, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw, 0, false
	}

	prefix := []byte(nil)
	body := trimmed
	if bytes.HasPrefix(body, []byte(")]}'\n")) {
		prefix = []byte(")]}'\n")
		body = body[5:]
	} else if bytes.HasPrefix(body, []byte(")]}'\r\n")) {
		prefix = []byte(")]}'\r\n")
		body = body[6:]
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || (body[0] != '{' && body[0] != '[') {
		return raw, 0, false
	}

	// Fast pre-scan: avoid full JSON unmarshal/marshal if no ad/enforcement tokens exist at all!
	if !containsAnyYouTubeAdToken(body) {
		return raw, 0, false
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return raw, 0, false
	}

	removed := pruneYouTubeValue(parsed)
	if removed == 0 {
		return raw, 0, false
	}

	var outBuf bytes.Buffer
	if len(prefix) > 0 {
		outBuf.Write(prefix)
	}
	enc := json.NewEncoder(&outBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(parsed); err != nil {
		return raw, 0, false
	}
	// Trim trailing newline added by json.Encoder so HTML inline assignments stay exact.
	out := bytes.TrimSuffix(outBuf.Bytes(), []byte("\n"))
	return out, removed, true
}

func containsAnyYouTubeAdToken(b []byte) bool {
	tokens := [][]byte{
		[]byte("adPlacements"),
		[]byte("playerAds"),
		[]byte("adSlots"),
		[]byte("adBreakParams"),
		[]byte("adBreakHeartbeatParams"),
		[]byte("adBreaks"),
		[]byte("adSlotRenderer"),
		[]byte("promotedSparkles"),
		[]byte("inFeedAdLayoutRenderer"),
		[]byte("displayAdRenderer"),
		[]byte("bannerPromoRenderer"),
		[]byte("statementBannerRenderer"),
		[]byte("brandVideoSingletonRenderer"),
		[]byte("brandVideoShelfRenderer"),
		[]byte("actionCompanionAdRenderer"),
		[]byte("playerLegacyDesktopWatchAdsRenderer"),
		[]byte("promotedVideoRenderer"),
		[]byte("compactPromoted"),
		[]byte("mealbarPromoRenderer"),
		[]byte("interstitialPodRenderer"),
		[]byte("pyvRenderer"),
		[]byte("enforcementMessageViewModel"),
		[]byte("bkaEnforcementMessageViewModel"),
		[]byte("adSafetyReason"),
		[]byte("adThrottled"),
	}
	for _, tok := range tokens {
		if bytes.Contains(b, tok) {
			return true
		}
	}
	return false
}

func isAdArrayItem(elem any) bool {
	m, ok := elem.(map[string]any)
	if !ok {
		return false
	}
	for k := range m {
		if _, isAd := youtubeAdItemMarkerKeys[k]; isAd {
			return true
		}
	}
	// Homepage grid cards wrap ads inside richItemRenderer.content.{adSlotRenderer|displayAdRenderer|...}
	if rir, ok := m["richItemRenderer"].(map[string]any); ok {
		if content, ok := rir["content"].(map[string]any); ok {
			for k := range content {
				if _, isAd := youtubeAdItemMarkerKeys[k]; isAd {
					return true
				}
			}
		}
	}
	// Shorts reel sequence ad items
	if item, ok := m["item"].(map[string]any); ok {
		if _, hasAdSlot := item["adSlotRenderer"]; hasAdSlot {
			return true
		}
	}
	return false
}

func containsEnforcementModel(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["enforcementMessageViewModel"]; ok {
			return true
		}
		if _, ok := x["bkaEnforcementMessageViewModel"]; ok {
			return true
		}
		for _, child := range x {
			if containsEnforcementModel(child) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if containsEnforcementModel(child) {
				return true
			}
		}
	}
	return false
}

func pruneYouTubeValue(v any) int {
	removed := 0
	switch x := v.(type) {
	case map[string]any:
		// If playabilityStatus carries an adblock enforcement errorScreen, strip errorScreen cleanly.
		if ps, ok := x["playabilityStatus"].(map[string]any); ok {
			if es, hasES := ps["errorScreen"]; hasES && containsEnforcementModel(es) {
				delete(ps, "errorScreen")
				removed++
			}
		}

		for k, child := range x {
			if _, shouldDelete := youtubePruneKeys[k]; shouldDelete {
				delete(x, k)
				removed++
				continue
			}

			switch c := child.(type) {
			case []any:
				if len(c) == 0 {
					continue
				}
				filtered := make([]any, 0, len(c))
				for _, elem := range c {
					if isAdArrayItem(elem) {
						removed++
						continue
					}
					// Handle itemSectionRenderer: prune inner contents first; if section became
					// empty SOLELY because all its items were ads, drop the empty section too.
					if m, isMap := elem.(map[string]any); isMap {
						if isr, hasISR := m["itemSectionRenderer"].(map[string]any); hasISR {
							if origContents, hasC := isr["contents"].([]any); hasC && len(origContents) > 0 {
								subRemoved := pruneYouTubeValue(m)
								removed += subRemoved
								if afterContents, ok := isr["contents"].([]any); ok && len(afterContents) == 0 && subRemoved > 0 {
									continue
								}
								filtered = append(filtered, elem)
								continue
							}
						}
					}
					removed += pruneYouTubeValue(elem)
					filtered = append(filtered, elem)
				}
				x[k] = filtered

			case map[string]any:
				removed += pruneYouTubeValue(c)
			}
		}

	case []any:
		for i := range x {
			removed += pruneYouTubeValue(x[i])
		}
	}
	return removed
}

// youtubeCosmeticCSS hides ONLY YouTube-specific ad/promo/enforcement custom elements.
// Generic bait selectors (.adsbox, .ad-banner, .adsbygoogle) are intentionally NEVER hidden
// so anti-adblock DOM bait checks remain 100% undetectable.
const youtubeCosmeticCSS = `ytd-ad-slot-renderer,ytd-in-feed-ad-layout-renderer,ytd-banner-promo-renderer,ytd-statement-banner-renderer,ytd-promoted-sparkles-web-renderer,ytd-promoted-video-renderer,ytd-display-ad-renderer,ytd-companion-slot-renderer,ytd-action-companion-ad-renderer,ytd-player-legacy-desktop-watch-ads-renderer,ytd-engagement-panel-section-list-renderer[target-id="engagement-panel-ads"],ytm-promoted-sparkles-web-renderer,ytd-enforcement-message-view-model,tp-yt-paper-dialog:has(ytd-enforcement-message-view-model),#masthead-ad,#player-ads,.ytp-ad-overlay-container,.ytp-ad-text-overlay,.ytp-ad-image-overlay,ytmusic-mealbar-promo-renderer,ytd-mealbar-promo-renderer{display:none!important}`

// youtubePassiveShieldJS is a minimal, zero-monkey-patch safety net injected with YouTube's
// genuine CSP nonce. It NEVER overrides fetch, XMLHttpRequest, JSON.parse, or Object.defineProperty
// so all native-code integrity checks pass 100%. It solely:
//  1. Sets window.google_ad_status = 1 before player init,
//  2. Fast-skips any server-side stitched (SSAP) ad if .ad-showing appears on #movie_player,
//  3. Dismisses any ytd-enforcement-message-view-model overlay and resumes playback.
const youtubePassiveShieldJS = `(function(){try{window.google_ad_status=1;var wasMuted=null;function sweep(){var p=document.getElementById('movie_player');if(p){var showing=p.classList.contains('ad-showing')||p.classList.contains('ad-interrupting');var v=p.querySelector('video');if(showing&&v){if(wasMuted===null)wasMuted=v.muted;v.muted=true;if(isFinite(v.duration)&&v.duration>0&&v.currentTime<v.duration-0.1){try{v.currentTime=v.duration;}catch(e){}}var btns=p.querySelectorAll('.ytp-skip-ad-button,.ytp-ad-skip-button,.ytp-ad-skip-button-modern,.ytp-ad-skip-button-text');for(var i=0;i<btns.length;i++){try{btns[i].click();}catch(e){}}}else if(!showing&&wasMuted!==null&&v){v.muted=wasMuted;wasMuted=null;}}var enf=document.querySelector('ytd-enforcement-message-view-model');if(enf){var dlg=enf.closest('tp-yt-paper-dialog');if(dlg)dlg.remove();else enf.remove();var bds=document.querySelectorAll('tp-yt-iron-overlay-backdrop');for(var j=0;j<bds.length;j++){bds[j].remove();}if(p&&typeof p.playVideo==='function'){try{p.playVideo();}catch(e){}}}}var mo=new MutationObserver(sweep);if(document.documentElement){mo.observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:['class']});}document.addEventListener('DOMContentLoaded',sweep,{once:true});}catch(e){}})();`

// FilterYouTubeHTML strips ad payloads from inline ytInitialPlayerResponse and ytInitialData
// blobs inside YouTube HTML pages and injects the CSP-nonce-aligned cosmetic + passive SSAP shield.
func FilterYouTubeHTML(html []byte, cspHeader string) ([]byte, int, bool) {
	if len(html) == 0 {
		return html, 0, false
	}

	out := html
	totalRemoved := 0
	modified := false

	// 1. Prune inline ytInitialPlayerResponse and ytInitialData JSON objects.
	markers := [][]byte{
		[]byte("var ytInitialPlayerResponse = "),
		[]byte(`window["ytInitialPlayerResponse"] = `),
		[]byte("var ytInitialData = "),
		[]byte(`window["ytInitialData"] = `),
	}
	for _, marker := range markers {
		var removed int
		var changed bool
		out, removed, changed = pruneEmbeddedJSONAssignment(out, marker)
		totalRemoved += removed
		if changed {
			modified = true
		}
	}

	// 2. Inject CSP-nonce-aligned cosmetic CSS & passive zero-monkey-patch safety net before </head>.
	headIdx := bytes.Index(out, []byte("</head>"))
	if headIdx < 0 {
		headIdx = bytes.Index(out, []byte("</HEAD>"))
	}
	if headIdx >= 0 {
		nonce := extractCSPNonce(out, cspHeader)
		nonceAttr := ""
		if nonce != "" {
			nonceAttr = ` nonce="` + nonce + `"`
		}
		var injection bytes.Buffer
		injection.WriteString(`<style` + nonceAttr + `>`)
		injection.WriteString(youtubeCosmeticCSS)
		injection.WriteString(`</style><script` + nonceAttr + `>`)
		injection.WriteString(youtubePassiveShieldJS)
		injection.WriteString(`</script>`)

		merged := make([]byte, 0, len(out)+injection.Len())
		merged = append(merged, out[:headIdx]...)
		merged = append(merged, injection.Bytes()...)
		merged = append(merged, out[headIdx:]...)
		out = merged
		modified = true
	}

	return out, totalRemoved, modified
}

func pruneEmbeddedJSONAssignment(html []byte, marker []byte) ([]byte, int, bool) {
	idx := bytes.Index(html, marker)
	if idx < 0 {
		return html, 0, false
	}
	jsonStart := idx + len(marker)
	for jsonStart < len(html) && (html[jsonStart] == ' ' || html[jsonStart] == '\t') {
		jsonStart++
	}
	if jsonStart >= len(html) || html[jsonStart] != '{' {
		return html, 0, false
	}
	jsonEnd := findBalancedJSONEnd(html, jsonStart)
	if jsonEnd <= jsonStart {
		return html, 0, false
	}

	pruned, removed, changed := PruneYouTubeJSON(html[jsonStart:jsonEnd])
	if !changed {
		return html, 0, false
	}

	out := make([]byte, 0, len(html)-(jsonEnd-jsonStart)+len(pruned))
	out = append(out, html[:jsonStart]...)
	out = append(out, pruned...)
	out = append(out, html[jsonEnd:]...)
	return out, removed, true
}

// findBalancedJSONEnd finds the exclusive end index of a JSON object starting at start ('{'),
// accurately respecting quoted strings and backslash escapes.
func findBalancedJSONEnd(b []byte, start int) int {
	if start < 0 || start >= len(b) || b[start] != '{' {
		return -1
	}
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(b); i++ {
		c := b[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// extractCSPNonce locates YouTube's per-request CSP nonce from the HTML script tags or CSP header.
func extractCSPNonce(html []byte, cspHeader string) string {
	if idx := bytes.Index(html, []byte(`<script nonce="`)); idx >= 0 {
		rest := html[idx+len(`<script nonce="`):]
		if end := bytes.IndexByte(rest, '"'); end > 0 && end <= 128 {
			cand := string(rest[:end])
			if isSafeNonceValue(cand) {
				return cand
			}
		}
	}
	if cspHeader != "" {
		if idx := strings.Index(cspHeader, "'nonce-"); idx >= 0 {
			rest := cspHeader[idx+len("'nonce-"):]
			if end := strings.IndexByte(rest, '\''); end > 0 && end <= 128 {
				cand := rest[:end]
				if isSafeNonceValue(cand) {
					return cand
				}
			}
		}
	}
	return ""
}

func isSafeNonceValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '+' || c == '/' || c == '='
		if !ok {
			return false
		}
	}
	return len(s) > 0
}
