package shield

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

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
		"/youtubei/v1/ad_break",
		"/youtubei/v1/get_watch",
		"/youtubei/v1/next",
		"/youtubei/v1/browse",
		"/youtubei/v1/search",
		"/youtubei/v1/reel/",
		"/youtubei/v1/guide",
		"/youtubei/v1/home",
		"/youtubei/v1/music/",
		"/youtubei/v1/feed/",
		"/youtubei/v1/navigation/",
		"/youtubei/v1/ads/",
	} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// IsYouTubePlayerEndpoint reports whether path is an Innertube video playback endpoint
// (/youtubei/v1/player or /youtubei/v1/get_watch, excluding ad_break/heartbeat subpaths)
// eligible for transparent anti-adblock UNPLAYABLE (answer/3037019) fallback recovery.
func IsYouTubePlayerEndpoint(path string) bool {
	p := strings.ToLower(path)
	if strings.HasPrefix(p, "/youtubei/v1/player/ad_break") || strings.HasPrefix(p, "/youtubei/v1/player/heartbeat") {
		return false
	}
	return p == "/youtubei/v1/player" ||
		strings.HasPrefix(p, "/youtubei/v1/player?") ||
		p == "/youtubei/v1/get_watch" ||
		strings.HasPrefix(p, "/youtubei/v1/get_watch?")
}

// HandleFirstPartyYouTubeAdPath handles YouTube's first-party ad/canary endpoints locally
// with realistic 200 OK / 204 No Content responses so zero ad telemetry leaves the machine
// and zero network errors trigger YouTube's anti-adblock detector.
// Watch history (/api/stats/watchtime, /api/stats/playback, /api/stats/qoe), attestation
// (/youtubei/v1/att/*), and Innertube ad_break (forwarded upstream & pruned with genuine
// responseContext by PruneYouTubeJSON) are intentionally left untouched here.
func HandleFirstPartyYouTubeAdPath(w http.ResponseWriter, r *http.Request) (bool, dns.Category) {
	p := strings.ToLower(r.URL.Path)

	// Explicitly never touch playback integrity, watch history, QoE, or BotGuard attestation.
	if strings.HasPrefix(p, "/api/stats/watchtime") ||
		strings.HasPrefix(p, "/api/stats/playback") ||
		strings.HasPrefix(p, "/api/stats/qoe") ||
		strings.HasPrefix(p, "/api/stats/atr") ||
		strings.HasPrefix(p, "/ptracking") ||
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
		strings.HasPrefix(p, "/pcs/activeview"):
		writeCORS()
		w.WriteHeader(http.StatusNoContent)
		return true, dns.CategoryAdvertisement
	}

	return false, dns.CategoryNone
}

// Keys deleted from every JSON object in YouTube player/browse/next/search responses.
// Note:
//  - SSDAI/USDAI telemetry fields (adBreakParams, adBreakHeartbeatParams, adBreaks,
//    adSafetyReason, adThrottled) are preserved for daiConfig compatibility.
//  - enforcementMessageViewModel and bkaEnforcementMessageViewModel MUST NEVER be deleted
//    from auxiliaryUi.messageRenderers: YouTube's client-side integrity validator (YN7)
//    verifies their paths against responseContext.mainAppWebResponseContext.trackingParam
//    and immediately throws fatal error 282054944 ("Something went wrong. Please try again
//    later.") if either key is stripped. Leaving them intact passes YN7 (status 1), after
//    which YouTube's precheck (h_g) finds zero monkey-patching/bait hiding and skips display.
var youtubePruneKeys = map[string]struct{}{
	"adPlacements":                         {},
	"playerAds":                            {},
	"adSlots":                              {},
	"adBreakServiceRenderer":               {},
	"adPlacementRenderer":                  {},
	"adInfoRenderer":                       {},
	"adSlotRenderer":                       {},
	"promotedSparklesWebRenderer":          {},
	"promotedSparklesTextSearchRenderer":   {},
	"promotedSparklesTextCtacRenderer":     {},
	"inFeedAdLayoutRenderer":               {},
	"displayAdRenderer":                    {},
	"bannerPromoRenderer":                  {},
	"statementBannerRenderer":              {},
	"brandVideoSingletonRenderer":          {},
	"brandVideoShelfRenderer":              {},
	"actionCompanionAdRenderer":            {},
	"companionSlotRenderer":                {},
	"compactCompanionAdRenderer":           {},
	"playerLegacyDesktopWatchAdsRenderer":  {},
	"promotedVideoRenderer":                {},
	"promotedVideoInlineRenderer":          {},
	"gridPromotedVideoRenderer":            {},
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
	"videoDisplayFullRenderer":             {},
	"videoDisplayFullButtonedRenderer":     {},
	"videoDisplayCompactButtonedRenderer":  {},
	"videoDisplayCarouselButtonedRenderer": {},
	"imageAdRenderer":                      {},
	"adsEngagementPanelContentRenderer":    {},
	"reelAdRenderer":                       {},
	"adAvatarLockupViewModel":              {},
	"adLockupViewModel":                    {},
	"feedAdMetadataViewModel":              {},
	"ytwFeedAdMetadataViewModel":           {},
	"adBadgeViewModel":                     {},
	"adDetailsViewModel":                   {},
	"adDetailsLineViewModel":               {},
	"adDisplayCtaViewModel":                {},
	"adButtonViewModel":                    {},
	"adMetadataViewModel":                  {},
	"fullWidthSquareImageAdRenderer":       {},
}

// Array-item wrapper keys: if a JSON object in a list contains ANY of these keys
// (directly, inside richItemRenderer/richSectionRenderer, or nested in a ViewModel ad card),
// the entire list entry is dropped cleanly so YouTube's grid/feed has ZERO blank ad placeholders.
var youtubeAdItemMarkerKeys = map[string]struct{}{
	"adSlotRenderer":                       {},
	"promotedSparklesWebRenderer":          {},
	"promotedSparklesTextSearchRenderer":   {},
	"promotedSparklesTextCtacRenderer":     {},
	"inFeedAdLayoutRenderer":               {},
	"displayAdRenderer":                    {},
	"bannerPromoRenderer":                  {},
	"statementBannerRenderer":              {},
	"brandVideoSingletonRenderer":          {},
	"brandVideoShelfRenderer":              {},
	"actionCompanionAdRenderer":            {},
	"companionSlotRenderer":                {},
	"compactCompanionAdRenderer":           {},
	"playerLegacyDesktopWatchAdsRenderer":  {},
	"promotedVideoRenderer":                {},
	"promotedVideoInlineRenderer":          {},
	"gridPromotedVideoRenderer":            {},
	"compactPromotedVideoRenderer":         {},
	"compactPromotedItemRenderer":          {},
	"mealbarPromoRenderer":                 {},
	"interstitialPodRenderer":              {},
	"sparklesTextSearchRenderer":           {},
	"pyvRenderer":                          {},
	"searchPyvRenderer":                    {},
	"fullWidthPortraitImageAdRenderer":     {},
	"videoDisplayFullRenderer":             {},
	"videoDisplayFullButtonedRenderer":     {},
	"videoDisplayCompactButtonedRenderer":  {},
	"videoDisplayCarouselButtonedRenderer": {},
	"imageAdRenderer":                      {},
	"adsEngagementPanelContentRenderer":    {},
	"reelAdRenderer":                       {},
	"adAvatarLockupViewModel":              {},
	"adLockupViewModel":                    {},
	"feedAdMetadataViewModel":              {},
	"ytwFeedAdMetadataViewModel":           {},
	"adBadgeViewModel":                     {},
	"adDetailsViewModel":                   {},
	"adDetailsLineViewModel":               {},
	"adDisplayCtaViewModel":                {},
	"adButtonViewModel":                    {},
	"adMetadataViewModel":                  {},
	"fullWidthSquareImageAdRenderer":       {},
}

// youtubeAdLoggingMarkerKeys identify ad-specific telemetry/metadata sub-objects nested inside
// modern lockupViewModel / feed cards (never present on organic videos).
var youtubeAdLoggingMarkerKeys = map[string]struct{}{
	"adSlotLoggingData":   {},
	"adLayoutLoggingData": {},
}

// youtubeAdScanTokens is automatically built from youtubePruneKeys + youtubeAdItemMarkerKeys +
// ad-specific badge/logging tokens so the fast byte pre-scan can never drift out of sync.
var youtubeAdScanTokens [][]byte

func init() {
	seen := make(map[string]struct{}, len(youtubePruneKeys)+len(youtubeAdItemMarkerKeys)+8)
	add := func(s string) {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			youtubeAdScanTokens = append(youtubeAdScanTokens, []byte(s))
		}
	}
	for k := range youtubePruneKeys {
		add(k)
	}
	for k := range youtubeAdItemMarkerKeys {
		add(k)
	}
	for k := range youtubeAdLoggingMarkerKeys {
		add(k)
	}
	add("BADGE_STYLE_TYPE_AD")
	add("AD_BADGE_STYLE")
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
	for _, tok := range youtubeAdScanTokens {
		if bytes.Contains(b, tok) {
			return true
		}
	}
	return false
}

// containsNestedAdMarker inspects a single feed/card JSON node (bounded by maxDepth) for
// unambiguous YouTube ad renderer/ViewModel/logging/badge markers without ever matching
// organic videos.
func containsNestedAdMarker(v any, maxDepth int) bool {
	if maxDepth <= 0 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if _, isAd := youtubeAdItemMarkerKeys[k]; isAd {
				return true
			}
			if _, isAdLog := youtubeAdLoggingMarkerKeys[k]; isAdLog {
				return true
			}
			if k == "style" || k == "badgeStyle" {
				if s, ok := val.(string); ok {
					if s == "BADGE_STYLE_TYPE_AD" || strings.HasPrefix(s, "AD_BADGE_STYLE") {
						return true
					}
				}
			}
			if containsNestedAdMarker(val, maxDepth-1) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if containsNestedAdMarker(child, maxDepth-1) {
				return true
			}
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
		if _, isAdLog := youtubeAdLoggingMarkerKeys[k]; isAdLog {
			return true
		}
	}
	// Homepage grid cards wrap ads inside richItemRenderer.content (legacy adSlotRenderer,
	// inFeedAdLayoutRenderer, or modern lockupViewModel carrying adBadgeViewModel / feedAdMetadataViewModel).
	if rir, ok := m["richItemRenderer"].(map[string]any); ok {
		if content, ok := rir["content"].(map[string]any); ok {
			if containsNestedAdMarker(content, 12) {
				return true
			}
		}
	}
	// Full-width ad banners/shelves wrapped in richSectionRenderer.content.
	if rsr, ok := m["richSectionRenderer"].(map[string]any); ok {
		if content, ok := rsr["content"].(map[string]any); ok {
			if containsNestedAdMarker(content, 12) {
				return true
			}
		}
	}
	// Modern Watch-Next / Search / Mobile feed cards delivered directly as lockupViewModel or
	// video renderers with embedded ad ViewModel/badge/logging markers.
	for _, cardKey := range []string{
		"lockupViewModel",
		"videoWithContextRenderer",
		"compactVideoRenderer",
		"videoRenderer",
		"gridVideoRenderer",
	} {
		if card, ok := m[cardKey].(map[string]any); ok {
			if containsNestedAdMarker(card, 12) {
				return true
			}
		}
	}
	// Shorts reel sequence ad items.
	if item, ok := m["item"].(map[string]any); ok {
		if containsNestedAdMarker(item, 8) {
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
		// Never strip auxiliaryUi.messageRenderers.* (signed by responseContext.mainAppWebResponseContext.trackingParam;
		// stripping triggers client-side integrity error 282054944). Only strip an active
		// playabilityStatus.errorScreen enforcement modal when status != "OK".
		if ps, ok := x["playabilityStatus"].(map[string]any); ok {
			if st, _ := ps["status"].(string); st != "" && st != "OK" {
				if es, hasES := ps["errorScreen"]; hasES && containsEnforcementModel(es) {
					delete(ps, "errorScreen")
					removed++
				}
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
					// Handle itemSectionRenderer & richGridRowRenderer: prune inner contents first; if the
					// container became empty SOLELY because all its items were ads, drop the empty wrapper too.
					if m, isMap := elem.(map[string]any); isMap {
						handledContainer := false
						for _, containerKey := range []string{"itemSectionRenderer", "richGridRowRenderer"} {
							if ctr, hasCtr := m[containerKey].(map[string]any); hasCtr {
								if origContents, hasC := ctr["contents"].([]any); hasC && len(origContents) > 0 {
									subRemoved := pruneYouTubeValue(m)
									removed += subRemoved
									handledContainer = true
									if afterContents, ok := ctr["contents"].([]any); ok && len(afterContents) == 0 && subRemoved > 0 {
										// Drop empty ad-only section/row cleanly.
									} else {
										filtered = append(filtered, elem)
									}
									break
								}
							}
						}
						if handledContainer {
							continue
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

// youtubeCosmeticCSS hides ONLY YouTube-specific ad/promo custom elements and their immediate
// ad-only grid/lockup containers. Generic bait selectors (.adsbox, .ad-banner, .adsbygoogle)
// AND YouTube's live kevlar_base DOM bait targets (#player-ads, #masthead-ad,
// ytd-enforcement-message-view-model) are intentionally NEVER hidden via CSS so both yHN
// (_.Sk7) and xUv anti-adblock checks pass 100% undetectable.
const youtubeCosmeticCSS = `ytd-ad-slot-renderer,ad-slot-renderer,ytw-ad-slot-renderer,ytm-ad-slot-renderer,ytd-in-feed-ad-layout-renderer,ytm-in-feed-ad-layout-renderer,ytd-banner-promo-renderer,ytd-statement-banner-renderer,ytd-promoted-sparkles-web-renderer,ytm-promoted-sparkles-web-renderer,ytd-promoted-video-renderer,ytm-promoted-video-renderer,ytd-compact-promoted-video-renderer,ytd-compact-promoted-item-renderer,ytd-grid-promoted-video-renderer,ytd-brand-video-singleton-renderer,ytd-brand-video-shelf-renderer,ytd-video-display-full-buttoned-renderer,ytd-display-ad-renderer,ytd-companion-slot-renderer,ytd-action-companion-ad-renderer,ytd-player-legacy-desktop-watch-ads-renderer,ytd-engagement-panel-section-list-renderer[target-id="engagement-panel-ads"],ytd-rich-item-renderer:has(ytd-ad-slot-renderer),ytd-rich-item-renderer:has(ytw-ad-slot-renderer),ytd-rich-item-renderer:has(ytd-in-feed-ad-layout-renderer),ytd-rich-item-renderer:has(ad-slot-renderer),ytd-rich-item-renderer:has(feed-ad-metadata-view-model),ytd-rich-item-renderer:has(ytw-feed-ad-metadata-view-model),ytd-rich-item-renderer:has(ad-details-line-view-model),ytd-rich-item-renderer:has(ad-display-cta-view-model),ytd-rich-item-renderer:has(ad-avatar-lockup-view-model),ytd-rich-item-renderer:has(ad-badge-view-model),ytd-rich-item-renderer:has(.yt-badge-shape--ad),ytd-rich-section-renderer:has(> #content > ytd-ad-slot-renderer),ytd-rich-section-renderer:has(> #content > ytd-statement-banner-renderer),ytd-rich-section-renderer:has(> #content > ytd-brand-video-shelf-renderer),ytd-rich-section-renderer:has(> #content > ytd-brand-video-singleton-renderer),yt-lockup-view-model:has(ad-badge-view-model),yt-lockup-view-model:has(feed-ad-metadata-view-model),yt-lockup-view-model:has(ytw-feed-ad-metadata-view-model),yt-lockup-view-model:has(ad-details-line-view-model),yt-lockup-view-model:has(ad-display-cta-view-model),yt-lockup-view-model:has(ad-avatar-lockup-view-model),yt-lockup-view-model:has(.yt-badge-shape--ad),ytm-rich-item-renderer:has(ad-slot-renderer),ytm-rich-item-renderer:has(ytm-ad-slot-renderer),ytm-rich-item-renderer:has(feed-ad-metadata-view-model),ytm-rich-item-renderer:has(ad-details-line-view-model),ytm-rich-item-renderer:has(.yt-badge-shape--ad),ytm-item-section-renderer:has(> lazy-list > ad-slot-renderer),.ytp-ad-overlay-container,.ytp-ad-text-overlay,.ytp-ad-image-overlay,ytmusic-mealbar-promo-renderer,ytd-mealbar-promo-renderer{display:none!important}`

// youtubePassiveShieldJS is a minimal, zero-monkey-patch safety net injected with YouTube's
// genuine CSP nonce. It NEVER overrides fetch, XMLHttpRequest, JSON.parse, Promise, Map, Array,
// or Object.defineProperty so all native-code integrity checks pass 100%. It solely:
//  1. Sets window.google_ad_status = 1 before player init,
//  2. Cleanly skips SSAP stitched ads via player.seekTo(duration) and guards legacy .ad-showing
//     fast-skips (readyState >= 2, duration <= 180s, and non-SABR/USDAI) so main videos are never seeked to EOF,
//  3. Auto-recovers from YouTube's anti-adblock UNPLAYABLE (answer/3037019) error screen or
//     prolonged 0.00 s / 0x0 SABR stall via loadVideoById (which hits AegisWarp's transparent
//     Innertube fallback proxy) and restores Mix/Playlist state when &list= is present,
//  4. Dismisses any ytd-enforcement-message-view-model overlay and resumes playback.
const youtubePassiveShieldJS = `(function(){try{window.google_ad_status=1;var wasMuted=null,scheduled=false,retries={},lastRetryAt=0,stallSince=0,stallVid='';function parseStart(resp){try{var sc=resp&&resp.playerConfig&&resp.playerConfig.playbackStartConfig&&resp.playerConfig.playbackStartConfig.startSeconds;if(sc)return Number(sc)||0;var t=new URLSearchParams(location.search).get('t');if(t)return parseInt(t,10)||0;}catch(e){}return 0;}function is3037019(resp){try{if(!resp||!resp.playabilityStatus||resp.playabilityStatus.status!=='UNPLAYABLE')return false;var es=resp.playabilityStatus.errorScreen;if(!es||(es.playerErrorMessageRenderer&&es.playerErrorMessageRenderer.playerCaptchaViewModel))return false;return JSON.stringify(es).indexOf('support.google.com/youtube/answer/3037019')>=0;}catch(e){return false;}}function triggerReload(p,vid,startSec){if(!vid||!p||typeof p.loadVideoById!=='function')return;var now=Date.now();var c=retries[vid]||0;if(c>=3||now-lastRetryAt<1500)return;retries[vid]=c+1;lastRetryAt=now;stallSince=0;try{p.loadVideoById(vid,startSec||0);}catch(e){}}function sweep(){scheduled=false;var p=document.getElementById('movie_player');if(p){var resp=null,stats=null,prog=null,buf=false;try{resp=typeof p.getPlayerResponse==='function'?p.getPlayerResponse():null;}catch(e){}try{stats=typeof p.getStatsForNerds==='function'?p.getStatsForNerds():null;}catch(e){}try{prog=typeof p.getProgressState==='function'?p.getProgressState():null;}catch(e){}try{buf=!!(typeof p.getPlayerStateObject==='function'&&p.getPlayerStateObject()&&p.getPlayerStateObject().isBuffering);}catch(e){}var dbg=(stats&&stats.debug_info)?String(stats.debug_info):'';var isWatch=location.href.indexOf('/watch?')>=0||location.href.indexOf('/embed/')>=0;var vid=(resp&&resp.videoDetails&&resp.videoDetails.videoId)||new URLSearchParams(location.search).get('v')||'';var startSec=parseStart(resp);if(isWatch&&is3037019(resp)){triggerReload(p,vid,startSec);}else if(isWatch&&dbg.indexOf('SSAP, AD')===0&&prog&&prog.duration>0&&typeof p.seekTo==='function'){try{p.seekTo(prog.duration);}catch(e){}}else if(isWatch&&buf&&stats&&stats.buffer_health_seconds==='0.00 s'&&stats.resolution==='0x0'&&vid){if(stallVid!==vid){stallVid=vid;stallSince=Date.now();}else if(stallSince>0&&Date.now()-stallSince>=3200){triggerReload(p,vid,startSec);}}else{stallSince=0;}if(isWatch&&prog&&prog.current-startSec>0.1&&prog.current-startSec<5&&location.href.indexOf('&list=')>=0&&typeof p.getPlaylistId==='function'&&p.getPlaylistId()===null){try{var pm=document.querySelector('yt-playlist-manager');var pd=pm&&typeof pm.getPlaylistData==='function'?pm.getPlaylistData():null;if(pd){if(typeof pm.setPlaylistData==='function')pm.setPlaylistData(pd);if(typeof pm.setPlayerPlaybackControlData==='function')pm.setPlayerPlaybackControlData({playlistPanelRenderer:pd});}}catch(e){}}var showing=p.classList.contains('ad-showing')||p.classList.contains('ad-interrupting');var v=p.querySelector('video');if(showing&&v){if(wasMuted===null)wasMuted=v.muted;v.muted=true;var isSABR=dbg.indexOf('SABR')>=0||dbg.indexOf('USDAI')>=0;if(!isSABR&&v.readyState>=2&&isFinite(v.duration)&&v.duration>0&&v.duration<=180&&v.currentTime<v.duration-0.1){try{v.currentTime=v.duration;}catch(e){}}var btns=p.querySelectorAll('.ytp-skip-ad-button,.ytp-ad-skip-button,.ytp-ad-skip-button-modern,.ytp-ad-skip-button-text');for(var i=0;i<btns.length;i++){try{btns[i].click();}catch(e){}}}else if(!showing&&wasMuted!==null&&v){v.muted=wasMuted;wasMuted=null;}}var enf=document.querySelector('ytd-enforcement-message-view-model');if(enf){var dlg=enf.closest('tp-yt-paper-dialog');if(dlg)dlg.remove();else enf.remove();var bds=document.querySelectorAll('tp-yt-iron-overlay-backdrop');for(var j=0;j<bds.length;j++){bds[j].remove();}if(p&&typeof p.playVideo==='function'){try{p.playVideo();}catch(e){}}}}function scheduleSweep(){if(scheduled)return;scheduled=true;if(typeof requestAnimationFrame==='function'){requestAnimationFrame(sweep);}else{setTimeout(sweep,16);}}var mo=new MutationObserver(scheduleSweep);if(document.documentElement){mo.observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:['class']});}setInterval(function(){if(stallSince>0)scheduleSweep();},1000);document.addEventListener('DOMContentLoaded',sweep,{once:true});}catch(e){}})();`

// FilterYouTubeHTML strips ad payloads from inline ytInitialPlayerResponse and ytInitialData
// blobs inside YouTube HTML pages and injects the CSP-nonce-aligned cosmetic + passive SSAP shield.
func FilterYouTubeHTML(html []byte, cspHeader string) ([]byte, int, bool) {
	if len(html) == 0 {
		return html, 0, false
	}

	out := html
	totalRemoved := 0
	modified := false

	// 1. Prune inline ytInitialPlayerResponse and ytInitialData JSON objects (or JS-escaped strings on m.youtube.com).
	markers := [][]byte{
		[]byte("var ytInitialPlayerResponse"),
		[]byte(`window["ytInitialPlayerResponse"]`),
		[]byte(`window['ytInitialPlayerResponse']`),
		[]byte("var ytInitialData"),
		[]byte(`window["ytInitialData"]`),
		[]byte(`window['ytInitialData']`),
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
	searchFrom := 0
	for searchFrom < len(html) {
		rel := bytes.Index(html[searchFrom:], marker)
		if rel < 0 {
			return html, 0, false
		}
		idx := searchFrom + rel
		p := idx + len(marker)
		for p < len(html) && (html[p] == ' ' || html[p] == '\t') {
			p++
		}
		if p >= len(html) || html[p] != '=' {
			searchFrom = idx + len(marker)
			continue
		}
		p++
		for p < len(html) && (html[p] == ' ' || html[p] == '\t') {
			p++
		}
		if p >= len(html) {
			return html, 0, false
		}

		// Case 1: direct JSON object literal (`var ytInitialData = {...};`)
		if html[p] == '{' {
			jsonEnd := findBalancedJSONEnd(html, p)
			if jsonEnd <= p {
				searchFrom = p + 1
				continue
			}
			pruned, removed, changed := PruneYouTubeJSON(html[p:jsonEnd])
			if !changed {
				return html, 0, false
			}
			// Escape any `</` inside inline <script> JSON so a video title can never break script framing.
			safePruned := bytes.ReplaceAll(pruned, []byte("</"), []byte(`<\/`))
			out := make([]byte, 0, len(html)-(jsonEnd-p)+len(safePruned))
			out = append(out, html[:p]...)
			out = append(out, safePruned...)
			out = append(out, html[jsonEnd:]...)
			return out, removed, true
		}

		// Case 2: single-quoted JS-escaped JSON string (`var ytInitialData = '\x7b\x22...';` on m.youtube.com)
		if html[p] == '\'' {
			strEnd := findSingleQuotedJSEnd(html, p)
			if strEnd <= p+1 {
				searchFrom = p + 1
				continue
			}
			decoded, ok := decodeJSSingleQuotedString(html[p+1 : strEnd-1])
			if !ok {
				searchFrom = strEnd
				continue
			}
			pruned, removed, changed := PruneYouTubeJSON(decoded)
			if !changed {
				return html, 0, false
			}
			encoded := encodeJSSingleQuotedString(pruned)
			out := make([]byte, 0, len(html)-(strEnd-p)+len(encoded))
			out = append(out, html[:p]...)
			out = append(out, encoded...)
			out = append(out, html[strEnd:]...)
			return out, removed, true
		}

		searchFrom = p + 1
	}
	return html, 0, false
}

func findSingleQuotedJSEnd(b []byte, start int) int {
	if start < 0 || start >= len(b) || b[start] != '\'' {
		return -1
	}
	escaped := false
	for i := start + 1; i < len(b); i++ {
		c := b[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '\'' {
			return i + 1
		}
	}
	return -1
}

func decodeJSSingleQuotedString(raw []byte) ([]byte, bool) {
	var out bytes.Buffer
	out.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '\\' {
			out.WriteByte(c)
			continue
		}
		if i+1 >= len(raw) {
			return nil, false
		}
		i++
		switch raw[i] {
		case 'x':
			if i+2 >= len(raw) {
				return nil, false
			}
			v, err := strconv.ParseUint(string(raw[i+1:i+3]), 16, 8)
			if err != nil {
				return nil, false
			}
			out.WriteRune(rune(v))
			i += 2
		case 'u':
			if i+4 >= len(raw) {
				return nil, false
			}
			v, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
			if err != nil {
				return nil, false
			}
			out.WriteRune(rune(v))
			i += 4
		case '\'':
			out.WriteByte('\'')
		case '"':
			out.WriteByte('"')
		case '\\':
			out.WriteByte('\\')
		case '/':
			out.WriteByte('/')
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 't':
			out.WriteByte('\t')
		case 'b':
			out.WriteByte('\b')
		case 'f':
			out.WriteByte('\f')
		default:
			out.WriteByte(raw[i])
		}
	}
	return out.Bytes(), true
}

func encodeJSSingleQuotedString(plain []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(plain) + 16)
	out.WriteByte('\'')
	for len(plain) > 0 {
		r, sz := utf8.DecodeRune(plain)
		plain = plain[sz:]
		switch r {
		case '\\':
			out.WriteString(`\\`)
		case '\'':
			out.WriteString(`\'`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '<':
			out.WriteString(`\x3c`)
		case '>':
			out.WriteString(`\x3e`)
		case '\u2028':
			out.WriteString(`\u2028`)
		case '\u2029':
			out.WriteString(`\u2029`)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('\'')
	return out.Bytes()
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

// extractCSPNonce locates YouTube's per-request CSP nonce from inline script/style tags or CSP header.
func extractCSPNonce(html []byte, cspHeader string) string {
	for _, prefix := range [][]byte{[]byte(`<script nonce="`), []byte(`<style nonce="`)} {
		if idx := bytes.Index(html, prefix); idx >= 0 {
			rest := html[idx+len(prefix):]
			if end := bytes.IndexByte(rest, '"'); end > 0 && end <= 128 {
				cand := string(rest[:end])
				if isSafeNonceValue(cand) {
					return cand
				}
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

// YouTubePlayerFallbackCount is the number of Innertube player fallback request variants
// tried transparently when YouTube returns an anti-adblock UNPLAYABLE (answer/3037019) screen.
const YouTubePlayerFallbackCount = 3

// YouTubePlayerFallbackName returns a short diagnostic label for a fallback strategy (1..3).
func YouTubePlayerFallbackName(strategy int) string {
	switch strategy {
	case 1:
		return "channel"
	case 2:
		return "oaeb"
	case 3:
		return "eafg"
	default:
		return "default"
	}
}

var (
	ytUnplayableToken   = []byte(`"UNPLAYABLE"`)
	ytAnswer3037019     = []byte(`support.google.com/youtube/answer/3037019`)
	ytCaptchaViewModel  = []byte(`playerCaptchaViewModel`)
)

// ContainsYouTubeAntiAdblockUnplayableHTML reports whether a YouTube /watch HTML document
// embeds an anti-adblock UNPLAYABLE (answer/3037019) error screen without a CAPTCHA challenge.
func ContainsYouTubeAntiAdblockUnplayableHTML(html []byte) bool {
	return bytes.Contains(html, ytUnplayableToken) &&
		bytes.Contains(html, ytAnswer3037019) &&
		!bytes.Contains(html, ytCaptchaViewModel)
}

// IsYouTubeAntiAdblockUnplayable reports whether raw is a YouTube Innertube player/get_watch
// JSON response carrying YouTube's server-side anti-adblock UNPLAYABLE error screen
// ("An error occurred. Please try again later." linking to support.google.com/youtube/answer/3037019)
// without a CAPTCHA challenge (playerCaptchaViewModel).
func IsYouTubeAntiAdblockUnplayable(raw []byte) bool {
	body := bytes.TrimSpace(raw)
	if len(body) == 0 {
		return false
	}
	if bytes.HasPrefix(body, []byte(")]}'\n")) {
		body = bytes.TrimSpace(body[5:])
	} else if bytes.HasPrefix(body, []byte(")]}'\r\n")) {
		body = bytes.TrimSpace(body[6:])
	}
	if len(body) == 0 || (body[0] != '{' && body[0] != '[') {
		return false
	}
	// Fast pre-scan so healthy responses incur zero JSON decode overhead.
	if !bytes.Contains(body, ytUnplayableToken) || !bytes.Contains(body, ytAnswer3037019) {
		return false
	}
	if bytes.Contains(body, ytCaptchaViewModel) {
		return false
	}

	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	return hasAntiAdblockUnplayableStatus(parsed)
}

func hasAntiAdblockUnplayableStatus(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if ps, ok := x["playabilityStatus"].(map[string]any); ok {
			if status, _ := ps["status"].(string); status == "UNPLAYABLE" {
				if es, hasES := ps["errorScreen"]; hasES && !containsKeyRecursive(es, "playerCaptchaViewModel") && containsStringRecursive(es, "support.google.com/youtube/answer/3037019") {
					return true
				}
			}
		}
		if pr, ok := x["playerResponse"]; ok {
			if hasAntiAdblockUnplayableStatus(pr) {
				return true
			}
		}
	case []any:
		for _, elem := range x {
			if hasAntiAdblockUnplayableStatus(elem) {
				return true
			}
		}
	}
	return false
}

func containsKeyRecursive(v any, key string) bool {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x[key]; ok {
			return true
		}
		for _, child := range x {
			if containsKeyRecursive(child, key) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if containsKeyRecursive(child, key) {
				return true
			}
		}
	}
	return false
}

func containsStringRecursive(v any, substr string) bool {
	switch x := v.(type) {
	case string:
		return strings.Contains(x, substr)
	case map[string]any:
		for _, child := range x {
			if containsStringRecursive(child, substr) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if containsStringRecursive(child, substr) {
				return true
			}
		}
	}
	return false
}

// ExtractYouTubePlayerVideoID extracts the requested videoId from a buffered JSON POST body
// sent to /youtubei/v1/player or /youtubei/v1/get_watch.
func ExtractYouTubePlayerVideoID(reqBody []byte) string {
	trimmed := bytes.TrimSpace(reqBody)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return ""
	}
	if vid, ok := root["videoId"].(string); ok && vid != "" {
		return vid
	}
	if pr, ok := root["playerRequest"].(map[string]any); ok {
		if vid, ok := pr["videoId"].(string); ok && vid != "" {
			return vid
		}
	}
	return ""
}

// BuildYouTubePlayerFallbackBody clones a buffered /youtubei/v1/player or /youtubei/v1/get_watch
// JSON POST body and applies the requested anti-adblock recovery strategy (1=channel, 2=oaeb,
// 3=eafg), preserving all existing auth/session/PO-token fields intact.
func BuildYouTubePlayerFallbackBody(reqBody []byte, strategy int) ([]byte, bool) {
	if strategy < 1 || strategy > YouTubePlayerFallbackCount {
		return nil, false
	}
	trimmed := bytes.TrimSpace(reqBody)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil || root == nil {
		return nil, false
	}

	// /youtubei/v1/get_watch wraps player fields inside "playerRequest", while
	// /youtubei/v1/player puts them at the top level.
	target := root
	if pr, ok := root["playerRequest"].(map[string]any); ok {
		target = pr
	}

	changed := false
	switch strategy {
	case 1:
		if ctxMap, ok := root["context"].(map[string]any); ok {
			if clientMap, ok := ctxMap["client"].(map[string]any); ok {
				name, _ := clientMap["clientName"].(string)
				if name == "" || name == "WEB" || name == "WEB_EMBEDDED_PLAYER" {
					clientMap["clientScreen"] = "CHANNEL"
					changed = true
				}
			}
		}
	case 2:
		target["params"] = "oAEBogYBLg"
		changed = true
	case 3:
		target["params"] = "eAFgAQ"
		changed = true
	}
	if !changed {
		return nil, false
	}

	// Tag referer with #reloadxhr if playbackContext.contentPlaybackContext.referer is present.
	if pbCtx, ok := target["playbackContext"].(map[string]any); ok {
		if cpc, ok := pbCtx["contentPlaybackContext"].(map[string]any); ok {
			if ref, ok := cpc["referer"].(string); ok && ref != "" && !strings.HasSuffix(ref, "#reloadxhr") {
				cpc["referer"] = ref + "#reloadxhr"
			}
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), true
}
