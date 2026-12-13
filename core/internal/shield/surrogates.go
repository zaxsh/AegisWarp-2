package shield

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
)

// surrogateHosts is the curated set of ad-script / anti-adblock canary domains routed to
// VirtualSurrogateIP (10.64.0.3) when Content Shield Stealth Surrogates are active.
// Zero upstream network requests are ever made for these hosts; local 200 OK stubs satisfy
// anti-adblock checks while blocking 100% of actual ad loads and fetch() probes.
var surrogateHosts = map[string]struct{}{
	"static.doubleclick.net":         {},
	"googleads.g.doubleclick.net":    {},
	"imasdk.googleapis.com":          {},
	"securepubads.g.doubleclick.net": {},
	"www.googletagservices.com":      {},
	"pagead2.googlesyndication.com":  {},
}

// IsSurrogateHost reports whether host is handled by the local Stealth Surrogate Responder.
func IsSurrogateHost(host string) bool {
	_, ok := surrogateHosts[dns.NormalizeDomain(host)]
	return ok
}

// knownBrowserDoHHosts lists pure DoH API endpoints used by browsers (Chrome/Edge/Firefox)
// to bypass system DNS (10.64.0.2) and NetShield. AegisWarp's own upstream DoH sockets bind
// directly to the physical NIC via IP_UNICAST_IF and never enter the TUN.
var knownBrowserDoHHosts = map[string]struct{}{
	"dns.google":                   {},
	"dns.google.com":               {},
	"dns64.dns.google":             {},
	"chrome.cloudflare-dns.com":    {},
	"mozilla.cloudflare-dns.com":   {},
	"doh.opendns.com":              {},
	"doh.familyshield.opendns.com": {},
	"doh.umbrella.com":             {},
	"dns.quad9.net":                {},
	"dns9.quad9.net":               {},
	"dns10.quad9.net":              {},
	"dns11.quad9.net":              {},
	"doh.cleanbrowsing.org":        {},
	"dns.nextdns.io":               {},
	"dns.adguard-dns.com":          {},
	"dns.adguard.com":              {},
	"doh.dns.sb":                   {},
	"dns.controld.com":             {},
}

var knownBrowserDoHIPs = map[netip.Addr]struct{}{
	netip.MustParseAddr("1.1.1.1"):         {},
	netip.MustParseAddr("1.0.0.1"):         {},
	netip.MustParseAddr("8.8.8.8"):         {},
	netip.MustParseAddr("8.8.4.4"):         {},
	netip.MustParseAddr("9.9.9.9"):         {},
	netip.MustParseAddr("149.112.112.112"): {},
	netip.MustParseAddr("208.67.220.123"):  {},
	netip.MustParseAddr("208.67.222.222"):  {},
	netip.MustParseAddr("208.67.220.220"):  {},
	netip.MustParseAddr("208.67.222.123"):  {},
}

// IsKnownBrowserDoHHost reports whether host is a dedicated browser DoH bypass API hostname.
func IsKnownBrowserDoHHost(host string) bool {
	_, ok := knownBrowserDoHHosts[dns.NormalizeDomain(host)]
	return ok
}

// IsKnownBrowserDoHIP reports whether ip is a well-known public DNS resolver IP used by
// browsers for IP-literal DoH/DoT/DoQ bypass.
func IsKnownBrowserDoHIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	_, ok := knownBrowserDoHIPs[ip.Unmap()]
	return ok
}

// Surrogate JS payloads modeled on battle-tested uBlock Origin / AdGuard redirect resources
// to keep anti-adblock checks blind while executing zero tracking or ad rendering.
const (
	surrogateAdStatusJS = "window.google_ad_status = 1;\n"

	surrogateNoopJS = "/* */\n"

	surrogateAdsByGoogleJS = `(function(){
  var q = window.adsbygoogle;
  if (q && q.loaded) { return; }
  var process = function(item) {
    try {
      var slots = document.querySelectorAll('ins.adsbygoogle:not([data-adsbygoogle-status])');
      for (var i = 0; i < slots.length; i++) {
        slots[i].setAttribute('data-adsbygoogle-status', 'done');
        slots[i].setAttribute('data-ad-status', 'unfilled');
      }
    } catch (e) {}
  };
  var arr = Array.isArray(q) ? q : [];
  var proxy = {
    loaded: true,
    length: arr.length,
    push: function(item) { process(item); this.length++; return this.length; }
  };
  for (var i = 0; i < arr.length; i++) { process(arr[i]); }
  window.adsbygoogle = proxy;
})();
`

	surrogateGPTJS = `(function(){
  var noop = function(){ return this; };
  var emptyArr = function(){ return []; };
  var emptyStr = function(){ return ''; };
  var makeSlot = function(adUnitPath, size, optDiv) {
    var slot = {
      addService: noop, clearCategoryExclusions: noop, clearTargeting: noop,
      defineSizeMapping: noop, get: function(){ return null; }, getAdUnitPath: function(){ return adUnitPath || ''; },
      getAttributeKeys: emptyArr, getCategoryExclusions: emptyArr, getDomId: function(){ return optDiv || ''; },
      getResponseInformation: function(){ return null; }, getSlotElementId: function(){ return optDiv || ''; },
      getTargeting: emptyArr, getTargetingKeys: emptyArr, set: noop, setCategoryExclusion: noop,
      setClickUrl: noop, setCollapseEmptyDiv: noop, setForceSafeFrame: noop, setSafeFrameConfig: noop,
      setTargeting: noop, updateTargetingFromMap: noop
    };
    return slot;
  };
  var pubadsService = {
    addEventListener: noop, clear: noop, clearCategoryExclusions: noop, clearNoRefreshState: noop,
    clearTagForChildDirectedTreatment: noop, clearTargeting: noop, collapseEmptyDivs: noop,
    defineOutOfPagePassback: makeSlot, definePassback: makeSlot, disableInitialLoad: noop,
    display: noop, enableAsyncRendering: noop, enableLazyLoad: noop, enableSingleRequest: noop,
    enableSyncRendering: noop, enableVideoAds: noop, get: function(){ return null; },
    getAttributeKeys: emptyArr, getCorrelator: emptyStr, getName: function(){ return 'publisher_ads'; },
    getSlots: emptyArr, getTargeting: emptyArr, getTargetingKeys: emptyArr, isInitialLoadDisabled: function(){ return false; },
    refresh: noop, removeEventListener: noop, set: noop, setCategoryExclusion: noop, setCentering: noop,
    setCookieOptions: noop, setForceSafeFrame: noop, setLocation: noop, setPrivacySettings: noop,
    setPublisherProvidedId: noop, setRequestNonPersonalizedAds: noop, setSafeFrameConfig: noop,
    setTagForChildDirectedTreatment: noop, setTagForUnderAgeOfConsent: noop, setTargeting: noop,
    setVideoContent: noop, updateCorrelator: noop
  };
  var gt = window.googletag = window.googletag || {};
  var prevCmd = Array.isArray(gt.cmd) ? gt.cmd.slice() : [];
  gt.apiReady = true;
  gt.pubadsReady = true;
  gt.cmd = { push: function(fn){ if (typeof fn === 'function') { try { fn(); } catch(e) {} } return 1; } };
  gt.companionAds = function(){ return { addEventListener: noop, enableSyncLoading: noop, setRefreshUnfilledSlots: noop }; };
  gt.content = function(){ return { addEventListener: noop, setContent: noop }; };
  gt.defineOutOfPageSlot = makeSlot;
  gt.defineSlot = makeSlot;
  gt.destroySlots = function(){ return true; };
  gt.disablePublisherConsole = noop;
  gt.display = noop;
  gt.enableServices = noop;
  gt.getVersion = function(){ return '2026010101'; };
  gt.openConsole = noop;
  gt.pubads = function(){ return pubadsService; };
  gt.setAdIframeTitle = noop;
  gt.sizeMapping = function(){ return { addSize: noop, build: function(){ return []; } }; };
  for (var i = 0; i < prevCmd.length; i++) { gt.cmd.push(prevCmd[i]); }
})();
`

	surrogateIMA3JS = `(function(){
  window.google = window.google || {};
  if (window.google.ima && window.google.ima.__aegisSurrogate) { return; }
  var noop = function(){};
  var AdEvent = { Type: {
    AD_BREAK_READY: 'adBreakReady', AD_BUFFERING: 'adBuffering', AD_METADATA: 'adMetadata',
    AD_PROGRESS: 'adProgress', ALL_ADS_COMPLETED: 'allAdsCompleted', CLICK: 'click',
    COMPLETE: 'complete', CONTENT_PAUSE_REQUESTED: 'contentPauseRequested',
    CONTENT_RESUME_REQUESTED: 'contentResumeRequested', FIRST_QUARTILE: 'firstQuartile',
    IMPRESSION: 'impression', LOADED: 'loaded', LOG: 'log', MIDPOINT: 'midpoint',
    PAUSED: 'paused', RESUMED: 'resumed', SKIPPABLE_STATE_CHANGED: 'skippableStateChanged',
    SKIPPED: 'skipped', STARTED: 'started', THIRD_QUARTILE: 'thirdQuartile',
    USER_CLOSE: 'userClose', VOLUME_CHANGED: 'volumeChanged', VOLUME_MUTED: 'volumeMuted'
  }};
  var AdErrorEvent = { Type: { AD_ERROR: 'adError' } };
  var AdsManagerLoadedEvent = { Type: { ADS_MANAGER_LOADED: 'adsManagerLoaded' } };
  var ViewMode = { FULLSCREEN: 'fullscreen', NORMAL: 'normal' };
  function EventTarget(){ this._l = {}; }
  EventTarget.prototype.addEventListener = function(t, fn){ (this._l[t] = this._l[t] || []).push(fn); };
  EventTarget.prototype.removeEventListener = function(t, fn){
    var a = this._l[t]; if (!a) return;
    this._l[t] = a.filter(function(f){ return f !== fn; });
  };
  EventTarget.prototype._emit = function(t, ev){
    var a = this._l[t] || [];
    for (var i = 0; i < a.length; i++) { try { a[i](ev); } catch(e) {} }
  };
  function AdsManager(){ EventTarget.call(this); }
  AdsManager.prototype = Object.create(EventTarget.prototype);
  AdsManager.prototype.init = noop;
  AdsManager.prototype.resize = noop;
  AdsManager.prototype.pause = noop;
  AdsManager.prototype.resume = noop;
  AdsManager.prototype.stop = noop;
  AdsManager.prototype.skip = noop;
  AdsManager.prototype.destroy = noop;
  AdsManager.prototype.setVolume = noop;
  AdsManager.prototype.getVolume = function(){ return 0; };
  AdsManager.prototype.getRemainingTime = function(){ return 0; };
  AdsManager.prototype.getCuePoints = function(){ return []; };
  AdsManager.prototype.isCustomClickTrackingUsed = function(){ return false; };
  AdsManager.prototype.start = function(){
    var self = this;
    setTimeout(function(){
      self._emit(AdEvent.Type.CONTENT_RESUME_REQUESTED, { type: AdEvent.Type.CONTENT_RESUME_REQUESTED, getAd: function(){ return null; } });
      self._emit(AdEvent.Type.ALL_ADS_COMPLETED, { type: AdEvent.Type.ALL_ADS_COMPLETED, getAd: function(){ return null; } });
    }, 0);
  };
  function AdsLoader(){ EventTarget.call(this); }
  AdsLoader.prototype = Object.create(EventTarget.prototype);
  AdsLoader.prototype.contentComplete = noop;
  AdsLoader.prototype.destroy = noop;
  AdsLoader.prototype.getSettings = function(){ return window.google.ima.settings; };
  AdsLoader.prototype.requestAds = function(){
    var self = this;
    setTimeout(function(){
      var mgr = new AdsManager();
      self._emit(AdsManagerLoadedEvent.Type.ADS_MANAGER_LOADED, {
        type: AdsManagerLoadedEvent.Type.ADS_MANAGER_LOADED,
        getAdsManager: function(){ return mgr; },
        getUserRequestContext: function(){ return null; }
      });
    }, 0);
  };
  function AdDisplayContainer(){ this.initialize = noop; this.destroy = noop; }
  function AdsRequest(){ this.setAdWillAutoPlay = noop; this.setAdWillPlayMuted = noop; this.setContinuousPlayback = noop; }
  function AdsRenderingSettings(){}
  function ImaSdkSettings(){
    this.setAutoPlayAdBreaks = noop; this.setCompanionBackfill = noop; this.setCookiesEnabled = noop;
    this.setDisableCustomPlaybackForIOS10Plus = noop; this.setLocale = noop; this.setNumRedirects = noop;
    this.setPlayerType = noop; this.setPlayerVersion = noop; this.setPpid = noop; this.setVpaidMode = noop;
    this.getLocale = function(){ return 'en'; };
  }
  ImaSdkSettings.VpaidMode = { DISABLED: 0, ENABLED: 1, INSECURE: 2 };
  window.google.ima = {
    __aegisSurrogate: true,
    VERSION: '3.620.0',
    AdDisplayContainer: AdDisplayContainer,
    AdErrorEvent: AdErrorEvent,
    AdEvent: AdEvent,
    AdsLoader: AdsLoader,
    AdsManagerLoadedEvent: AdsManagerLoadedEvent,
    AdsRenderingSettings: AdsRenderingSettings,
    AdsRequest: AdsRequest,
    ImaSdkSettings: ImaSdkSettings,
    ViewMode: ViewMode,
    settings: new ImaSdkSettings()
  };
})();
`
)

// ServeSurrogateHTTP inspects host, path, Sec-Fetch-Dest, and Referer/Origin to decide whether
// to respond with an undetectable 200 OK / 204 surrogate stub (returning true) or abort the
// stream so generic fetch()/banner ad probes observe a clean network block (returning false).
func ServeSurrogateHTTP(w http.ResponseWriter, r *http.Request, host string) bool {
	h := dns.NormalizeDomain(host)
	p := strings.ToLower(r.URL.Path)
	dest := strings.ToLower(r.Header.Get("Sec-Fetch-Dest"))
	origin := r.Header.Get("Origin")
	referer := strings.ToLower(r.Header.Get("Referer"))
	fromYouTube := strings.Contains(strings.ToLower(origin), "youtube.com") ||
		strings.Contains(referer, "youtube.com") ||
		strings.Contains(referer, "youtu.be")

	writeCORS := func() {
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Vary", "Origin")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Set("Timing-Allow-Origin", "*")
	}

	if r.Method == http.MethodOptions {
		writeCORS()
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, HEAD, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		w.WriteHeader(http.StatusNoContent)
		return true
	}

	writeJS := func(body string) bool {
		writeCORS()
		w.Header().Set("Content-Type", "application/javascript; charset=UTF-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
		return true
	}

	switch h {
	case "static.doubleclick.net":
		if strings.Contains(p, "ad_status") {
			return writeJS(surrogateAdStatusJS)
		}
		if strings.HasSuffix(p, ".js") || dest == "script" {
			return writeJS(surrogateNoopJS)
		}
		writeCORS()
		w.WriteHeader(http.StatusNoContent)
		return true

	case "imasdk.googleapis.com":
		if strings.Contains(p, "ima3") {
			return writeJS(surrogateIMA3JS)
		}
		if strings.HasSuffix(p, ".js") || dest == "script" {
			return writeJS(surrogateNoopJS)
		}
		writeCORS()
		w.WriteHeader(http.StatusNoContent)
		return true

	case "googleads.g.doubleclick.net":
		if p == "/pagead/id" || strings.HasPrefix(p, "/pagead/id") {
			writeCORS()
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(")]}'\n{\"id\":\"0\"}"))
			return true
		}
		if fromYouTube {
			if strings.HasSuffix(p, ".js") || dest == "script" {
				return writeJS(surrogateAdStatusJS)
			}
			writeCORS()
			w.WriteHeader(http.StatusNoContent)
			return true
		}
		if dest == "script" {
			return writeJS(surrogateNoopJS)
		}
		return false

	case "securepubads.g.doubleclick.net", "www.googletagservices.com":
		if dest == "script" && strings.Contains(p, "gpt") {
			return writeJS(surrogateGPTJS)
		}
		return false

	case "pagead2.googlesyndication.com":
		if dest == "script" && (strings.Contains(p, "adsbygoogle") || strings.Contains(p, "show_ads")) {
			return writeJS(surrogateAdsByGoogleJS)
		}
		return false
	}

	return false
}
