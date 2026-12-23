//go:build windows

package shield

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"github.com/andybalholm/brotli"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// UpstreamDialFunc dials a raw TCP connection via SmartRouter's chosen policy
// (Direct, DPI-Bypass, or AnycastTunnel depending on operating mode).
type UpstreamDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Engine runs the selective local HTTPS Content Shield (YouTube ad-stripping +
// undetectable anti-adblock surrogates) with Chrome-fingerprinted uTLS upstream transport
// and automatic certificate-pinning bypass for native desktop apps.
type Engine struct {
	mu           sync.RWMutex
	cfg          config.ContentShieldConfig
	netshield    *dns.NetShield
	logger       *logging.RingLogger
	ca           *CertAuthority
	useUTLS      bool
	upstreamRoot *tls.Config // Optional custom upstream TLS config (used by automated tests)

	// Auto-pinning bypass cache: (processPath|host) -> expiry when a pinned app rejects local CA.
	pinMu     sync.RWMutex
	pinBypass map[string]time.Time

	// Shared upstream HTTP/2 connection pool per host (reuses live multiplexed YouTube h2 pipes
	// across browser sockets to eliminate TCP SYN loss and cold TLS handshake latency).
	poolMu           sync.Mutex
	h2Pool           map[string]*http2.ClientConn
	h2Inflight       map[string]*h2DialFlight
	h2Trans          *http2.Transport
	utlsSessionCache utls.ClientSessionCache

	// Short-lived per-videoId Innertube fallback state for anti-adblock UNPLAYABLE (3037019)
	// and 0.00s/0x0 SABR stall reloads.
	ytRetryMu    sync.Mutex
	ytVideoRetry map[string]ytVideoRetryEntry
}

type ytVideoRetryEntry struct {
	nextStrategy int
	expiresAt    time.Time
}

type h2DialFlight struct {
	done chan struct{}
	cc   *http2.ClientConn
	err  error
}

var streamBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func NewEngine(cfg config.ContentShieldConfig, ns *dns.NetShield, logger *logging.RingLogger) *Engine {
	return &Engine{
		cfg:              cfg,
		netshield:        ns,
		logger:           logger,
		useUTLS:          true,
		pinBypass:        make(map[string]time.Time, 32),
		h2Pool:           make(map[string]*http2.ClientConn, 8),
		h2Inflight:       make(map[string]*h2DialFlight, 8),
		utlsSessionCache: utls.NewLRUClientSessionCache(64),
		ytVideoRetry:     make(map[string]ytVideoRetryEntry, 32),
		h2Trans: &http2.Transport{
			DisableCompression: true,
			AllowHTTP:          false,
			ReadIdleTimeout:    25 * time.Second,
			PingTimeout:        5 * time.Second,
		},
	}
}

// ResetPool closes all pooled upstream HTTP/2 connections (called on mode switch, disconnect, or NIC change).
func (e *Engine) ResetPool() {
	if e == nil {
		return
	}
	e.poolMu.Lock()
	for k, cc := range e.h2Pool {
		if cc != nil {
			_ = cc.Close()
		}
		delete(e.h2Pool, k)
	}
	e.poolMu.Unlock()
}

// SetCertAuthority binds a CertAuthority (either disk-persisted machine CA or in-memory test CA).
func (e *Engine) SetCertAuthority(ca *CertAuthority) {
	e.mu.Lock()
	e.ca = ca
	e.mu.Unlock()
}

// CertAuthority returns the active CA, or nil if not initialized.
func (e *Engine) CertAuthority() *CertAuthority {
	e.mu.RLock()
	ca := e.ca
	e.mu.RUnlock()
	return ca
}

// SetUpstreamTLSForTesting overrides upstream TLS validation (e.g. trusting httptest server certs)
// and disables uTLS so local loopback tests can verify HTTP/2 & HTTP/1.1 end-to-end.
func (e *Engine) SetUpstreamTLSForTesting(tlsCfg *tls.Config) {
	e.mu.Lock()
	e.upstreamRoot = tlsCfg
	e.useUTLS = (tlsCfg == nil)
	e.mu.Unlock()
}

func (e *Engine) UpdateSettings(cfg config.ContentShieldConfig) {
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
}

func (e *Engine) Settings() config.ContentShieldConfig {
	e.mu.RLock()
	cfg := e.cfg
	e.mu.RUnlock()
	return cfg
}

// EnsureCA initializes or loads the per-machine DPAPI-sealed CA and installs it into
// Windows LocalMachine\Root (+ Firefox Enterprise Roots) when Content Shield is enabled.
func (e *Engine) EnsureCA(dataDir string, serviceMode bool) error {
	e.mu.RLock()
	existing := e.ca
	e.mu.RUnlock()
	if existing != nil && existing.IsInstalledInMachineRoot() {
		return nil
	}
	ca, err := LoadOrCreateCA(dataDir, serviceMode, true)
	if ca != nil {
		e.SetCertAuthority(ca)
	}
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("shield", "Content Shield CA trust warning: %v", err)
		}
		return err
	}
	if e.logger != nil {
		e.logger.Info("shield", "Content Shield CA active and trusted in LocalMachine\\Root (thumbprint=%s)", ca.Thumbprint())
	}
	return nil
}

// IsReady reports whether Content Shield has an active CA trusted by the OS (or in-memory test CA)
// so TLS interception will NEVER trigger browser certificate warnings.
func (e *Engine) IsReady() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	ca := e.ca
	cfg := e.cfg
	e.mu.RUnlock()
	if !cfg.Enabled || ca == nil {
		return false
	}
	return ca.IsInstalledInMachineRoot()
}

// ShouldInterceptYouTube reports whether a TCP/443 flow to host from processPath should be
// routed through the YouTube Content Shield.
func (e *Engine) ShouldInterceptYouTube(host, processPath string) bool {
	if !e.IsReady() {
		return false
	}
	e.mu.RLock()
	cfg := e.cfg
	e.mu.RUnlock()
	if !cfg.YouTubeAdBlock || !IsYouTubeFilteredHost(host) {
		return false
	}
	return !e.isPinBypassed(processPath, host)
}

// ShouldHandleSurrogate reports whether a connection to host should be answered by the
// local Stealth Surrogate Responder.
func (e *Engine) ShouldHandleSurrogate(host, processPath string) bool {
	if !e.IsReady() {
		return false
	}
	e.mu.RLock()
	cfg := e.cfg
	e.mu.RUnlock()
	if !cfg.StealthSurrogates || !IsSurrogateHost(host) {
		return false
	}
	return !e.isPinBypassed(processPath, host)
}

func pinKey(processPath, host string) string {
	return strings.ToLower(strings.TrimSpace(processPath)) + "|" + dns.NormalizeDomain(host)
}

func (e *Engine) isPinBypassed(processPath, host string) bool {
	if processPath == "" {
		return false
	}
	k := pinKey(processPath, host)
	e.pinMu.RLock()
	exp, ok := e.pinBypass[k]
	e.pinMu.RUnlock()
	return ok && time.Now().Before(exp)
}

func (e *Engine) peekYouTubeRetryStrategy(videoID string) int {
	if e == nil || videoID == "" {
		return 0
	}
	now := time.Now()
	e.ytRetryMu.Lock()
	defer e.ytRetryMu.Unlock()
	ent, ok := e.ytVideoRetry[videoID]
	if !ok || !now.Before(ent.expiresAt) {
		if ok {
			delete(e.ytVideoRetry, videoID)
		}
		return 0
	}
	return ent.nextStrategy
}

func (e *Engine) recordYouTubeRetryStrategy(videoID string, nextStrategy int, ttl time.Duration) {
	if e == nil || videoID == "" {
		return
	}
	now := time.Now()
	e.ytRetryMu.Lock()
	defer e.ytRetryMu.Unlock()
	if e.ytVideoRetry == nil {
		e.ytVideoRetry = make(map[string]ytVideoRetryEntry, 32)
	}
	if len(e.ytVideoRetry) >= 128 {
		for k, v := range e.ytVideoRetry {
			if !now.Before(v.expiresAt) {
				delete(e.ytVideoRetry, k)
			}
		}
		if len(e.ytVideoRetry) >= 128 {
			clear(e.ytVideoRetry)
		}
	}
	if nextStrategy <= 0 {
		delete(e.ytVideoRetry, videoID)
		return
	}
	e.ytVideoRetry[videoID] = ytVideoRetryEntry{
		nextStrategy: nextStrategy,
		expiresAt:    now.Add(ttl),
	}
}

func (e *Engine) recordPinBypass(processPath, host string) {
	if processPath == "" || host == "" {
		return
	}
	k := pinKey(processPath, host)
	e.pinMu.Lock()
	e.pinBypass[k] = time.Now().Add(1 * time.Hour)
	e.pinMu.Unlock()
	if e.logger != nil {
		e.logger.Info("shield", "auto-bypassed TLS Content Shield for pinned app %s -> %s", processPath, host)
	}
}

func isClientCertRejection(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "bad certificate") ||
		strings.Contains(msg, "unknown certificate") ||
		strings.Contains(msg, "unknown ca") ||
		strings.Contains(msg, "certificate unknown")
}

// HandleSurrogateTCP handles a TLS (port 443) or plain HTTP (port 80) connection directed at
// VirtualSurrogateIP (10.64.0.3) or a Surrogate-managed ad host. Zero bytes leave the machine.
func (e *Engine) HandleSurrogateTCP(ctx context.Context, clientConn net.Conn, host string, isTLS bool, processPath string) {
	defer clientConn.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost := host
		if reqHost == "" {
			reqHost = stripPort(r.Host)
		}
		if ServeSurrogateHTTP(w, r, reqHost) {
			return
		}
		// Abort stream cleanly (HTTP/2 RST_STREAM or TCP close) so non-script fetch() / ad probes
		// observe a genuine network-level block!
		panic(http.ErrAbortHandler)
	})

	if !isTLS {
		serveHTTP1Conn(ctx, clientConn, handler)
		return
	}

	ca := e.CertAuthority()
	if ca == nil {
		return
	}
	tlsConn, err := e.handshakeClientTLS(ctx, clientConn, host, ca, processPath)
	if err != nil {
		return
	}
	defer tlsConn.Close()
	serveTLSHTTPConn(ctx, tlsConn, handler)
}

// HandleYouTubeTLS transparently terminates client TLS for a YouTube host, forwards requests
// upstream via Chrome-fingerprinted uTLS (honoring SmartRouter's chosen Direct/DPI/Tunnel dialers
// with automatic TLS handshake self-healing across fallback dialers), neutralizes first-party ad
// endpoints, prunes ad & anti-adblock payloads from Innertube JSON and HTML responses, and streams
// all other assets untouched.
func (e *Engine) HandleYouTubeTLS(
	ctx context.Context,
	clientConn net.Conn,
	host string,
	targetAddr string,
	processPath string,
	dialUpstreams ...UpstreamDialFunc,
) {
	e.HandleYouTubeTLSWithPolicy(ctx, clientConn, host, targetAddr, processPath, "", dialUpstreams...)
}

// HandleYouTubeTLSWithPolicy behaves like HandleYouTubeTLS while partitioning the shared upstream
// HTTP/2 connection pool by policyKey so per-domain overrides or mode changes never reuse a socket
// opened under a different egress policy.
func (e *Engine) HandleYouTubeTLSWithPolicy(
	ctx context.Context,
	clientConn net.Conn,
	host string,
	targetAddr string,
	processPath string,
	policyKey string,
	dialUpstreams ...UpstreamDialFunc,
) {
	defer clientConn.Close()

	ca := e.CertAuthority()
	if ca == nil || len(dialUpstreams) == 0 {
		return
	}
	dialers := make([]UpstreamDialFunc, 0, len(dialUpstreams))
	for _, fn := range dialUpstreams {
		if fn != nil {
			dialers = append(dialers, fn)
		}
	}
	if len(dialers) == 0 {
		return
	}

	tlsConn, err := e.handshakeClientTLS(ctx, clientConn, host, ca, processPath)
	if err != nil {
		return
	}
	defer tlsConn.Close()

	rt := e.newUpstreamRoundTripper(ctx, host, targetAddr, policyKey, dialers)
	defer rt.CloseIdleConnections()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Stealth-handle YouTube first-party ad/canary/ad-break endpoints locally.
		if handled, cat := HandleFirstPartyYouTubeAdPath(w, r); handled {
			if e.netshield != nil && cat != dns.CategoryNone {
				e.netshield.RecordBlock(cat)
			}
			return
		}

		// 2. Forward upstream preserving headers, cookies, auth, and body.
		e.proxyYouTubeRequest(w, r, host, rt)
	})

	serveTLSHTTPConn(ctx, tlsConn, handler)
}

func (e *Engine) handshakeClientTLS(
	ctx context.Context,
	clientConn net.Conn,
	host string,
	ca *CertAuthority,
	processPath string,
) (*tls.Conn, error) {
	leafCert, err := ca.MintLeafCert(host)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"h2", "http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi != nil && chi.ServerName != "" && !strings.EqualFold(chi.ServerName, host) {
				return ca.MintLeafCert(chi.ServerName)
			}
			return leafCert, nil
		},
	}
	tlsConn := tls.Server(clientConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		if isClientCertRejection(err) {
			e.recordPinBypass(processPath, host)
		}
		_ = tlsConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func (e *Engine) proxyYouTubeRequest(w http.ResponseWriter, r *http.Request, host string, rt *upstreamRoundTripper) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = "https"
	if outReq.Host == "" {
		outReq.Host = host
	}
	outReq.URL.Host = outReq.Host
	removeHopByHopHeaders(outReq.Header)

	// Decide if this request could yield filterable JSON or HTML.
	wantFilter := IsYouTubeJSONEndpoint(r.URL.Path) || isLikelyYouTubeHTMLPath(r.Method, r.URL.Path, r.Header.Get("Accept"))
	origAcceptEncoding := r.Header.Get("Accept-Encoding")
	if wantFilter {
		// Restrict filtered responses to gzip/br so we never encounter unsupported codecs like zstd,
		// while static assets/media pass through verbatim with original Accept-Encoding.
		outReq.Header.Set("Accept-Encoding", "gzip, br")
	}

	// Buffer small POST bodies (e.g. /youtubei/v1/player, /browse, /next — including HTTP/2
	// streaming POSTs where ContentLength == -1) so a stale pooled HTTP/2 connection can be
	// transparently retried on a fresh upstream socket with zero 502s, and so anti-adblock
	// UNPLAYABLE (answer/3037019) player responses can transparently recover upstream.
	const maxBufferedPostBytes = 512 * 1024
	var bufferedPostBody []byte
	if outReq.Body != nil && outReq.Method == http.MethodPost && outReq.ContentLength <= maxBufferedPostBytes {
		origBody := outReq.Body
		bodyBytes, bErr := io.ReadAll(io.LimitReader(origBody, maxBufferedPostBytes+1))
		if bErr == nil && len(bodyBytes) <= maxBufferedPostBytes {
			_ = origBody.Close()
			bufferedPostBody = bodyBytes
			outReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			outReq.ContentLength = int64(len(bodyBytes))
			outReq.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(bodyBytes)), nil
			}
		} else {
			// Large POST body (>512 KiB, e.g. upload) or partial read: preserve stream losslessly.
			outReq.Body = &multiReadCloser{
				Reader: io.MultiReader(bytes.NewReader(bodyBytes), origBody),
				Closer: origBody,
			}
		}
	}

	isPlayerPost := r.Method == http.MethodPost && IsYouTubePlayerEndpoint(r.URL.Path) && len(bufferedPostBody) > 0
	playerVideoID := ""
	activeStrategy := 0
	if isPlayerPost {
		playerVideoID = ExtractYouTubePlayerVideoID(bufferedPostBody)
		if playerVideoID != "" {
			if nextStrat := e.peekYouTubeRetryStrategy(playerVideoID); nextStrat >= 1 && nextStrat <= YouTubePlayerFallbackCount {
				if altBody, ok := BuildYouTubePlayerFallbackBody(bufferedPostBody, nextStrat); ok {
					activeStrategy = nextStrat
					outReq.Body = io.NopCloser(bytes.NewReader(altBody))
					outReq.ContentLength = int64(len(altBody))
					outReq.GetBody = func() (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader(altBody)), nil
					}
				}
			}
		}
	}

	resp, err := rt.RoundTrip(outReq)
	if err != nil {
		if e.logger != nil && r.Context().Err() == nil && !errors.Is(err, context.Canceled) {
			e.logger.Warn("shield", "upstream request failed (%s %s): %v", r.Method, r.URL.Path, err)
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Strip hop-by-hop headers and Alt-Svc (prevents Chrome from racing HTTP/3 QUIC on subsequent requests).
	copyHeaders(w.Header(), resp.Header)
	removeHopByHopHeaders(w.Header())
	w.Header().Del("Alt-Svc")

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isJSON := IsYouTubeJSONEndpoint(r.URL.Path) && strings.Contains(ct, "application/json")
	isHTML := strings.Contains(ct, "text/html")

	if resp.StatusCode != http.StatusOK || (!isJSON && !isHTML) {
		w.WriteHeader(resp.StatusCode)
		shouldFlush := strings.Contains(ct, "text/event-stream") || resp.ContentLength < 0
		streamResponseBody(w, resp.Body, shouldFlush)
		return
	}

	// Read bounded body for surgical JSON/HTML ad stripping (YouTube pages/player JSON are typically 20KB-2MB).
	const maxFilterBytes = 16 * 1024 * 1024
	rawCompressed, err := io.ReadAll(io.LimitReader(resp.Body, maxFilterBytes+1))
	if err != nil {
		// Never emit an empty/truncated 200 OK to YouTube's player; abort the stream cleanly so
		// the browser retries instead of hitting a player JSON parse / playback error.
		panic(http.ErrAbortHandler)
	}
	if len(rawCompressed) > maxFilterBytes {
		// Safety fallback for abnormally huge responses: stream untouched.
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawCompressed)
		streamResponseBody(w, resp.Body, false)
		return
	}

	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	plain, decErr := decodeBody(rawCompressed, enc)
	if decErr != nil {
		// If decoding fails for any reason, forward original bytes losslessly!
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawCompressed)
		return
	}

	// Transparent anti-adblock UNPLAYABLE (answer/3037019) recovery on /youtubei/v1/player and
	// /youtubei/v1/get_watch: retry upstream on the pooled HTTP/2 pipe with Innertube fallback
	// variants (channel -> oaeb -> eafg) before the browser ever sees the error screen!
	recoveredFromUnplayable := false
	if isJSON && isPlayerPost && IsYouTubeAntiAdblockUnplayable(plain) {
		for strat := activeStrategy + 1; strat <= YouTubePlayerFallbackCount; strat++ {
			altBody, ok := BuildYouTubePlayerFallbackBody(bufferedPostBody, strat)
			if !ok {
				continue
			}
			retryReq := r.Clone(r.Context())
			retryReq.RequestURI = ""
			retryReq.URL.Scheme = "https"
			if retryReq.Host == "" {
				retryReq.Host = host
			}
			retryReq.URL.Host = retryReq.Host
			removeHopByHopHeaders(retryReq.Header)
			retryReq.Header.Set("Accept-Encoding", "gzip, br")
			retryReq.Body = io.NopCloser(bytes.NewReader(altBody))
			retryReq.ContentLength = int64(len(altBody))
			retryReq.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(altBody)), nil
			}

			retryResp, rErr := rt.RoundTrip(retryReq)
			if rErr != nil || retryResp == nil {
				continue
			}
			if retryResp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, io.LimitReader(retryResp.Body, 64*1024))
				_ = retryResp.Body.Close()
				continue
			}
			retryRaw, readErr := io.ReadAll(io.LimitReader(retryResp.Body, maxFilterBytes+1))
			_ = retryResp.Body.Close()
			if readErr != nil || len(retryRaw) > maxFilterBytes {
				continue
			}
			retryEnc := strings.ToLower(strings.TrimSpace(retryResp.Header.Get("Content-Encoding")))
			retryPlain, rDecErr := decodeBody(retryRaw, retryEnc)
			if rDecErr != nil {
				continue
			}
			if !IsYouTubeAntiAdblockUnplayable(retryPlain) {
				// Replace response headers and payload with the recovered playable response!
				for k := range w.Header() {
					delete(w.Header(), k)
				}
				copyHeaders(w.Header(), retryResp.Header)
				removeHopByHopHeaders(w.Header())
				w.Header().Del("Alt-Svc")
				rawCompressed = retryRaw
				plain = retryPlain
				activeStrategy = strat
				recoveredFromUnplayable = true
				if e.logger != nil {
					e.logger.Info("shield", "recovered YouTube UNPLAYABLE (3037019) for video=%s via strategy=%s", playerVideoID, YouTubePlayerFallbackName(strat))
				}
				break
			}
		}
	}

	if isJSON && isPlayerPost && playerVideoID != "" {
		nextStrat := activeStrategy + 1
		if nextStrat > YouTubePlayerFallbackCount {
			nextStrat = 0
		}
		e.recordYouTubeRetryStrategy(playerVideoID, nextStrat, 20*time.Second)
	} else if isHTML && strings.HasPrefix(strings.ToLower(r.URL.Path), "/watch") && ContainsYouTubeAntiAdblockUnplayableHTML(plain) {
		if watchVID := r.URL.Query().Get("v"); watchVID != "" {
			e.recordYouTubeRetryStrategy(watchVID, 1, 20*time.Second)
		}
	}

	var filtered []byte
	var removed int
	var modified bool
	if isJSON {
		filtered, removed, modified = PruneYouTubeJSON(plain)
	} else {
		filtered, removed, modified = FilterYouTubeHTML(plain, resp.Header.Get("Content-Security-Policy"))
	}

	if removed > 0 && e.netshield != nil {
		e.netshield.RecordBlock(dns.CategoryAdvertisement)
	}

	if !modified && !recoveredFromUnplayable {
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawCompressed)
		return
	}
	if !modified && recoveredFromUnplayable {
		filtered = plain
	}

	// Re-compress cleanly with gzip if client accepts gzip, otherwise send uncompressed.
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.Header().Del("Content-MD5")
	w.Header().Del("ETag")

	outBytes := filtered
	if strings.Contains(strings.ToLower(origAcceptEncoding), "gzip") {
		if gz, gErr := encodeGzip(filtered); gErr == nil {
			outBytes = gz
			w.Header().Set("Content-Encoding", "gzip")
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(outBytes)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(outBytes)
}

func isLikelyYouTubeHTMLPath(method, path, accept string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	p := strings.ToLower(path)
	if strings.HasPrefix(p, "/s/") ||
		strings.HasPrefix(p, "/yts/") ||
		strings.HasPrefix(p, "/youtubei/") ||
		strings.HasPrefix(p, "/api/") ||
		strings.HasPrefix(p, "/pagead/") ||
		strings.HasPrefix(p, "/pcs/") ||
		strings.HasPrefix(p, "/ptracking") ||
		strings.HasPrefix(p, "/generate_204") ||
		strings.HasPrefix(p, "/csi_204") {
		return false
	}
	if strings.Contains(strings.ToLower(accept), "text/html") {
		return true
	}
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".json", ".xml", ".wasm", ".webmanifest"} {
		if strings.HasSuffix(p, ext) {
			return false
		}
	}
	// All remaining GET/HEAD paths on YouTube HTML hosts (/, /watch, /shorts, /results, /feed,
	// /@handle, /channel, /c/, /user/, /playlist, /live, /gaming, /podcasts, /news, /sports, /tv, etc.)
	// can return HTML and must never negotiate unsupported zstd encoding.
	return true
}

func decodeBody(raw []byte, contentEncoding string) ([]byte, error) {
	const maxDecodedBytes = 32 * 1024 * 1024
	switch contentEncoding {
	case "", "identity":
		return raw, nil
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer gr.Close()
		return io.ReadAll(io.LimitReader(gr, maxDecodedBytes))
	case "br":
		return io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(raw)), maxDecodedBytes))
	case "deflate":
		fr := flate.NewReader(bytes.NewReader(raw))
		defer fr.Close()
		return io.ReadAll(io.LimitReader(fr, maxDecodedBytes))
	default:
		return nil, errors.New("unsupported content-encoding: " + contentEncoding)
	}
}

func encodeGzip(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := gw.Write(plain); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func streamResponseBody(w http.ResponseWriter, r io.Reader, flushPerChunk bool) {
	flusher, canFlush := w.(http.Flusher)
	bufPtr := streamBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer streamBufPool.Put(bufPtr)

	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				return
			}
			if flushPerChunk && canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// upstreamRoundTripper dials upstream YouTube hosts with a genuine Chrome uTLS fingerprint
// (or custom test TLS config) and transparently shares healthy HTTP/2 connections via Engine.h2Pool,
// falling back cleanly to HTTP/1.1 when upstream negotiates http/1.1.
type upstreamRoundTripper struct {
	engine     *Engine
	sessionCtx context.Context
	poolKey    string
	host       string
	targetAddr string
	dialers    []UpstreamDialFunc
	useUTLS    bool
	testTLS    *tls.Config

	mu          sync.Mutex
	activeIndex int
	h1Trans     *http.Transport
}

func (e *Engine) newUpstreamRoundTripper(sessionCtx context.Context, host, targetAddr, policyKey string, dialers []UpstreamDialFunc) *upstreamRoundTripper {
	e.mu.RLock()
	useUTLS := e.useUTLS
	testTLS := e.upstreamRoot
	e.mu.RUnlock()

	pKey := dns.NormalizeDomain(host)
	if policyKey != "" {
		pKey = pKey + "|p:" + policyKey
	}
	if testTLS != nil && targetAddr != "" {
		// Isolate loopback test servers by targetAddr.
		pKey = pKey + "|" + targetAddr
	}
	if sessionCtx == nil {
		sessionCtx = context.Background()
	}

	rt := &upstreamRoundTripper{
		engine:     e,
		sessionCtx: sessionCtx,
		poolKey:    pKey,
		host:       host,
		targetAddr: targetAddr,
		dialers:    dialers,
		useUTLS:    useUTLS,
		testTLS:    testTLS,
	}
	rt.h1Trans = &http.Transport{
		DisableCompression: true,
		MaxIdleConns:       4,
		IdleConnTimeout:    30 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, _, err := rt.dialTLS(ctx, false)
			return conn, err
		},
	}
	return rt
}

func (u *upstreamRoundTripper) getPooledH2() *http2.ClientConn {
	u.engine.poolMu.Lock()
	cc := u.engine.h2Pool[u.poolKey]
	if cc != nil && !cc.CanTakeNewRequest() {
		delete(u.engine.h2Pool, u.poolKey)
		cc = nil
	}
	u.engine.poolMu.Unlock()
	return cc
}

func (u *upstreamRoundTripper) putOrGetPooledH2(cc *http2.ClientConn) (*http2.ClientConn, bool) {
	u.engine.poolMu.Lock()
	prev := u.engine.h2Pool[u.poolKey]
	if prev == nil || !prev.CanTakeNewRequest() {
		u.engine.h2Pool[u.poolKey] = cc
		u.engine.poolMu.Unlock()
		return cc, true
	}
	u.engine.poolMu.Unlock()
	return prev, false
}

func (u *upstreamRoundTripper) evictPooledH2(bad *http2.ClientConn) {
	if bad == nil {
		return
	}
	removed := false
	u.engine.poolMu.Lock()
	if u.engine.h2Pool[u.poolKey] == bad {
		delete(u.engine.h2Pool, u.poolKey)
		removed = true
	}
	u.engine.poolMu.Unlock()
	if removed {
		// Drain gracefully via Shutdown so any other healthy sibling streams on this shared
		// HTTP/2 connection finish cleanly instead of aborting with ClientConn.Close.
		go func(c *http2.ClientConn) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := c.Shutdown(ctx); err != nil {
				_ = c.Close()
			}
		}(bad)
	}
}

func (u *upstreamRoundTripper) dialTLS(ctx context.Context, offerH2 bool) (net.Conn, string, error) {
	addr := u.targetAddr
	if addr == "" {
		addr = net.JoinHostPort(u.host, "443")
	}

	u.mu.Lock()
	startIdx := u.activeIndex
	u.mu.Unlock()

	var lastErr error
	for step := 0; step < len(u.dialers); step++ {
		idx := (startIdx + step) % len(u.dialers)
		dialFn := u.dialers[idx]
		attemptTimeout := 4 * time.Second
		if step == len(u.dialers)-1 {
			attemptTimeout = 7 * time.Second
		}
		aCtx, aCancel := context.WithTimeout(ctx, attemptTimeout)
		conn, alpn, err := u.dialSingleTLS(aCtx, dialFn, addr, offerH2)
		aCancel()
		if err == nil {
			u.mu.Lock()
			u.activeIndex = idx
			u.mu.Unlock()
			return conn, alpn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", lastErr
}

func (u *upstreamRoundTripper) dialSingleTLS(ctx context.Context, dialFn UpstreamDialFunc, addr string, offerH2 bool) (net.Conn, string, error) {
	rawConn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return nil, "", err
	}

	if !u.useUTLS || u.testTLS != nil {
		cfg := &tls.Config{
			ServerName: u.host,
			MinVersion: tls.VersionTLS12,
		}
		if u.testTLS != nil {
			cfg = u.testTLS.Clone()
			if cfg.ServerName == "" {
				cfg.ServerName = u.host
			}
		}
		if offerH2 {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		} else {
			cfg.NextProtos = []string{"http/1.1"}
		}
		tc := tls.Client(rawConn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = tc.Close()
			return nil, "", err
		}
		return tc, tc.ConnectionState().NegotiatedProtocol, nil
	}

	// Production path: uTLS Chrome Auto fingerprint with TLS session resumption cache
	// so upstream sees a genuine Chrome JA3/JA4 with 1-RTT session resumption!
	uCfg := &utls.Config{
		ServerName:         u.host,
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: u.engine.utlsSessionCache,
	}
	uConn := utls.UClient(rawConn, uCfg, utls.HelloChrome_Auto)
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = uConn.Close()
		return nil, "", err
	}
	return uConn, uConn.ConnectionState().NegotiatedProtocol, nil
}

func (u *upstreamRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// 1. Fast path: reuse healthy shared HTTP/2 connection for this host.
	if cc := u.getPooledH2(); cc != nil {
		resp, err := cc.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		// Never evict or close the shared HTTP/2 connection when the browser simply canceled
		// its own request (e.g. tab navigation, scroll abort, or prefetch cancellation).
		if req.Context().Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		// Pooled connection went stale or reset; gracefully retire it and retry on a fresh socket!
		u.evictPooledH2(cc)
		if req.Body != nil {
			if req.GetBody == nil {
				return nil, err
			}
			newBody, bErr := req.GetBody()
			if bErr != nil {
				return nil, err
			}
			req = req.Clone(req.Context())
			req.Body = newBody
		}
	}

	// 2. Cold dial with per-host in-flight coalescing (prevents N simultaneous browser streams
	//    from launching N redundant TCP+uTLS handshakes and leaking excess HTTP/2 connections).
	u.engine.poolMu.Lock()
	if cc := u.engine.h2Pool[u.poolKey]; cc != nil && cc.CanTakeNewRequest() {
		u.engine.poolMu.Unlock()
		return cc.RoundTrip(req)
	}
	if flight, waiting := u.engine.h2Inflight[u.poolKey]; waiting {
		u.engine.poolMu.Unlock()
		select {
		case <-flight.done:
			if flight.err == nil && flight.cc != nil && flight.cc.CanTakeNewRequest() {
				return flight.cc.RoundTrip(req)
			}
			// Leader already exhausted every upstream dialer/fallback: avoid a thundering herd
			// of duplicate cold TLS handshakes on outage (only retry on leader cancellation or H1).
			if flight.err != nil && !errors.Is(flight.err, context.Canceled) {
				return nil, flight.err
			}
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	} else {
		flight = &h2DialFlight{done: make(chan struct{})}
		u.engine.h2Inflight[u.poolKey] = flight
		u.engine.poolMu.Unlock()

		// Decouple shared HTTP/2 leader dial from an individual cancellable beacon request
		// (e.g. POST /youtubei/v1/log_event) so canceling one browser stream never aborts the
		// upstream handshake for concurrent page/browse requests.
		dialBase := u.sessionCtx
		if dialBase == nil {
			dialBase = context.Background()
		}
		dialCtx, cancel := context.WithTimeout(dialBase, 15*time.Second)
		conn, alpn, err := u.dialTLS(dialCtx, true)
		cancel()

		if err != nil {
			flight.err = err
			u.engine.poolMu.Lock()
			delete(u.engine.h2Inflight, u.poolKey)
			u.engine.poolMu.Unlock()
			close(flight.done)
			return nil, err
		}

		if alpn == "h2" {
			newCC, h2Err := u.engine.h2Trans.NewClientConn(conn)
			if h2Err != nil {
				_ = conn.Close()
				flight.err = h2Err
				u.engine.poolMu.Lock()
				delete(u.engine.h2Inflight, u.poolKey)
				u.engine.poolMu.Unlock()
				close(flight.done)
				return nil, h2Err
			}
			activeCC, stored := u.putOrGetPooledH2(newCC)
			if !stored {
				_ = newCC.Close()
			}
			flight.cc = activeCC
			u.engine.poolMu.Lock()
			delete(u.engine.h2Inflight, u.poolKey)
			u.engine.poolMu.Unlock()
			close(flight.done)
			return activeCC.RoundTrip(req)
		}

		// Upstream negotiated HTTP/1.1: release any H2 waiters cleanly and run one-shot H1.
		u.engine.poolMu.Lock()
		delete(u.engine.h2Inflight, u.poolKey)
		u.engine.poolMu.Unlock()
		close(flight.done)
		return u.roundTripOneShotH1(req, conn)
	}

	// Fallback if the coalesced leader returned HTTP/1.1 or failed: dial directly for this request.
	dialCtx, cancel := context.WithTimeout(req.Context(), 15*time.Second)
	conn, alpn, err := u.dialTLS(dialCtx, true)
	cancel()
	if err != nil {
		return nil, err
	}
	if alpn == "h2" {
		newCC, h2Err := u.engine.h2Trans.NewClientConn(conn)
		if h2Err != nil {
			_ = conn.Close()
			return nil, h2Err
		}
		activeCC, stored := u.putOrGetPooledH2(newCC)
		if !stored {
			_ = newCC.Close()
		}
		return activeCC.RoundTrip(req)
	}
	return u.roundTripOneShotH1(req, conn)
}

func (u *upstreamRoundTripper) roundTripOneShotH1(req *http.Request, conn net.Conn) (*http.Response, error) {
	// Upstream negotiated HTTP/1.1: use a one-shot HTTP/1.1 transport bound to this exact TLS conn.
	onceUsed := false
	var onceMu sync.Mutex
	tr := &http.Transport{
		DisableCompression: true,
		DisableKeepAlives:  true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			onceMu.Lock()
			defer onceMu.Unlock()
			if !onceUsed {
				onceUsed = true
				return conn, nil
			}
			c, _, e := u.dialTLS(ctx, false)
			return c, e
		},
	}
	return tr.RoundTrip(req)
}

func (u *upstreamRoundTripper) CloseIdleConnections() {
	if u.h1Trans != nil {
		u.h1Trans.CloseIdleConnections()
	}
}

func serveTLSHTTPConn(ctx context.Context, tlsConn *tls.Conn, handler http.Handler) {
	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		h2s := &http2.Server{
			IdleTimeout: 60 * time.Second,
		}
		h2s.ServeConn(tlsConn, &http2.ServeConnOpts{
			Context: ctx,
			Handler: handler,
		})
		return
	}
	serveHTTP1Conn(ctx, tlsConn, handler)
}

func serveHTTP1Conn(ctx context.Context, conn net.Conn, handler http.Handler) {
	done := make(chan struct{})
	wrapped := &closeNotifyConn{Conn: conn, done: done}
	ln := newSingleConnListener(wrapped, done, ctx)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       45 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	_ = srv.Serve(ln)
}

type closeNotifyConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *closeNotifyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

type singleConnListener struct {
	mu       sync.Mutex
	conn     net.Conn
	connDone <-chan struct{}
	ctx      context.Context
	closed   chan struct{}
	once     sync.Once
	addr     net.Addr
}

func newSingleConnListener(c net.Conn, connDone <-chan struct{}, ctx context.Context) *singleConnListener {
	return &singleConnListener{
		conn:     c,
		connDone: connDone,
		ctx:      ctx,
		closed:   make(chan struct{}),
		addr:     c.LocalAddr(),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	// Block until the single HTTP/1.1 connection finishes so http.Server.Serve does not
	// return prematurely and trigger defer clientConn.Close() mid-request.
	select {
	case <-l.connDone:
	case <-l.ctx.Done():
	case <-l.closed:
	}
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.addr
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, f := range strings.Split(conn, ",") {
			if name := strings.TrimSpace(f); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

type multiReadCloser struct {
	io.Reader
	io.Closer
}
