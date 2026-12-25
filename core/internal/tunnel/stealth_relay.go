//go:build windows

package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// StealthRelay provides TCP/443 (uTLS Chrome fingerprint, H2 + H1.1 CONNECT) fallback when ISP
// or enterprise firewalls block WireGuard UDP and ObfuscatedUDP and the user configured an
// HTTP/2 or HTTP/1.1 CONNECT-capable relay endpoint.
type StealthRelay struct {
	EndpointURL  string
	DialContext  dns.DialContextFunc
	ListenPacket dns.PacketListenerFunc
	TLSRootCAs   *x509.CertPool // Optional custom trust roots (used by automated tests)
}

func NewStealthRelay(endpointURL string, dialFn dns.DialContextFunc) *StealthRelay {
	if strings.TrimSpace(endpointURL) == "" {
		endpointURL = "https://cloudflare-dns.com"
	}
	if dialFn == nil {
		d := &net.Dialer{Timeout: 8 * time.Second}
		dialFn = d.DialContext
	}
	return &StealthRelay{
		EndpointURL: endpointURL,
		DialContext: dialFn,
	}
}

// SetPacketListener injects a physical-NIC-bound UDP PacketConn factory so MASQUE/HTTP3 QUIC
// dials bypass Wintun routes and never loop back into the TUN adapter.
func (s *StealthRelay) SetPacketListener(fn dns.PacketListenerFunc) {
	s.ListenPacket = fn
}

// ErrStealthRelayIncompatible marks a relay endpoint that permanently cannot act as a CONNECT proxy
// (e.g. a DoH endpoint returning HTTP 400/404/405 or an invalid URL), as opposed to transient timeouts.
var ErrStealthRelayIncompatible = errors.New("stealth relay endpoint incompatible with CONNECT tunneling")

// IsStealthRelayIncompatible reports whether err indicates a permanently incompatible stealth endpoint.
func IsStealthRelayIncompatible(err error) bool {
	return errors.Is(err, ErrStealthRelayIncompatible)
}

func isTransientNetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "i/o timeout") ||
		strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "unreachable") ||
		strings.Contains(lower, "temporary failure")
}

// ProbeReachability verifies that the configured StealthRelay endpoint actually accepts an
// HTTP/2 or HTTP/1.1 CONNECT tunnel over uTLS TCP/443 — never falsely reporting "Connected"
// against non-proxy HTTPS hosts (like DoH endpoints that return HTTP 400 to CONNECT).
func (s *StealthRelay) ProbeReachability(ctx context.Context) (time.Duration, string, error) {
	u, err := url.Parse(s.EndpointURL)
	if err != nil || u.Host == "" {
		return 0, "", fmt.Errorf("%w: invalid stealth relay URL %q", ErrStealthRelayIncompatible, s.EndpointURL)
	}

	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	start := time.Now()
	conn, err := s.DialConnectTunnel(probeCtx, "1.1.1.1:443")
	if err != nil {
		if IsStealthRelayIncompatible(err) {
			return 0, "", fmt.Errorf("stealth relay %s does not support CONNECT tunneling: %w", s.EndpointURL, err)
		}
		if isTransientNetErr(err) {
			return 0, "", fmt.Errorf("stealth relay %s temporarily unreachable: %w", s.EndpointURL, err)
		}
		return 0, "", fmt.Errorf("stealth relay %s does not support CONNECT tunneling: %w", s.EndpointURL, err)
	}
	rtt := time.Since(start)
	_ = conn.Close()
	return rtt, "StealthRelay (uTLS/TCP-443 CONNECT)", nil
}

// DialConnectTunnel opens an HTTP CONNECT tunnel (supporting both HTTP/2 CONNECT and HTTP/1.1
// CONNECT without losing any buffered bytes) over a uTLS Chrome-fingerprinted TLS TCP/443 link.
func (s *StealthRelay) DialConnectTunnel(ctx context.Context, targetAddr string) (net.Conn, error) {
	u, err := url.Parse(s.EndpointURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid stealth relay endpoint URL")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}

	rawConn, err := s.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}

	uConn := utls.UClient(rawConn, &utls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		RootCAs:    s.TLSRootCAs,
	}, utls.HelloChrome_Auto)
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = uConn.Close()
		return nil, err
	}

	// Handle negotiated HTTP/2 CONNECT cleanly when ALPN selects "h2".
	if uConn.ConnectionState().NegotiatedProtocol == "h2" {
		return dialHTTP2Connect(ctx, uConn, targetAddr)
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	req.Header.Set("Proxy-Connection", "Keep-Alive")
	if err := req.Write(uConn); err != nil {
		_ = uConn.Close()
		return nil, err
	}
	br := bufio.NewReader(uConn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = uConn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = uConn.Close()
		return nil, fmt.Errorf("%w: HTTP %d", ErrStealthRelayIncompatible, resp.StatusCode)
	}
	// Preserve any bytes buffered past the HTTP response headers inside bufio.Reader!
	return &bufferedConn{Conn: uConn, br: br}, nil
}

func dialHTTP2Connect(ctx context.Context, tlsConn net.Conn, targetAddr string) (net.Conn, error) {
	h2t := &http2.Transport{ReadIdleTimeout: 20 * time.Second, PingTimeout: 5 * time.Second}
	cc, err := h2t.NewClientConn(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	pr, pw := io.Pipe()
	req := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
		Body:   pr,
	}).WithContext(ctx)

	resp, err := cc.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		_ = cc.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = cc.Close()
		return nil, fmt.Errorf("%w: H2 HTTP %d", ErrStealthRelayIncompatible, resp.StatusCode)
	}
	return &h2ConnectConn{
		reader: resp.Body,
		writer: pw,
		cc:     cc,
		local:  tlsConn.LocalAddr(),
		remote: tlsConn.RemoteAddr(),
	}, nil
}

// bufferedConn ensures bytes already read ahead by bufio.Reader are never silently dropped.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

type h2ConnectConn struct {
	reader io.ReadCloser
	writer *io.PipeWriter
	cc     *http2.ClientConn
	local  net.Addr
	remote net.Addr
}

func (c *h2ConnectConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c *h2ConnectConn) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *h2ConnectConn) CloseWrite() error           { return c.writer.Close() }
func (c *h2ConnectConn) Close() error {
	_ = c.writer.Close()
	_ = c.reader.Close()
	return c.cc.Close()
}
func (c *h2ConnectConn) LocalAddr() net.Addr                { return c.local }
func (c *h2ConnectConn) RemoteAddr() net.Addr               { return c.remote }
func (c *h2ConnectConn) SetDeadline(t time.Time) error      { return nil }
func (c *h2ConnectConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *h2ConnectConn) SetWriteDeadline(t time.Time) error { return nil }
