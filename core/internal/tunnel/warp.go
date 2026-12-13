//go:build windows

package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dpi"
	mdns "github.com/miekg/dns"
)

const (
	DefaultWarpAPIURL  = "https://api.cloudflareclient.com/v0a2158/reg"
	DefaultWarpHost    = "api.cloudflareclient.com"
	WarpFallbackPeerPK = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
)

// WarpIdentity stores an accountless ephemeral Cloudflare WARP registration sealed via DPAPI.
type WarpIdentity struct {
	DeviceID        string    `json:"device_id"`
	AccessToken     string    `json:"access_token"`
	PrivateKey      string    `json:"private_key"`
	PublicKey       string    `json:"public_key"`
	PeerPublicKey   string    `json:"peer_public_key"`
	ClientIPv4      string    `json:"client_ipv4"`
	ClientIPv6      string    `json:"client_ipv6"`
	DefaultEndpoint string    `json:"default_endpoint"`
	ClientIDBase64  string    `json:"client_id_base64"`
	RegisteredAtUTC time.Time `json:"registered_at_utc"`
}

// GenerateX25519Keypair creates a fresh ephemeral Curve25519 keypair in WireGuard base64 format.
func GenerateX25519Keypair() (privB64, pubB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// ToWireGuardConfig converts a WarpIdentity into a live WireGuardConfig.
func (w WarpIdentity) ToWireGuardConfig(mtu int, obfuscate bool) (WireGuardConfig, error) {
	if mtu < 1280 || mtu > 1420 {
		mtu = 1380
	}
	var addrs []netip.Prefix
	if ip4, err := netip.ParseAddr(strings.Split(w.ClientIPv4, "/")[0]); err == nil {
		addrs = append(addrs, netip.PrefixFrom(ip4, 32))
	}
	if ip6, err := netip.ParseAddr(strings.Split(w.ClientIPv6, "/")[0]); err == nil {
		addrs = append(addrs, netip.PrefixFrom(ip6, 128))
	}
	if len(addrs) == 0 {
		addrs = []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}
	}

	var reserved [3]byte
	if decoded, err := base64.StdEncoding.DecodeString(w.ClientIDBase64); err == nil && len(decoded) >= 3 {
		copy(reserved[:], decoded[:3])
	}

	ep := strings.TrimSpace(w.DefaultEndpoint)
	if ep == "" {
		ep = "162.159.192.1:2408"
	}
	peerPK := strings.TrimSpace(w.PeerPublicKey)
	if peerPK == "" {
		peerPK = WarpFallbackPeerPK
	}

	cfg := WireGuardConfig{
		PrivateKey:          w.PrivateKey,
		PeerPublicKey:       peerPK,
		Endpoint:            ep,
		Addresses:           addrs,
		DNS:                 []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		MTU:                 mtu,
		PersistentKeepalive: 25,
		Reserved:            reserved,
	}
	if obfuscate {
		cfg.Obfuscation = DefaultObfuscationConfig()
	}
	return cfg, cfg.Validate()
}

// WarpRegistrar manages accountless WARP registration and DPAPI-sealed local custody.
type WarpRegistrar struct {
	APIURL          string
	SealedPath      string
	LocalMachine    bool
	ApplyServiceACL bool
	DialContext     dns.DialContextFunc
	DoHResolver     *dns.UpstreamResolver
}

func NewWarpRegistrar(dataDir string, serviceMode bool, dialFn dns.DialContextFunc, doh *dns.UpstreamResolver) *WarpRegistrar {
	return &WarpRegistrar{
		APIURL:          DefaultWarpAPIURL,
		SealedPath:      filepath.Join(dataDir, "warp_identity.sealed"),
		LocalMachine:    serviceMode,
		ApplyServiceACL: serviceMode,
		DialContext:     dialFn,
		DoHResolver:     doh,
	}
}

// LoadOrRegister returns the DPAPI-unsealed WARP identity, automatically recovering from
// missing or corrupted sealed files by performing a fresh anonymous registration.
func (r *WarpRegistrar) LoadOrRegister(ctx context.Context) (WarpIdentity, error) {
	if r.SealedPath != "" {
		raw, err := config.ReadSealedFile(r.SealedPath)
		if err == nil {
			var id WarpIdentity
			if jErr := json.Unmarshal(raw, &id); jErr == nil && id.PrivateKey != "" && id.PeerPublicKey != "" {
				return id, nil
			}
			// JSON corrupted inside valid DPAPI wrapper: remove & re-register cleanly.
			_ = config.WriteSealedFile(r.SealedPath, []byte("invalid"), false, false)
			_, _ = config.ReadSealedFile(r.SealedPath)
		} else if !errors.Is(err, config.ErrSealedNotFound) && !errors.Is(err, config.ErrSealedCorrupted) {
			return WarpIdentity{}, err
		}
	}

	id, err := r.RegisterAnonymous(ctx)
	if err != nil {
		return WarpIdentity{}, err
	}
	if r.SealedPath != "" {
		payload, mErr := json.Marshal(id)
		if mErr == nil {
			_ = config.WriteSealedFile(r.SealedPath, payload, r.LocalMachine, r.ApplyServiceACL)
		}
	}
	return id, nil
}

// RegisterAnonymous registers a fresh ephemeral X25519 keypair with Cloudflare's anonymous
// WARP endpoint, bootstrapping DNS over DoH so ISP DNS blocks cannot prevent registration.
func (r *WarpRegistrar) RegisterAnonymous(ctx context.Context) (WarpIdentity, error) {
	privB64, pubB64, err := GenerateX25519Keypair()
	if err != nil {
		return WarpIdentity{}, err
	}

	apiURL := r.APIURL
	if apiURL == "" {
		apiURL = DefaultWarpAPIURL
	}

	bodyMap := map[string]any{
		"key":          pubB64,
		"install_id":   "",
		"fcm_token":    "",
		"tos":          time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":        "PC",
		"type":         "Windows",
		"locale":       "en_US",
		"warp_enabled": true,
	}
	reqJSON, err := json.Marshal(bodyMap)
	if err != nil {
		return WarpIdentity{}, err
	}

	doPost := func(useDPIBypass bool) (*http.Response, error) {
		client := r.buildBootstrappedHTTPClient(useDPIBypass)
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(reqJSON))
		if reqErr != nil {
			return nil, reqErr
		}
		httpReq.Header.Set("Content-Type", "application/json; charset=UTF-8")
		httpReq.Header.Set("User-Agent", "okhttp/3.12.1")
		httpReq.Header.Set("CF-Client-Version", "a-6.11-2223")
		return client.Do(httpReq)
	}

	resp, err := doPost(false)
	if err != nil && ctx.Err() == nil {
		// Retry with TLS ClientHello SNI fragmentation if ISP DPI reset/blocked api.cloudflareclient.com.
		if retryResp, retryErr := doPost(true); retryErr == nil {
			resp, err = retryResp, nil
		}
	}
	if err != nil {
		return WarpIdentity{}, fmt.Errorf("WARP anonymous registration failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return WarpIdentity{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return WarpIdentity{}, fmt.Errorf("WARP registration HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		ID     string `json:"id"`
		Token  string `json:"token"`
		Config struct {
			ClientID  string `json:"client_id"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					V4   string `json:"v4"`
					Host string `json:"host"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return WarpIdentity{}, fmt.Errorf("decode WARP registration response: %w", err)
	}

	peerPK := WarpFallbackPeerPK
	endpoint := "162.159.192.1:2408"
	if len(parsed.Config.Peers) > 0 {
		if parsed.Config.Peers[0].PublicKey != "" {
			peerPK = parsed.Config.Peers[0].PublicKey
		}
		if parsed.Config.Peers[0].Endpoint.V4 != "" {
			endpoint = parsed.Config.Peers[0].Endpoint.V4
			if !strings.Contains(endpoint, ":") {
				endpoint += ":2408"
			}
		} else if parsed.Config.Peers[0].Endpoint.Host != "" {
			endpoint = parsed.Config.Peers[0].Endpoint.Host
		}
	}

	v4 := parsed.Config.Interface.Addresses.V4
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	v6 := parsed.Config.Interface.Addresses.V6

	return WarpIdentity{
		DeviceID:        parsed.ID,
		AccessToken:     parsed.Token,
		PrivateKey:      privB64,
		PublicKey:       pubB64,
		PeerPublicKey:   peerPK,
		ClientIPv4:      v4,
		ClientIPv6:      v6,
		DefaultEndpoint: endpoint,
		ClientIDBase64:  parsed.Config.ClientID,
		RegisteredAtUTC: time.Now().UTC(),
	}, nil
}

func (r *WarpRegistrar) buildBootstrappedHTTPClient(useDPIBypass bool) *http.Client {
	baseDial := r.DialContext
	if baseDial == nil {
		d := &net.Dialer{Timeout: 8 * time.Second}
		baseDial = d.DialContext
	}
	wrapDPI := func(conn net.Conn, err error) (net.Conn, error) {
		if err != nil || !useDPIBypass {
			return conn, err
		}
		return &dpiFirstWriteConn{Conn: conn, cfg: config.DefaultSettings().DPI}, nil
	}

	dialWithDoH := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return wrapDPI(baseDial(ctx, network, addr))
		}
		// If host is already an IP or loopback, dial directly.
		if _, parseErr := netip.ParseAddr(host); parseErr == nil || strings.EqualFold(host, "localhost") {
			return wrapDPI(baseDial(ctx, network, addr))
		}
		// Bootstrap via DoH (A, then AAAA fallback) so ISP DNS hijacking cannot break WARP registration.
		if r.DoHResolver != nil {
			for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
				q := new(mdns.Msg)
				q.SetQuestion(mdns.Fqdn(host), qtype)
				if resp, _, rErr := r.DoHResolver.Resolve(ctx, q); rErr == nil {
					for _, rr := range resp.Answer {
						switch v := rr.(type) {
						case *mdns.A:
							if conn, dErr := baseDial(ctx, network, net.JoinHostPort(v.A.String(), port)); dErr == nil {
								return wrapDPI(conn, nil)
							}
						case *mdns.AAAA:
							if conn, dErr := baseDial(ctx, network, net.JoinHostPort(v.AAAA.String(), port)); dErr == nil {
								return wrapDPI(conn, nil)
							}
						}
					}
				}
			}
		}
		return wrapDPI(baseDial(ctx, network, addr))
	}

	return &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			DialContext:         dialWithDoH,
			TLSHandshakeTimeout: 6 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

type dpiFirstWriteConn struct {
	net.Conn
	cfg  config.DpiConfig
	done bool
}

func (c *dpiFirstWriteConn) Write(p []byte) (int, error) {
	if !c.done && len(p) > 0 {
		c.done = true
		if _, _, err := dpi.WriteInitialPayloadWithBypass(c.Conn, p, c.cfg); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}
