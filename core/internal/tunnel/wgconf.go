package tunnel

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
)

// AmneziaObfuscationConfig configures optional AmneziaWG-compatible UDP obfuscation parameters.
type AmneziaObfuscationConfig struct {
	Enabled bool   `json:"enabled"`
	Jc      int    `json:"jc"`   // Junk packet count before handshake initiation (default 3)
	Jmin    int    `json:"jmin"` // Min junk bytes (default 40)
	Jmax    int    `json:"jmax"` // Max junk bytes (default 70)
	S1      int    `json:"s1"`   // Handshake init junk prefix bytes
	S2      int    `json:"s2"`   // Handshake response junk prefix bytes
	H1      uint32 `json:"h1"`   // Custom init header magic (0 = standard WG 1)
	H2      uint32 `json:"h2"`   // Custom resp header magic (0 = standard WG 2)
	H3      uint32 `json:"h3"`   // Custom cookie header magic (0 = standard WG 3)
	H4      uint32 `json:"h4"`   // Custom data header magic (0 = standard WG 4)
}

// DefaultObfuscationConfig returns sane AmneziaWG-compatible defaults when ISP DPI blocks WG handshakes.
func DefaultObfuscationConfig() AmneziaObfuscationConfig {
	return AmneziaObfuscationConfig{
		Enabled: true,
		Jc:      4,
		Jmin:    48,
		Jmax:    96,
		S1:      0,
		S2:      0,
	}
}

// WireGuardConfig represents a parsed BYO WireGuard / AmneziaWG or WARP tunnel configuration.
type WireGuardConfig struct {
	PrivateKey          string                   `json:"private_key"` // Base64 32-byte key
	PeerPublicKey       string                   `json:"peer_public_key"`
	PresharedKey        string                   `json:"preshared_key,omitempty"`
	Endpoint            string                   `json:"endpoint"`
	Addresses           []netip.Prefix           `json:"addresses"`
	DNS                 []netip.Addr             `json:"dns"`
	AllowedIPs          []netip.Prefix           `json:"allowed_ips"`
	MTU                 int                      `json:"mtu"`
	PersistentKeepalive int                      `json:"persistent_keepalive"`
	Reserved            [3]byte                  `json:"reserved"` // Cloudflare WARP 3-byte client_id
	Obfuscation         AmneziaObfuscationConfig `json:"obfuscation"`
}

const maxWireGuardConfBytes = 64 * 1024

// ParseWireGuardConfFile parses a standard WireGuard or AmneziaWG .conf file after validating
// that path is a local regular .conf file within size limits.
func ParseWireGuardConfFile(path string) (WireGuardConfig, error) {
	cleaned, err := config.ValidateWireGuardConfigPath(path)
	if err != nil {
		return WireGuardConfig{}, fmt.Errorf("invalid WireGuard config path: %w", err)
	}
	fi, err := os.Lstat(cleaned)
	if err != nil {
		return WireGuardConfig{}, err
	}
	if !fi.Mode().IsRegular() || (fi.Mode()&os.ModeSymlink != 0) {
		return WireGuardConfig{}, errors.New("WireGuard config path must be a regular non-symlink file")
	}
	if fi.Size() > maxWireGuardConfBytes {
		return WireGuardConfig{}, fmt.Errorf("WireGuard config file exceeds %d bytes", maxWireGuardConfBytes)
	}
	raw, err := os.ReadFile(cleaned)
	if err != nil {
		return WireGuardConfig{}, err
	}
	return ParseWireGuardConf(string(raw))
}

// ParseWireGuardConf parses standard [Interface] / [Peer] WireGuard and AmneziaWG directives.
func ParseWireGuardConf(content string) (WireGuardConfig, error) {
	cfg := WireGuardConfig{
		MTU:                 1280,
		PersistentKeepalive: 25,
	}
	section := ""
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.PrivateKey = val
			case "address":
				for _, part := range strings.Split(val, ",") {
					p := strings.TrimSpace(part)
					if p == "" {
						continue
					}
					if !strings.Contains(p, "/") {
						if addr, err := netip.ParseAddr(p); err == nil {
							bits := 32
							if addr.Is6() {
								bits = 128
							}
							cfg.Addresses = append(cfg.Addresses, netip.PrefixFrom(addr, bits))
						}
						continue
					}
					if pfx, err := netip.ParsePrefix(p); err == nil {
						cfg.Addresses = append(cfg.Addresses, pfx)
					}
				}
			case "dns":
				for _, part := range strings.Split(val, ",") {
					if addr, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
						cfg.DNS = append(cfg.DNS, addr)
					}
				}
			case "mtu":
				if n, err := strconv.Atoi(val); err == nil && n >= 1280 && n <= 1420 {
					cfg.MTU = n
				}
			case "jc":
				if n, err := strconv.Atoi(val); err == nil && n > 0 {
					cfg.Obfuscation.Jc = n
					cfg.Obfuscation.Enabled = true
				}
			case "jmin":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 {
					cfg.Obfuscation.Jmin = n
				}
			case "jmax":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 {
					cfg.Obfuscation.Jmax = n
				}
			case "s1":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 {
					cfg.Obfuscation.S1 = n
					if n > 0 {
						cfg.Obfuscation.Enabled = true
					}
				}
			case "s2":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 {
					cfg.Obfuscation.S2 = n
					if n > 0 {
						cfg.Obfuscation.Enabled = true
					}
				}
			case "h1":
				if n, err := strconv.ParseUint(val, 10, 32); err == nil {
					cfg.Obfuscation.H1 = uint32(n)
					cfg.Obfuscation.Enabled = true
				}
			case "h2":
				if n, err := strconv.ParseUint(val, 10, 32); err == nil {
					cfg.Obfuscation.H2 = uint32(n)
					cfg.Obfuscation.Enabled = true
				}
			case "h3":
				if n, err := strconv.ParseUint(val, 10, 32); err == nil {
					cfg.Obfuscation.H3 = uint32(n)
					cfg.Obfuscation.Enabled = true
				}
			case "h4":
				if n, err := strconv.ParseUint(val, 10, 32); err == nil {
					cfg.Obfuscation.H4 = uint32(n)
					cfg.Obfuscation.Enabled = true
				}
			}
		case "peer":
			switch key {
			case "publickey":
				cfg.PeerPublicKey = val
			case "presharedkey":
				cfg.PresharedKey = val
			case "endpoint":
				cfg.Endpoint = val
			case "persistentkeepalive":
				if n, err := strconv.Atoi(val); err == nil && n >= 0 {
					cfg.PersistentKeepalive = n
				}
			case "allowedips":
				for _, part := range strings.Split(val, ",") {
					if pfx, err := netip.ParsePrefix(strings.TrimSpace(part)); err == nil {
						cfg.AllowedIPs = append(cfg.AllowedIPs, pfx)
					}
				}
			}
		}
	}

	if err := cfg.Validate(); err != nil {
		return WireGuardConfig{}, err
	}
	return cfg, nil
}

func base64KeyToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte WireGuard key, got %d bytes", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func (c *WireGuardConfig) Validate() error {
	if _, err := base64KeyToHex(c.PrivateKey); err != nil {
		return fmt.Errorf("invalid [Interface] PrivateKey: %w", err)
	}
	if _, err := base64KeyToHex(c.PeerPublicKey); err != nil {
		return fmt.Errorf("invalid [Peer] PublicKey: %w", err)
	}
	if c.PresharedKey != "" {
		if _, err := base64KeyToHex(c.PresharedKey); err != nil {
			return fmt.Errorf("invalid [Peer] PresharedKey: %w", err)
		}
	}
	if len(c.Addresses) == 0 {
		return errors.New("missing [Interface] Address")
	}
	if strings.TrimSpace(c.Endpoint) == "" {
		return errors.New("missing [Peer] Endpoint")
	}
	if len(c.AllowedIPs) == 0 {
		c.AllowedIPs = []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		}
	}
	if c.MTU < 1280 || c.MTU > 1420 {
		c.MTU = 1380
	}
	return nil
}

// ToPeerEndpointUAPI builds a minimal UAPI update changing only the peer endpoint in place
// (preserving active session keys, persistent keepalive, and AllowedIPs for sub-second failover).
func (c *WireGuardConfig) ToPeerEndpointUAPI(endpoint string) (string, error) {
	pubHex, err := base64KeyToHex(c.PeerPublicKey)
	if err != nil {
		return "", err
	}
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", errors.New("empty peer endpoint")
	}
	return fmt.Sprintf("public_key=%s\nendpoint=%s\n", pubHex, ep), nil
}

// ToWireGuardUAPI serializes the configuration into wireguard-go's UAPI IpcSet format.
func (c *WireGuardConfig) ToWireGuardUAPI(endpointOverride string) (string, error) {
	privHex, err := base64KeyToHex(c.PrivateKey)
	if err != nil {
		return "", err
	}
	pubHex, err := base64KeyToHex(c.PeerPublicKey)
	if err != nil {
		return "", err
	}
	ep := strings.TrimSpace(endpointOverride)
	if ep == "" {
		ep = strings.TrimSpace(c.Endpoint)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	fmt.Fprintf(&b, "public_key=%s\n", pubHex)
	if c.PresharedKey != "" {
		pskHex, err := base64KeyToHex(c.PresharedKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", ep)
	for _, pfx := range c.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", pfx.String())
	}
	if c.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", c.PersistentKeepalive)
	}
	return b.String(), nil
}
