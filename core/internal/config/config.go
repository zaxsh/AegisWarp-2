package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type OperatingMode string

const (
	ModeSmartHybrid          OperatingMode = "SmartHybrid"
	ModeZeroVpnIpAccelerator OperatingMode = "ZeroVpnIpAccelerator"
	ModeFullAnycastPrivacy   OperatingMode = "FullAnycastPrivacy"
)

type KillSwitchMode string

const (
	KillSwitchOff       KillSwitchMode = "Off"
	KillSwitchDynamic   KillSwitchMode = "Dynamic"
	KillSwitchPermanent KillSwitchMode = "Permanent"
)

type NetShieldLevel string

const (
	NetShieldOff                      NetShieldLevel = "Off"
	NetShieldMalwareAndPhishing       NetShieldLevel = "MalwareAndPhishing"
	NetShieldMalwareAdsAndTrackers    NetShieldLevel = "MalwareAdsAndTrackers"
	NetShieldMalwareAdsTrackersAdult  NetShieldLevel = "MalwareAdsTrackersAndAdult"
)

type SplitTunnelMode string

const (
	SplitTunnelDisabled SplitTunnelMode = "Disabled"
	SplitTunnelExclude  SplitTunnelMode = "Exclude"
	SplitTunnelInclude  SplitTunnelMode = "Include"
)

type DnsProtocol string

const (
	DnsProtocolDoH DnsProtocol = "DoH"
	DnsProtocolDoT DnsProtocol = "DoT"
	DnsProtocolDoQ DnsProtocol = "DoQ"
	DnsProtocolUDP DnsProtocol = "UDP"
)

type QuicHandlingMode string

const (
	QuicDropFallback QuicHandlingMode = "DropFallback"
	QuicPadInitial   QuicHandlingMode = "PadInitial"
	QuicPassThrough  QuicHandlingMode = "PassThrough"
)

type DnsConfig struct {
	Protocol          DnsProtocol `json:"protocol"`
	PrimaryEndpoint   string      `json:"primary_endpoint"`
	SecondaryEndpoint string      `json:"secondary_endpoint"`
	EnableECH         bool        `json:"enable_ech"`
	RejectBogons      bool        `json:"reject_bogons"`
	BlockResponseMode string      `json:"block_response_mode"` // "ZeroIP" or "NXDOMAIN"
}

// ContentShieldConfig controls selective local HTTPS content filtering (YouTube ad-stripping,
// undetectable anti-adblock surrogates, and browser DoH/DoT bypass prevention).
type ContentShieldConfig struct {
	Enabled           bool `json:"enabled"`
	YouTubeAdBlock    bool `json:"youtube_adblock"`
	StealthSurrogates bool `json:"stealth_surrogates"`
	BlockBrowserDoH   bool `json:"block_browser_doh"`
}

type DpiConfig struct {
	Enabled             bool             `json:"enabled"`
	TlsRecordSplit      bool             `json:"tls_record_split"`
	SniSplitOffset      int              `json:"sni_split_offset"` // 0 = automatic mid-SNI
	SplitChunkDelayMs   int              `json:"split_chunk_delay_ms"`
	HttpHostDesync      bool             `json:"http_host_desync"`
	QuicHandling        QuicHandlingMode `json:"quic_handling"`
}

type AutoReconnectConfig struct {
	Enabled      bool `json:"enabled"`
	MaxAttempts  int  `json:"max_attempts"`  // 0 = unlimited, 1..20 bounded
	DelaySeconds int  `json:"delay_seconds"` // 0..60, default 15
}

type SplitTunnelConfig struct {
	Mode    SplitTunnelMode `json:"mode"`
	Apps    []string        `json:"apps"`
	CIDRs   []string        `json:"cidrs"`
	Domains []string        `json:"domains"`
}

type WireGuardProfile struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Type            string `json:"type"` // "warp" or "wireguard"
	RawConfigPath   string `json:"raw_config_path,omitempty"`
	Endpoint        string `json:"endpoint,omitempty"`
	MTU             int    `json:"mtu,omitempty"`
	ObfuscatedUDP   bool   `json:"obfuscated_udp"`
	StealthRelayURL string `json:"stealth_relay_url,omitempty"`
}

type Settings struct {
	Mode                   OperatingMode       `json:"mode"`
	KillSwitch             KillSwitchMode      `json:"kill_switch"`
	BlockIPv6Leaks         bool                `json:"block_ipv6_leaks"`
	AllowLAN               bool                `json:"allow_lan"`
	MTU                    int                 `json:"mtu"`
	NetShield              NetShieldLevel      `json:"netshield"`
	ContentShield          ContentShieldConfig `json:"content_shield"`
	DNS                    DnsConfig           `json:"dns"`
	DPI                    DpiConfig           `json:"dpi"`
	AutoReconnect          AutoReconnectConfig `json:"auto_reconnect"`
	SplitTunnel            SplitTunnelConfig   `json:"split_tunnel"`
	ActiveProfileID        string              `json:"active_profile_id"`
	Profiles               []WireGuardProfile  `json:"profiles"`
	CustomDirectDomains    []string            `json:"custom_direct_domains"`
	StartWithWindows       bool                `json:"start_with_windows"`
	AutoConnectOnLaunch    bool                `json:"auto_connect_on_launch"`
	PreferObfuscatedUDP    bool                `json:"prefer_obfuscated_udp"`
	StealthRelayEndpoint   string              `json:"stealth_relay_endpoint"`
}

// DefaultSettings returns the production-safe defaults defined by the AegisWarp-2 spec.
func DefaultSettings() Settings {
	return Settings{
		Mode:           ModeSmartHybrid,
		KillSwitch:     KillSwitchDynamic,
		BlockIPv6Leaks: true,
		AllowLAN:       true,
		MTU:            1380,
		NetShield:      NetShieldMalwareAdsAndTrackers,
		ContentShield: ContentShieldConfig{
			Enabled:           true,
			YouTubeAdBlock:    true,
			StealthSurrogates: true,
			BlockBrowserDoH:   true,
		},
		DNS: DnsConfig{
			Protocol:          DnsProtocolDoH,
			PrimaryEndpoint:   "https://1.1.1.1/dns-query",
			SecondaryEndpoint: "https://9.9.9.9/dns-query",
			EnableECH:         true,
			RejectBogons:      true,
			BlockResponseMode: "ZeroIP",
		},
		DPI: DpiConfig{
			Enabled:           true,
			TlsRecordSplit:    true,
			SniSplitOffset:    0,
			SplitChunkDelayMs: 2,
			HttpHostDesync:    true,
			QuicHandling:      QuicDropFallback,
		},
		AutoReconnect: AutoReconnectConfig{
			Enabled:      true,
			MaxAttempts:  0,  // 0 = unlimited
			DelaySeconds: 15, // 15s fixed interval
		},
		SplitTunnel: SplitTunnelConfig{
			Mode:    SplitTunnelDisabled,
			Apps:    []string{},
			CIDRs:   []string{},
			Domains: []string{},
		},
		ActiveProfileID: "warp-default",
		Profiles: []WireGuardProfile{
			{
				ID:            "warp-default",
				Name:          "Cloudflare WARP (Accountless)",
				Type:          "warp",
				MTU:           1380,
				ObfuscatedUDP: false,
			},
		},
		CustomDirectDomains:  []string{},
		StartWithWindows:     false,
		AutoConnectOnLaunch:  false,
		PreferObfuscatedUDP:  false,
		StealthRelayEndpoint: "https://cloudflare-dns.com",
	}
}

// ValidateAndNormalize enforces legal bounds on all settings fields.
func (s *Settings) ValidateAndNormalize() error {
	switch s.Mode {
	case ModeSmartHybrid, ModeZeroVpnIpAccelerator, ModeFullAnycastPrivacy:
	case "":
		s.Mode = ModeSmartHybrid
	default:
		return fmt.Errorf("invalid operating mode: %q", s.Mode)
	}

	switch s.KillSwitch {
	case KillSwitchOff, KillSwitchDynamic, KillSwitchPermanent:
	case "":
		s.KillSwitch = KillSwitchDynamic
	default:
		return fmt.Errorf("invalid kill switch mode: %q", s.KillSwitch)
	}

	switch s.NetShield {
	case NetShieldOff, NetShieldMalwareAndPhishing, NetShieldMalwareAdsAndTrackers, NetShieldMalwareAdsTrackersAdult:
	case "":
		s.NetShield = NetShieldMalwareAdsAndTrackers
	default:
		return fmt.Errorf("invalid netshield level: %q", s.NetShield)
	}

	switch s.SplitTunnel.Mode {
	case SplitTunnelDisabled, SplitTunnelExclude, SplitTunnelInclude:
	case "":
		s.SplitTunnel.Mode = SplitTunnelDisabled
	default:
		return fmt.Errorf("invalid split tunnel mode: %q", s.SplitTunnel.Mode)
	}

	if s.MTU == 0 {
		s.MTU = 1380
	}
	if s.MTU < 1280 || s.MTU > 1420 {
		return fmt.Errorf("MTU must be between 1280 and 1420, got %d", s.MTU)
	}

	if s.AutoReconnect.MaxAttempts < 0 || s.AutoReconnect.MaxAttempts > 20 {
		return fmt.Errorf("auto_reconnect.max_attempts must be 0..20, got %d", s.AutoReconnect.MaxAttempts)
	}
	if s.AutoReconnect.DelaySeconds < 0 || s.AutoReconnect.DelaySeconds > 60 {
		return fmt.Errorf("auto_reconnect.delay_seconds must be 0..60, got %d", s.AutoReconnect.DelaySeconds)
	}

	if s.DNS.Protocol == "" {
		s.DNS.Protocol = DnsProtocolDoH
	}
	if strings.TrimSpace(s.DNS.PrimaryEndpoint) == "" {
		s.DNS.PrimaryEndpoint = "https://1.1.1.1/dns-query"
	}
	if strings.TrimSpace(s.DNS.SecondaryEndpoint) == "" {
		s.DNS.SecondaryEndpoint = "https://9.9.9.9/dns-query"
	}
	if s.DNS.BlockResponseMode != "NXDOMAIN" {
		s.DNS.BlockResponseMode = "ZeroIP"
	}

	if s.DPI.QuicHandling == "" {
		s.DPI.QuicHandling = QuicDropFallback
	}
	if s.DPI.SplitChunkDelayMs < 0 {
		s.DPI.SplitChunkDelayMs = 0
	}
	if s.DPI.SplitChunkDelayMs > 50 {
		s.DPI.SplitChunkDelayMs = 50
	}

	if len(s.Profiles) == 0 {
		s.Profiles = DefaultSettings().Profiles
	}
	for i := range s.Profiles {
		if strings.TrimSpace(s.Profiles[i].RawConfigPath) == "" {
			s.Profiles[i].RawConfigPath = ""
			continue
		}
		cleaned, err := ValidateWireGuardConfigPath(s.Profiles[i].RawConfigPath)
		if err != nil {
			return fmt.Errorf("profile %q invalid raw_config_path: %w", s.Profiles[i].ID, err)
		}
		s.Profiles[i].RawConfigPath = cleaned
	}
	if s.ActiveProfileID == "" {
		s.ActiveProfileID = s.Profiles[0].ID
	}
	if s.SplitTunnel.Apps == nil {
		s.SplitTunnel.Apps = []string{}
	}
	if s.SplitTunnel.CIDRs == nil {
		s.SplitTunnel.CIDRs = []string{}
	}
	if s.SplitTunnel.Domains == nil {
		s.SplitTunnel.Domains = []string{}
	}
	if s.CustomDirectDomains == nil {
		s.CustomDirectDomains = []string{}
	}
	return nil
}

// ValidateWireGuardConfigPath verifies that a BYO WireGuard/AmneziaWG profile path refers to
// a local absolute .conf file (blocking UNC paths, Win32 device paths, relative paths, control
// bytes, and arbitrary non-.conf files from being opened by the elevated/SYSTEM service).
func ValidateWireGuardConfigPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("path is empty")
	}
	for _, r := range trimmed {
		if r < 0x20 {
			return "", errors.New("path contains invalid control character")
		}
	}
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, `//`) {
		return "", errors.New("UNC and device paths are not allowed")
	}
	cleaned := filepath.Clean(trimmed)
	if len(cleaned) < 3 ||
		!((cleaned[0] >= 'a' && cleaned[0] <= 'z') || (cleaned[0] >= 'A' && cleaned[0] <= 'Z')) ||
		cleaned[1] != ':' || (cleaned[2] != '\\' && cleaned[2] != '/') {
		return "", errors.New("path must be a local absolute drive path")
	}
	if !strings.EqualFold(filepath.Ext(cleaned), ".conf") {
		return "", errors.New("file must have a .conf extension")
	}
	return cleaned, nil
}

// DataDir returns the canonical AegisWarp-2 data directory.
// Service/elevated runs use %ProgramData%\AegisWarp2; unprivileged runs fall back to %LOCALAPPDATA%\AegisWarp2.
func DataDir(serviceMode bool) string {
	if override := strings.TrimSpace(os.Getenv("AEGISWARP_DATA_DIR")); override != "" {
		return override
	}
	if serviceMode {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "AegisWarp2")
		}
	}
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		return filepath.Join(la, "AegisWarp2")
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, "AegisWarp2")
	}
	return filepath.Join(".", "AegisWarp2Data")
}

// LoadSettings reads settings from path, returning DefaultSettings if missing.
func LoadSettings(path string) (Settings, error) {
	def := DefaultSettings()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return def, nil
		}
		return def, err
	}
	s := DefaultSettings()
	if err := json.Unmarshal(raw, &s); err != nil {
		return def, fmt.Errorf("parse settings %s: %w", path, err)
	}
	if err := s.ValidateAndNormalize(); err != nil {
		return def, err
	}
	return s, nil
}

// SaveSettings atomically persists settings to path.
func SaveSettings(path string, s Settings) error {
	if err := s.ValidateAndNormalize(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
