using System.Text.Json.Serialization;

namespace AegisWarp.UI.Models;

public sealed class SparklineSampleDto
{
    [JsonPropertyName("rx_bps")]
    public double RxBytesPerSec { get; set; }

    [JsonPropertyName("tx_bps")]
    public double TxBytesPerSec { get; set; }
}

public sealed class TrafficSnapshotDto
{
    [JsonPropertyName("bytes_rx")]
    public ulong BytesRx { get; set; }

    [JsonPropertyName("bytes_tx")]
    public ulong BytesTx { get; set; }

    [JsonPropertyName("rx_bps")]
    public double RxBytesPerSec { get; set; }

    [JsonPropertyName("tx_bps")]
    public double TxBytesPerSec { get; set; }

    [JsonPropertyName("sparkline")]
    public List<SparklineSampleDto> Sparkline { get; set; } = [];
}

public sealed class NetShieldStatsDto
{
    [JsonPropertyName("malware_blocked")]
    public ulong MalwareBlocked { get; set; }

    [JsonPropertyName("trackers_blocked")]
    public ulong TrackersBlocked { get; set; }

    [JsonPropertyName("ads_blocked")]
    public ulong AdsBlocked { get; set; }

    [JsonPropertyName("adult_blocked")]
    public ulong AdultBlocked { get; set; }

    [JsonPropertyName("total_blocked")]
    public ulong TotalBlocked { get; set; }

    [JsonPropertyName("domain_count")]
    public int DomainCount { get; set; }
}

public sealed class StatusSnapshotDto
{
    [JsonPropertyName("service_version")]
    public string ServiceVersion { get; set; } = string.Empty;

    [JsonPropertyName("service_path")]
    public string ServicePath { get; set; } = string.Empty;

    [JsonPropertyName("state")]
    public string State { get; set; } = "Disconnected";

    [JsonPropertyName("generation")]
    public ulong Generation { get; set; }

    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "SmartHybrid";

    [JsonPropertyName("desired_connected")]
    public bool DesiredConnected { get; set; }

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;

    [JsonPropertyName("endpoint")]
    public string Endpoint { get; set; } = string.Empty;

    [JsonPropertyName("secondary_endpoint")]
    public string? SecondaryEndpoint { get; set; }

    [JsonPropertyName("mtu")]
    public int Mtu { get; set; }

    [JsonPropertyName("residential_ip")]
    public string ResidentialIp { get; set; } = string.Empty;

    [JsonPropertyName("anycast_ip")]
    public string AnycastIp { get; set; } = string.Empty;

    [JsonPropertyName("interface_name")]
    public string InterfaceName { get; set; } = string.Empty;

    [JsonPropertyName("rtt_ms")]
    public double RttMs { get; set; }

    [JsonPropertyName("jitter_ms")]
    public double JitterMs { get; set; }

    [JsonPropertyName("packet_loss_pct")]
    public double PacketLossPct { get; set; }

    [JsonPropertyName("kill_switch_mode")]
    public string KillSwitchMode { get; set; } = "Dynamic";

    [JsonPropertyName("kill_switch_active")]
    public bool KillSwitchActive { get; set; }

    [JsonPropertyName("reconnect_attempt")]
    public int ReconnectAttempt { get; set; }

    [JsonPropertyName("reconnect_max_attempts")]
    public int ReconnectMaxAttempts { get; set; }

    [JsonPropertyName("reconnect_next_attempt_utc")]
    public DateTimeOffset? ReconnectNextAttemptUtc { get; set; }

    [JsonPropertyName("error_code")]
    public string? ErrorCode { get; set; }

    [JsonPropertyName("error_message")]
    public string? ErrorMessage { get; set; }

    [JsonPropertyName("connected_since_utc")]
    public DateTimeOffset? ConnectedSinceUtc { get; set; }

    [JsonPropertyName("traffic")]
    public TrafficSnapshotDto Traffic { get; set; } = new();

    [JsonPropertyName("netshield")]
    public NetShieldStatsDto NetShield { get; set; } = new();

    [JsonPropertyName("timestamp_utc")]
    public DateTimeOffset TimestampUtc { get; set; }
}

public sealed class DnsConfigDto
{
    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = "DoH";

    [JsonPropertyName("primary_endpoint")]
    public string PrimaryEndpoint { get; set; } = "https://1.1.1.1/dns-query";

    [JsonPropertyName("secondary_endpoint")]
    public string SecondaryEndpoint { get; set; } = "https://9.9.9.9/dns-query";

    [JsonPropertyName("enable_ech")]
    public bool EnableEch { get; set; } = true;

    [JsonPropertyName("reject_bogons")]
    public bool RejectBogons { get; set; } = true;

    [JsonPropertyName("block_response_mode")]
    public string BlockResponseMode { get; set; } = "ZeroIP";
}

public sealed class ContentShieldConfigDto
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    [JsonPropertyName("youtube_adblock")]
    public bool YouTubeAdBlock { get; set; } = true;

    [JsonPropertyName("stealth_surrogates")]
    public bool StealthSurrogates { get; set; } = true;

    [JsonPropertyName("block_browser_doh")]
    public bool BlockBrowserDoH { get; set; } = true;
}

public sealed class DpiConfigDto
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    [JsonPropertyName("tls_record_split")]
    public bool TlsRecordSplit { get; set; } = true;

    [JsonPropertyName("sni_split_offset")]
    public int SniSplitOffset { get; set; }

    [JsonPropertyName("split_chunk_delay_ms")]
    public int SplitChunkDelayMs { get; set; } = 2;

    [JsonPropertyName("http_host_desync")]
    public bool HttpHostDesync { get; set; } = true;

    [JsonPropertyName("quic_handling")]
    public string QuicHandling { get; set; } = "DropFallback";
}

public sealed class AutoReconnectConfigDto
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    [JsonPropertyName("max_attempts")]
    public int MaxAttempts { get; set; }

    [JsonPropertyName("delay_seconds")]
    public int DelaySeconds { get; set; } = 15;
}

public sealed class SplitTunnelConfigDto
{
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "Disabled";

    [JsonPropertyName("apps")]
    public List<string> Apps { get; set; } = [];

    [JsonPropertyName("cidrs")]
    public List<string> Cidrs { get; set; } = [];

    [JsonPropertyName("domains")]
    public List<string> Domains { get; set; } = [];
}

public sealed class WireGuardProfileDto
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("type")]
    public string Type { get; set; } = "warp";

    [JsonPropertyName("raw_config_path")]
    public string? RawConfigPath { get; set; }

    [JsonPropertyName("endpoint")]
    public string? Endpoint { get; set; }

    [JsonPropertyName("mtu")]
    public int Mtu { get; set; } = 1380;

    [JsonPropertyName("obfuscated_udp")]
    public bool ObfuscatedUdp { get; set; }

    [JsonPropertyName("stealth_relay_url")]
    public string? StealthRelayUrl { get; set; }
}

public sealed class SettingsDto
{
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "SmartHybrid";

    [JsonPropertyName("kill_switch")]
    public string KillSwitch { get; set; } = "Dynamic";

    [JsonPropertyName("block_ipv6_leaks")]
    public bool BlockIpv6Leaks { get; set; } = true;

    [JsonPropertyName("allow_lan")]
    public bool AllowLan { get; set; } = true;

    [JsonPropertyName("mtu")]
    public int Mtu { get; set; } = 1380;

    [JsonPropertyName("netshield")]
    public string NetShield { get; set; } = "MalwareAdsAndTrackers";

    [JsonPropertyName("content_shield")]
    public ContentShieldConfigDto ContentShield { get; set; } = new();

    [JsonPropertyName("dns")]
    public DnsConfigDto Dns { get; set; } = new();

    [JsonPropertyName("dpi")]
    public DpiConfigDto Dpi { get; set; } = new();

    [JsonPropertyName("auto_reconnect")]
    public AutoReconnectConfigDto AutoReconnect { get; set; } = new();

    [JsonPropertyName("split_tunnel")]
    public SplitTunnelConfigDto SplitTunnel { get; set; } = new();

    [JsonPropertyName("active_profile_id")]
    public string ActiveProfileId { get; set; } = "warp-default";

    [JsonPropertyName("profiles")]
    public List<WireGuardProfileDto> Profiles { get; set; } =
    [
        new WireGuardProfileDto
        {
            Id = "warp-default",
            Name = "Cloudflare WARP (Accountless)",
            Type = "warp",
            Mtu = 1380
        }
    ];

    [JsonPropertyName("custom_direct_domains")]
    public List<string> CustomDirectDomains { get; set; } = [];

    [JsonPropertyName("start_with_windows")]
    public bool StartWithWindows { get; set; }

    [JsonPropertyName("auto_connect_on_launch")]
    public bool AutoConnectOnLaunch { get; set; }

    [JsonPropertyName("prefer_obfuscated_udp")]
    public bool PreferObfuscatedUdp { get; set; }

    [JsonPropertyName("stealth_relay_endpoint")]
    public string StealthRelayEndpoint { get; set; } = "https://cloudflare-dns.com";
}

public sealed class DomainRecordDto
{
    [JsonPropertyName("domain")]
    public string Domain { get; set; } = string.Empty;

    [JsonPropertyName("route")]
    public string Route { get; set; } = "Direct";

    [JsonPropertyName("pinned")]
    public bool Pinned { get; set; }

    [JsonPropertyName("hits")]
    public long Hits { get; set; }

    [JsonPropertyName("last_reason")]
    public string? LastReason { get; set; }

    [JsonPropertyName("updated_at_utc")]
    public DateTimeOffset UpdatedAtUtc { get; set; }
}

public sealed class LogEntryDto
{
    [JsonPropertyName("seq")]
    public ulong Seq { get; set; }

    [JsonPropertyName("timestamp_utc")]
    public DateTimeOffset TimestampUtc { get; set; }

    [JsonPropertyName("level")]
    public string Level { get; set; } = "INFO";

    [JsonPropertyName("component")]
    public string Component { get; set; } = string.Empty;

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;
}

public sealed class DoctorCheckDto
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = "PASS";

    [JsonPropertyName("detail")]
    public string Detail { get; set; } = string.Empty;

    [JsonPropertyName("duration_ms")]
    public long DurationMs { get; set; }
}

public sealed class DoctorReportDto
{
    [JsonPropertyName("generated_at_utc")]
    public DateTimeOffset GeneratedAtUtc { get; set; }

    [JsonPropertyName("healthy")]
    public bool Healthy { get; set; }

    [JsonPropertyName("checks")]
    public List<DoctorCheckDto> Checks { get; set; } = [];
}

public sealed class NetShieldUpdateResultDto
{
    [JsonPropertyName("feeds_succeeded")]
    public int FeedsSucceeded { get; set; }

    [JsonPropertyName("feeds_failed")]
    public int FeedsFailed { get; set; }

    [JsonPropertyName("domains_added")]
    public int DomainsAdded { get; set; }

    [JsonPropertyName("total_domains")]
    public int TotalDomains { get; set; }

    [JsonPropertyName("errors")]
    public List<string>? Errors { get; set; }
}

public sealed record DiscoveredApp(string Name, string ExecutablePath);
