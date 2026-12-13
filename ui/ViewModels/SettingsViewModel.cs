using AegisWarp.UI.Models;
using AegisWarp.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisWarp.UI.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly IAegisApiClient _api;
    private readonly Action<Action> _dispatch;
    private readonly Func<bool> _isStartWithWindowsEnabled;
    private SettingsDto _loaded = new();

    [ObservableProperty] private string _killSwitch = "Dynamic";
    [ObservableProperty] private bool _blockIpv6Leaks = true;
    [ObservableProperty] private bool _allowLan = true;
    [ObservableProperty] private int _mtu = 1380;

    [ObservableProperty] private string _netShield = "MalwareAdsAndTrackers";
    [ObservableProperty] private bool _contentShieldEnabled = true;
    [ObservableProperty] private bool _youTubeAdBlock = true;
    [ObservableProperty] private bool _stealthSurrogates = true;
    [ObservableProperty] private bool _blockBrowserDoH = true;
    [ObservableProperty] private string _dnsProtocol = "DoH";
    [ObservableProperty] private string _primaryDns = "https://1.1.1.1/dns-query";
    [ObservableProperty] private string _secondaryDns = "https://9.9.9.9/dns-query";
    [ObservableProperty] private bool _enableEch = true;
    [ObservableProperty] private bool _rejectBogons = true;

    [ObservableProperty] private bool _dpiEnabled = true;
    [ObservableProperty] private bool _tlsRecordSplit = true;
    [ObservableProperty] private bool _httpHostDesync = true;
    [ObservableProperty] private string _quicHandling = "DropFallback";
    [ObservableProperty] private int _splitChunkDelayMs = 2;

    [ObservableProperty] private bool _autoReconnectEnabled = true;
    [ObservableProperty] private int _autoReconnectMaxAttempts;
    [ObservableProperty] private int _autoReconnectDelaySeconds = 15;

    [ObservableProperty] private bool _startWithWindows;
    [ObservableProperty] private bool _autoConnectOnLaunch;
    [ObservableProperty] private bool _preferObfuscatedUdp;
    [ObservableProperty] private string _stealthRelayEndpoint = "https://cloudflare-dns.com";

    [ObservableProperty] private bool _isUpdatingBlocklists;
    [ObservableProperty] private string _statusMessage = string.Empty;

    public string[] KillSwitchModes { get; } = ["Off", "Dynamic", "Permanent"];
    public string[] NetShieldLevels { get; } = ["Off", "MalwareAndPhishing", "MalwareAdsAndTrackers", "MalwareAdsTrackersAndAdult"];
    public string[] DnsProtocols { get; } = ["DoH", "DoT", "DoQ", "UDP"];
    public string[] QuicModes { get; } = ["DropFallback", "PadInitial", "PassThrough"];

    public string MaxAttemptsLabel => AutoReconnectMaxAttempts == 0 ? "Unlimited (0)" : $"{AutoReconnectMaxAttempts} attempts";

    partial void OnAutoReconnectMaxAttemptsChanged(int value) => OnPropertyChanged(nameof(MaxAttemptsLabel));

    public SettingsViewModel(
        IAegisApiClient api,
        Action<Action>? dispatch = null,
        Func<bool>? isStartWithWindowsEnabled = null)
    {
        _api = api;
        _dispatch = dispatch ?? (a => a());
        _isStartWithWindowsEnabled = isStartWithWindowsEnabled ?? ServiceHelper.IsStartWithWindowsEnabled;
    }

    [RelayCommand]
    public async Task LoadAsync()
    {
        try
        {
            var s = await _api.GetSettingsAsync().ConfigureAwait(false);
            _loaded = s;
            _dispatch(() =>
            {
                KillSwitch = s.KillSwitch;
                BlockIpv6Leaks = s.BlockIpv6Leaks;
                AllowLan = s.AllowLan;
                Mtu = s.Mtu;
                NetShield = s.NetShield;
                ContentShieldEnabled = s.ContentShield.Enabled;
                YouTubeAdBlock = s.ContentShield.YouTubeAdBlock;
                StealthSurrogates = s.ContentShield.StealthSurrogates;
                BlockBrowserDoH = s.ContentShield.BlockBrowserDoH;
                DnsProtocol = s.Dns.Protocol;
                PrimaryDns = s.Dns.PrimaryEndpoint;
                SecondaryDns = s.Dns.SecondaryEndpoint;
                EnableEch = s.Dns.EnableEch;
                RejectBogons = s.Dns.RejectBogons;
                DpiEnabled = s.Dpi.Enabled;
                TlsRecordSplit = s.Dpi.TlsRecordSplit;
                HttpHostDesync = s.Dpi.HttpHostDesync;
                QuicHandling = s.Dpi.QuicHandling;
                SplitChunkDelayMs = s.Dpi.SplitChunkDelayMs;
                AutoReconnectEnabled = s.AutoReconnect.Enabled;
                AutoReconnectMaxAttempts = s.AutoReconnect.MaxAttempts;
                AutoReconnectDelaySeconds = s.AutoReconnect.DelaySeconds;
                StartWithWindows = s.StartWithWindows || _isStartWithWindowsEnabled();
                AutoConnectOnLaunch = s.AutoConnectOnLaunch;
                PreferObfuscatedUdp = s.PreferObfuscatedUdp;
                StealthRelayEndpoint = s.StealthRelayEndpoint;
                StatusMessage = "Settings synchronized from AegisWarp2Service.";
            });
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Service offline: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        try
        {
            _loaded.KillSwitch = KillSwitch;
            _loaded.BlockIpv6Leaks = BlockIpv6Leaks;
            _loaded.AllowLan = AllowLan;
            _loaded.Mtu = Math.Clamp(Mtu, 1280, 1420);
            _loaded.NetShield = NetShield;
            _loaded.ContentShield.Enabled = ContentShieldEnabled;
            _loaded.ContentShield.YouTubeAdBlock = YouTubeAdBlock;
            _loaded.ContentShield.StealthSurrogates = StealthSurrogates;
            _loaded.ContentShield.BlockBrowserDoH = BlockBrowserDoH;
            _loaded.Dns.Protocol = DnsProtocol;
            _loaded.Dns.PrimaryEndpoint = PrimaryDns.Trim();
            _loaded.Dns.SecondaryEndpoint = SecondaryDns.Trim();
            _loaded.Dns.EnableEch = EnableEch;
            _loaded.Dns.RejectBogons = RejectBogons;
            _loaded.Dpi.Enabled = DpiEnabled;
            _loaded.Dpi.TlsRecordSplit = TlsRecordSplit;
            _loaded.Dpi.HttpHostDesync = HttpHostDesync;
            _loaded.Dpi.QuicHandling = QuicHandling;
            _loaded.Dpi.SplitChunkDelayMs = Math.Clamp(SplitChunkDelayMs, 0, 50);
            _loaded.AutoReconnect.Enabled = AutoReconnectEnabled;
            _loaded.AutoReconnect.MaxAttempts = Math.Clamp(AutoReconnectMaxAttempts, 0, 20);
            _loaded.AutoReconnect.DelaySeconds = Math.Clamp(AutoReconnectDelaySeconds, 0, 60);
            _loaded.StartWithWindows = StartWithWindows;
            _loaded.AutoConnectOnLaunch = AutoConnectOnLaunch;
            _loaded.PreferObfuscatedUdp = PreferObfuscatedUdp;
            _loaded.StealthRelayEndpoint = StealthRelayEndpoint.Trim();

            _loaded = await _api.UpdateSettingsAsync(_loaded).ConfigureAwait(false);
            ServiceHelper.SetStartWithWindows(StartWithWindows);
            _dispatch(() => StatusMessage = "Settings saved and applied.");
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Failed to apply settings: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task UpdateBlocklistsAsync()
    {
        _dispatch(() =>
        {
            IsUpdatingBlocklists = true;
            StatusMessage = "Updating open-source NetShield blocklists...";
        });
        try
        {
            var res = await _api.UpdateNetShieldAsync().ConfigureAwait(false);
            _dispatch(() => StatusMessage = $"Blocklists updated: +{res.DomainsAdded} domains ({res.TotalDomains:N0} total, {res.FeedsSucceeded} feeds OK).");
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Blocklist update failed: {ex.Message}");
        }
        finally
        {
            _dispatch(() => IsUpdatingBlocklists = false);
        }
    }
}
