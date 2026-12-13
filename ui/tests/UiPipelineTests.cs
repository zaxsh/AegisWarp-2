using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using AegisWarp.UI.Models;
using AegisWarp.UI.Services;
using AegisWarp.UI.ViewModels;
using Xunit;

namespace AegisWarp.UI.Tests;

public sealed class UiPipelineTests
{
    private static readonly string[] AllPages = ["Dashboard", "Inspector", "Profiles", "Diagnostics", "Settings"];
    private sealed class FakeApiClient : IAegisApiClient
    {
        public string? LastModeRequested { get; private set; }
        public bool Connected { get; private set; }

        public Task<StatusSnapshotDto> GetStatusAsync(CancellationToken ct = default)
            => Task.FromResult(new StatusSnapshotDto { State = Connected ? "Connected" : "Disconnected", Mode = LastModeRequested ?? "SmartHybrid" });

        public Task<StatusSnapshotDto> ConnectAsync(CancellationToken ct = default)
        {
            Connected = true;
            return GetStatusAsync(ct);
        }

        public Task<StatusSnapshotDto> DisconnectAsync(CancellationToken ct = default)
        {
            Connected = false;
            return GetStatusAsync(ct);
        }

        public Task<StatusSnapshotDto> SetModeAsync(string mode, CancellationToken ct = default)
        {
            LastModeRequested = mode;
            return GetStatusAsync(ct);
        }

        public Task<SettingsDto> GetSettingsAsync(CancellationToken ct = default) => Task.FromResult(new SettingsDto());
        public Task<SettingsDto> UpdateSettingsAsync(SettingsDto settings, CancellationToken ct = default) => Task.FromResult(settings);
        public Task<List<DomainRecordDto>> GetDomainsAsync(CancellationToken ct = default) => Task.FromResult(new List<DomainRecordDto>());
        public Task SetDomainOverrideAsync(string domain, string route, CancellationToken ct = default) => Task.CompletedTask;
        public Task WipeDomainCacheAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task<NetShieldUpdateResultDto> UpdateNetShieldAsync(CancellationToken ct = default) => Task.FromResult(new NetShieldUpdateResultDto());
        public Task<List<LogEntryDto>> GetLogsAsync(CancellationToken ct = default) => Task.FromResult(new List<LogEntryDto>());
        public Task ClearLogsAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task<StatusSnapshotDto> RestoreInternetAsync(CancellationToken ct = default) => GetStatusAsync(ct);
        public Task<DoctorReportDto> RunDoctorAsync(CancellationToken ct = default) => Task.FromResult(new DoctorReportDto { Healthy = true });
        public Task StreamEventsAsync(Action<StatusSnapshotDto> onStatus, CancellationToken ct) => Task.CompletedTask;
        public void Dispose() { }
    }

    [Fact]
    public void StatisticsTrackerMonotonicRebaseEwmaStaleDecayAnd120Ring()
    {
        var tracker = new StatisticsTracker();
        var t0 = new DateTimeOffset(2026, 12, 11, 12, 0, 0, TimeSpan.Zero);

        var init = tracker.Record(1000, 500, t0);
        Assert.Equal(0, init.RxBytesPerSec);
        Assert.Single(init.Sparkline);

        // +1000 B in 1.0s => instant=1000, EWMA alpha=0.4 => 400 B/s.
        var s1 = tracker.Record(2000, 1500, t0.AddSeconds(1));
        Assert.Equal(400.0, s1.RxBytesPerSec, precision: 4);
        Assert.Equal(400.0, s1.TxBytesPerSec, precision: 4);

        // Clamp dt >= 0.05s on rapid duplicate ticks (should not divide by zero or Infinity).
        var sFast = tracker.Record(2100, 1550, t0.AddSeconds(1).AddMilliseconds(1));
        Assert.False(double.IsNaN(sFast.RxBytesPerSec));
        Assert.False(double.IsInfinity(sFast.RxBytesPerSec));

        // Service restart counter reset (cumulativeRx drops below lastRx) => rebase cleanly to 0 B/s without underflow!
        var sRebase = tracker.Record(120, 60, t0.AddSeconds(2));
        Assert.Equal(0.0, sRebase.RxBytesPerSec);
        Assert.Equal(120UL, sRebase.TotalRxBytes);

        // Push 160 samples => sparkline length stays capped at exact 120.
        var cur = t0.AddSeconds(3);
        ComputedTrafficStats last = sRebase;
        for (var i = 1; i <= 160; i++)
        {
            last = tracker.Record(120UL + (ulong)(i * 2048), 60UL + (ulong)(i * 1024), cur);
            cur = cur.AddSeconds(1);
        }
        Assert.Equal(StatisticsTracker.MaxSparklineSamples, last.Sparkline.Count);
        Assert.True(last.RxBytesPerSec > 0);

        // 5+ seconds of zero byte delta => stale decay to exact 0 B/s!
        var sStale = tracker.Record(last.TotalRxBytes, last.TotalTxBytes, cur.AddSeconds(6));
        Assert.Equal(0.0, sStale.RxBytesPerSec);
        Assert.Equal(0.0, sStale.TxBytesPerSec);
    }

    [Fact]
    public void StatisticsTrackerFormatsZeroRttAsDoubleDash()
    {
        Assert.Equal("--", StatisticsTracker.FormatRtt(0));
        Assert.Equal("--", StatisticsTracker.FormatRtt(-1));
        Assert.Equal("14.3 ms", StatisticsTracker.FormatRtt(14.32));
    }

    [Fact]
    public void DashboardViewModelFormatsRetryCountdownAndZeroRttDash()
    {
        using var api = new FakeApiClient();
        var vm = new DashboardViewModel(api);
        var now = new DateTimeOffset(2026, 12, 11, 12, 0, 0, TimeSpan.Zero);

        var snap = new StatusSnapshotDto
        {
            ServiceVersion = ServiceHelper.UiVersion,
            State = "Failover",
            Mode = "SmartHybrid",
            InterfaceName = "Wi-Fi",
            RttMs = 0,
            ReconnectAttempt = 4,
            ReconnectNextAttemptUtc = now.AddSeconds(15),
            NetShield = new NetShieldStatsDto { MalwareBlocked = 2, TrackersBlocked = 9, AdsBlocked = 14, TotalBlocked = 25 }
        };

        vm.ApplySnapshot(snap, now);

        Assert.True(vm.IsServiceOnline);
        Assert.False(vm.ShowInstallServiceCard);
        Assert.False(vm.ShowVersionMismatchBanner);
        Assert.Equal("--", vm.PingDisplay);
        Assert.True(vm.HasReconnectCountdown);
        Assert.Equal("Retry #4 · next in 15s", vm.ReconnectCountdownDisplay);
        Assert.Equal(9UL, vm.TrackersBlocked);

        // Tick 6 seconds forward => countdown updates live to 9s!
        vm.RefreshCountdown(now.AddSeconds(6));
        Assert.Equal("Retry #4 · next in 9s", vm.ReconnectCountdownDisplay);
    }

    [Fact]
    public void DashboardViewModelFormatsZeroJitterAndFullPacketLossCorrectly()
    {
        using var api = new FakeApiClient();
        var vm = new DashboardViewModel(api);

        // Connected with valid RTT and exact 0.0 ms jitter + 0% loss -> must NOT display "--" for jitter!
        vm.ApplySnapshot(new StatusSnapshotDto
        {
            ServiceVersion = ServiceHelper.UiVersion,
            State = "Connected",
            Mode = "ZeroVpnIpAccelerator",
            RttMs = 12.4,
            JitterMs = 0.0,
            PacketLossPct = 0.0
        });
        Assert.Equal("12.4 ms", vm.PingDisplay);
        Assert.Equal("0.0 ms", vm.JitterDisplay);
        Assert.Equal("0%", vm.LossDisplay);

        // Connected with 100% packet loss -> Ping/Jitter "--", Loss "100%".
        vm.ApplySnapshot(new StatusSnapshotDto
        {
            ServiceVersion = ServiceHelper.UiVersion,
            State = "Connected",
            Mode = "ZeroVpnIpAccelerator",
            RttMs = 0.0,
            JitterMs = 0.0,
            PacketLossPct = 100.0
        });
        Assert.Equal("--", vm.PingDisplay);
        Assert.Equal("--", vm.JitterDisplay);
        Assert.Equal("100%", vm.LossDisplay);

        // Connected with live RTT, jitter, and partial packet loss.
        vm.ApplySnapshot(new StatusSnapshotDto
        {
            ServiceVersion = ServiceHelper.UiVersion,
            State = "Connected",
            Mode = "SmartHybrid",
            RttMs = 18.6,
            JitterMs = 2.3,
            PacketLossPct = 10.0
        });
        Assert.Equal("18.6 ms", vm.PingDisplay);
        Assert.Equal("2.3 ms", vm.JitterDisplay);
        Assert.Equal("10%", vm.LossDisplay);
    }

    [Fact]
    public void DashboardViewModelShowsVersionMismatchBannerWithoutBlocking()
    {
        using var api = new FakeApiClient();
        var vm = new DashboardViewModel(api);
        vm.ApplySnapshot(new StatusSnapshotDto
        {
            ServiceVersion = "2.1.0-next",
            ServicePath = @"C:\Program Files\AegisWarp2\aegiswarp-core.exe",
            State = "Connected"
        });

        Assert.True(vm.IsServiceOnline);
        Assert.True(vm.IsConnected);
        Assert.True(vm.ShowVersionMismatchBanner);
        Assert.Contains("2.1.0-next", vm.VersionMismatchMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DashboardToggleConnectionBootstrapsOfflineServiceAndConnects()
    {
        using var api = new FakeApiClient();
        var bootstrapCalled = false;
        var vm = new DashboardViewModel(
            api,
            ensureServiceRunning: _ =>
            {
                bootstrapCalled = true;
                return Task.FromResult(new ServiceActionResult(true, "AegisWarp2Service is running."));
            },
            isServiceRegistered: () => false);

        vm.ApplyServiceOffline();
        Assert.False(vm.IsServiceOnline);
        Assert.True(vm.CanToggleConnection);
        Assert.Equal("Install & Connect", vm.ConnectButtonText);

        // Selecting a mode while offline queues it for immediate application once service starts.
        await vm.SelectModeCommand.ExecuteAsync("FullAnycastPrivacy");
        Assert.Equal("FullAnycastPrivacy", vm.SelectedMode);

        await vm.ToggleConnectionCommand.ExecuteAsync(null);

        Assert.True(bootstrapCalled);
        Assert.True(vm.IsServiceOnline);
        Assert.True(vm.IsConnected);
        Assert.Equal("FullAnycastPrivacy", api.LastModeRequested);
        Assert.False(vm.ErrorBannerVisible);
    }

    [Fact]
    public async Task DashboardToggleConnectionSurfacesBootstrapErrorClearly()
    {
        using var api = new FakeApiClient();
        var vm = new DashboardViewModel(
            api,
            ensureServiceRunning: _ => Task.FromResult(new ServiceActionResult(false, "UAC prompt cancelled.")),
            isServiceRegistered: () => true);

        vm.ApplyServiceOffline();
        Assert.Equal("Start & Connect", vm.ConnectButtonText);

        await vm.ToggleConnectionCommand.ExecuteAsync(null);

        Assert.False(vm.IsServiceOnline);
        Assert.True(vm.ErrorBannerVisible);
        Assert.Contains("UAC prompt cancelled.", vm.ErrorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void AllFiveViewsLoadMeasureAndRenderWithoutXamlErrors()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                if (Application.Current is null)
                {
                    var app = new App();
                    app.InitializeComponent();
                }

                using var api = new FakeApiClient();
                var vm = new MainViewModel(api, a => a());

                // Seed realistic connected snapshot & sample rows to exercise every DataTemplate and converter.
                var sparkline = Enumerable.Range(0, 60)
                    .Select(i => new SparklineSampleDto
                    {
                        RxBytesPerSec = 120_000 + Math.Sin(i * 0.25) * 90_000 + (i % 7) * 18_000,
                        TxBytesPerSec = 35_000 + Math.Cos(i * 0.3) * 15_000
                    })
                    .ToList();

                vm.Dashboard.ApplySnapshot(new StatusSnapshotDto
                {
                    ServiceVersion = ServiceHelper.UiVersion,
                    State = "Connected",
                    Mode = "SmartHybrid",
                    Protocol = "WireGuardUDP",
                    Endpoint = "162.159.193.1:500",
                    Mtu = 1280,
                    ResidentialIp = "192.168.1.42",
                    InterfaceName = "Wi-Fi",
                    RttMs = 14.2,
                    JitterMs = 1.4,
                    PacketLossPct = 0,
                    KillSwitchMode = "Dynamic",
                    KillSwitchActive = false,
                    Traffic = new TrafficSnapshotDto
                    {
                        BytesRx = 48_234_560,
                        BytesTx = 6_412_890,
                        RxBytesPerSec = 245_760,
                        TxBytesPerSec = 42_100,
                        Sparkline = sparkline
                    },
                    NetShield = new NetShieldStatsDto
                    {
                        MalwareBlocked = 3,
                        TrackersBlocked = 27,
                        AdsBlocked = 41,
                        TotalBlocked = 71
                    }
                });

                vm.Inspector.FilteredDomains.Add(new DomainRecordDto { Domain = "garantibbva.com.tr", Route = "Direct", Pinned = true, Hits = 12 });
                vm.Inspector.FilteredDomains.Add(new DomainRecordDto { Domain = "discord.com", Route = "DpiBypass", Pinned = false, Hits = 48 });
                vm.Inspector.FilteredDomains.Add(new DomainRecordDto { Domain = "cloudflare.com", Route = "AnycastTunnel", Pinned = false, Hits = 9 });
                vm.Inspector.HasDomains = true;
                vm.Inspector.StatusMessage = "3 domain(s) tracked in Smart Router.";

                vm.Profiles.Profiles.Add(new WireGuardProfileDto { Id = "warp-default", Name = "Cloudflare WARP", Type = "warp", Mtu = 1280 });
                vm.Profiles.Profiles.Add(new WireGuardProfileDto { Id = "wg-home", Name = "Home WireGuard", Type = "wireguard", Mtu = 1380 });
                vm.Profiles.ActiveProfileId = "warp-default";
                vm.Profiles.SplitApps.Add(@"C:\Program Files\Mozilla Firefox\firefox.exe");
                vm.Profiles.SplitCidrs.Add("192.168.10.0/24");
                vm.Profiles.SplitDomains.Add("corp.internal.example");

                vm.Diagnostics.DoctorChecks.Add(new DoctorCheckDto { Status = "PASS", Name = "Base Filtering Engine (BFE)", DurationMs = 3, Detail = "BFE service is SERVICE_RUNNING" });
                vm.Diagnostics.DoctorChecks.Add(new DoctorCheckDto { Status = "PASS", Name = "Native WFP Engine (aegis_wfp.dll)", DurationMs = 2, Detail = "Loaded ABI v2 (8/8 exports verified)" });
                vm.Diagnostics.Logs.Add(new LogEntryDto { TimestampUtc = DateTimeOffset.UtcNow, Level = "INFO", Component = "fsm", Message = "Session connected (mode=SmartHybrid)" });

                using var win = new MainWindow(vm);
                win.WindowStartupLocation = WindowStartupLocation.Manual;
                win.Left = -20000;
                win.Top = -20000;
                win.ShowActivated = false;
                win.Show();

                var captureDir = Environment.GetEnvironmentVariable("AEGIS_CAPTURE_DIR");
                foreach (var page in AllPages)
                {
                    vm.ActivePage = page;
                    win.UpdateLayout();

                    if (!string.IsNullOrWhiteSpace(captureDir))
                    {
                        Directory.CreateDirectory(captureDir);
                        var target = (FrameworkElement)win.Content;
                        target.Measure(new Size(880, 610));
                        target.Arrange(new Rect(0, 0, 880, 610));
                        target.UpdateLayout();

                        var rtb = new RenderTargetBitmap(880, 610, 96, 96, PixelFormats.Pbgra32);
                        rtb.Render(target);
                        var enc = new PngBitmapEncoder();
                        enc.Frames.Add(BitmapFrame.Create(rtb));
                        using var fs = File.Create(Path.Combine(captureDir, $"view-{page.ToLowerInvariant()}.png"));
                        enc.Save(fs);
                    }
                }

                win.PrepareForExit();
                win.Close();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        Assert.Null(failure);
    }

    [Fact]
    public void StatusSnapshotDtoDeserializesExactGoCoreJsonContract()
    {
        const string goJson = """
        {
          "service_version": "2.0.0",
          "service_path": "C:\\App\\aegiswarp-core.exe",
          "state": "Connected",
          "generation": 5,
          "mode": "FullAnycastPrivacy",
          "desired_connected": true,
          "protocol": "WireGuardUDP",
          "endpoint": "162.159.192.1:2408",
          "mtu": 1280,
          "residential_ip": "192.168.1.50",
          "anycast_ip": "172.16.0.2",
          "interface_name": "Ethernet",
          "rtt_ms": 18.4,
          "jitter_ms": 1.2,
          "packet_loss_pct": 0,
          "kill_switch_mode": "Dynamic",
          "kill_switch_active": true,
          "reconnect_attempt": 0,
          "reconnect_max_attempts": 0,
          "traffic": {
            "bytes_rx": 1048576,
            "bytes_tx": 524288,
            "rx_bps": 4096,
            "tx_bps": 2048,
            "sparkline": [{"rx_bps": 4096, "tx_bps": 2048}]
          },
          "netshield": {
            "malware_blocked": 1,
            "trackers_blocked": 3,
            "ads_blocked": 5,
            "adult_blocked": 0,
            "total_blocked": 9,
            "domain_count": 100064
          }
        }
        """;

        var dto = JsonSerializer.Deserialize<StatusSnapshotDto>(goJson);
        Assert.NotNull(dto);
        Assert.Equal("Connected", dto!.State);
        Assert.Equal("FullAnycastPrivacy", dto.Mode);
        Assert.Equal("162.159.192.1:2408", dto.Endpoint);
        Assert.Equal(18.4, dto.RttMs);
        Assert.Equal(1048576UL, dto.Traffic.BytesRx);
        Assert.Single(dto.Traffic.Sparkline);
        Assert.Equal(3UL, dto.NetShield.TrackersBlocked);
    }

    [Fact]
    public void SettingsDtoDeserializesContentShieldContract()
    {
        const string settingsJson = """
        {
          "mode": "SmartHybrid",
          "netshield": "MalwareAdsAndTrackers",
          "content_shield": {
            "enabled": true,
            "youtube_adblock": true,
            "stealth_surrogates": true,
            "block_browser_doh": true
          }
        }
        """;

        var dto = JsonSerializer.Deserialize<SettingsDto>(settingsJson);
        Assert.NotNull(dto);
        Assert.True(dto!.ContentShield.Enabled);
        Assert.True(dto.ContentShield.YouTubeAdBlock);
        Assert.True(dto.ContentShield.StealthSurrogates);
        Assert.True(dto.ContentShield.BlockBrowserDoH);
    }

    [Fact]
    public async Task SettingsViewModelReconcilesInstallerAutostartRegistryFlag()
    {
        using var api = new FakeApiClient();
        // Installer autostart task writes HKCU\...\Run\AegisWarp2 while default config.json has StartWithWindows=false.
        var vm = new SettingsViewModel(api, dispatch: null, isStartWithWindowsEnabled: () => true);

        await vm.LoadAsync();

        Assert.True(vm.StartWithWindows);
    }
}
