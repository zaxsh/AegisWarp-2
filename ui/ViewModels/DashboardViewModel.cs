using AegisWarp.UI.Models;
using AegisWarp.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisWarp.UI.ViewModels;

public sealed partial class DashboardViewModel : ObservableObject
{
    private readonly IAegisApiClient _api;
    private readonly StatisticsTracker _stats;
    private readonly Action<Action> _dispatch;
    private readonly Func<CancellationToken, Task<ServiceActionResult>> _ensureServiceRunning;
    private readonly Func<bool> _checkServiceRegistered;

    private DateTimeOffset? _reconnectNextUtc;
    private int _reconnectAttempt;
    private string? _pendingMode;

    [ObservableProperty] private bool _isServiceOnline;
    [ObservableProperty] private bool _isServiceRegistered;
    [ObservableProperty] private bool _isServiceActionInProgress;
    [ObservableProperty] private bool _showInstallServiceCard = true;
    [ObservableProperty] private bool _showVersionMismatchBanner;
    [ObservableProperty] private string _versionMismatchMessage = string.Empty;
    [ObservableProperty] private string _serviceActionStatus = string.Empty;

    [ObservableProperty] private string _state = "Disconnected";
    [ObservableProperty] private string _stateHeadline = "Service offline";
    [ObservableProperty] private string _selectedMode = "SmartHybrid";
    [ObservableProperty] private bool _isConnected;
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private string _connectButtonText = "Install & Connect";
    [ObservableProperty] private string _installButtonText = "Install & start service";
    [ObservableProperty] private string _serviceBannerTitle = "Protection service is not installed";
    [ObservableProperty] private string _serviceBannerBody = "AegisWarp2Service handles the Wintun adapter and WFP kill switch. Click Install & Connect to register and start it.";
    [ObservableProperty] private string _statusAccent = "#64748B";

    [ObservableProperty] private string _protocolDisplay = "Idle";
    [ObservableProperty] private string _endpointDisplay = "--";
    [ObservableProperty] private string _mtuDisplay = "--";
    [ObservableProperty] private string _killSwitchDisplay = "Standby";
    [ObservableProperty] private string _ipIdentityLabel = "Residential IP";
    [ObservableProperty] private string _ipAddressDisplay = "--";
    [ObservableProperty] private string _interfaceDisplay = "Standby";
    [ObservableProperty] private string _reconnectCountdownDisplay = string.Empty;
    [ObservableProperty] private bool _hasReconnectCountdown;

    [ObservableProperty] private string _rxSpeedDisplay = "0 B/s";
    [ObservableProperty] private string _txSpeedDisplay = "0 B/s";
    [ObservableProperty] private string _rxTotalDisplay = "0 B";
    [ObservableProperty] private string _txTotalDisplay = "0 B";
    [ObservableProperty] private IReadOnlyList<SparklinePoint> _sparklinePoints = [];

    [ObservableProperty] private string _pingDisplay = "--";
    [ObservableProperty] private string _jitterDisplay = "--";
    [ObservableProperty] private string _lossDisplay = "--";

    [ObservableProperty] private ulong _malwareBlocked;
    [ObservableProperty] private ulong _trackersBlocked;
    [ObservableProperty] private ulong _adsBlocked;
    [ObservableProperty] private ulong _totalBlocked;

    [ObservableProperty] private bool _errorBannerVisible;
    [ObservableProperty] private string _errorMessage = string.Empty;

    public bool CanToggleConnection => !IsBusy && !IsServiceActionInProgress;
    public bool HasServiceActionStatus => !string.IsNullOrWhiteSpace(ServiceActionStatus);

    public string ModeDescription => SelectedMode switch
    {
        "ZeroVpnIpAccelerator" => "Keeps your residential ISP IP for every site; uses encrypted DNS, NetShield, and local DPI bypass only.",
        "FullAnycastPrivacy" => "Routes all traffic through WireGuard/WARP with strict WFP kill-switch and IPv6/DNS leak protection.",
        _ => "Keeps banking, gaming, and streaming on your native ISP IP while automatically healing blocked domains."
    };

    public string SelectedModeDisplay => SelectedMode switch
    {
        "ZeroVpnIpAccelerator" => "Zero-VPN-IP",
        "FullAnycastPrivacy" => "Full Anycast",
        _ => "Smart Hybrid"
    };

    partial void OnIsBusyChanged(bool value) => OnPropertyChanged(nameof(CanToggleConnection));
    partial void OnIsServiceActionInProgressChanged(bool value) => OnPropertyChanged(nameof(CanToggleConnection));
    partial void OnServiceActionStatusChanged(string value) => OnPropertyChanged(nameof(HasServiceActionStatus));
    partial void OnSelectedModeChanged(string value)
    {
        OnPropertyChanged(nameof(ModeDescription));
        OnPropertyChanged(nameof(SelectedModeDisplay));
    }

    public DashboardViewModel(
        IAegisApiClient api,
        StatisticsTracker? stats = null,
        Action<Action>? dispatch = null,
        Func<CancellationToken, Task<ServiceActionResult>>? ensureServiceRunning = null,
        Func<bool>? isServiceRegistered = null)
    {
        _api = api;
        _stats = stats ?? new StatisticsTracker();
        _dispatch = dispatch ?? (a => a());
        _ensureServiceRunning = ensureServiceRunning ?? ServiceHelper.EnsureServiceRunningElevatedAsync;
        _checkServiceRegistered = isServiceRegistered ?? ServiceHelper.IsServiceRegistered;
        RefreshOfflineServiceCopy();
    }

    public static string FormatReconnectCountdown(int attempt, DateTimeOffset? nextAttemptUtc, DateTimeOffset nowUtc)
    {
        if (attempt <= 0 || nextAttemptUtc is null)
        {
            return string.Empty;
        }
        var remaining = (int)Math.Ceiling((nextAttemptUtc.Value - nowUtc).TotalSeconds);
        if (remaining < 0)
        {
            remaining = 0;
        }
        return $"Retry #{attempt} · next in {remaining}s";
    }

    private void RefreshOfflineServiceCopy()
    {
        var registered = _checkServiceRegistered();
        IsServiceRegistered = registered;
        if (IsServiceActionInProgress)
        {
            StateHeadline = registered ? "Starting service..." : "Installing service...";
            ConnectButtonText = registered ? "Starting..." : "Installing...";
            InstallButtonText = registered ? "Starting..." : "Installing...";
            return;
        }

        StateHeadline = registered ? "Service stopped" : "Service not installed";
        ConnectButtonText = registered ? "Start & Connect" : "Install & Connect";
        InstallButtonText = registered ? "Start service" : "Install & start service";
        ServiceBannerTitle = registered
            ? "AegisWarp2Service is stopped"
            : "AegisWarp2Service is not installed";
        ServiceBannerBody = registered
            ? "Start the background protection service to open the Wintun tunnel and connect."
            : "Install and start the local background service once so AegisWarp can manage Wintun and WFP safely.";
    }

    public void ApplyServiceOffline()
    {
        _dispatch(() =>
        {
            IsServiceOnline = false;
            ShowInstallServiceCard = true;
            State = "Service Offline";
            IsConnected = false;
            IsBusy = false;
            StatusAccent = "#64748B";
            HasReconnectCountdown = false;
            ReconnectCountdownDisplay = string.Empty;
            PingDisplay = "--";
            JitterDisplay = "--";
            LossDisplay = "--";
            ProtocolDisplay = "Idle";
            EndpointDisplay = "--";
            MtuDisplay = "--";
            KillSwitchDisplay = "Standby";
            RefreshOfflineServiceCopy();
        });
    }

    public void ApplySnapshot(StatusSnapshotDto snap, DateTimeOffset? nowOverride = null)
    {
        var now = nowOverride ?? DateTimeOffset.UtcNow;

        IReadOnlyList<SparklinePoint> points;
        double rxRate;
        double txRate;
        if (snap.Traffic.Sparkline.Count > 0)
        {
            // Server-authoritative EWMA and 120-sample sparkline already computed in Go core:
            // skip duplicate client-side tracker allocation/computation on every 1s SSE event.
            points = snap.Traffic.Sparkline.Select(s => new SparklinePoint(s.RxBytesPerSec, s.TxBytesPerSec)).ToArray();
            rxRate = snap.Traffic.RxBytesPerSec;
            txRate = snap.Traffic.TxBytesPerSec;
        }
        else
        {
            var traffic = _stats.Record(snap.Traffic.BytesRx, snap.Traffic.BytesTx, now);
            points = traffic.Sparkline;
            rxRate = snap.Traffic.RxBytesPerSec > 0 ? snap.Traffic.RxBytesPerSec : traffic.RxBytesPerSec;
            txRate = snap.Traffic.TxBytesPerSec > 0 ? snap.Traffic.TxBytesPerSec : traffic.TxBytesPerSec;
        }

        _dispatch(() =>
        {
            IsServiceOnline = true;
            IsServiceRegistered = true;
            ShowInstallServiceCard = false;
            if (!IsServiceActionInProgress)
            {
                ServiceActionStatus = string.Empty;
            }

            if (!string.IsNullOrWhiteSpace(snap.ServiceVersion) &&
                !string.Equals(snap.ServiceVersion, ServiceHelper.UiVersion, StringComparison.OrdinalIgnoreCase))
            {
                ShowVersionMismatchBanner = true;
                VersionMismatchMessage = $"Service v{snap.ServiceVersion} ({snap.ServicePath}) differs from UI v{ServiceHelper.UiVersion}. Run Update-Install.ps1 to synchronize.";
            }
            else
            {
                ShowVersionMismatchBanner = false;
                VersionMismatchMessage = string.Empty;
            }

            State = snap.State;
            SelectedMode = string.IsNullOrWhiteSpace(snap.Mode) ? "SmartHybrid" : snap.Mode;
            IsConnected = string.Equals(snap.State, "Connected", StringComparison.OrdinalIgnoreCase);
            IsBusy = snap.State is "Probing" or "Connecting" or "Disconnecting";

            StateHeadline = snap.State switch
            {
                "Connected" => "Protected",
                "Probing" => "Probing endpoints...",
                "Connecting" => "Connecting...",
                "Failover" => "Reconnecting",
                "Disconnecting" => "Disconnecting...",
                "Degraded" => "Attention required",
                "RecoveryRequired" => "Recovery required",
                _ => "Disconnected"
            };

            ConnectButtonText = snap.State switch
            {
                "Connected" => "Disconnect",
                "Probing" or "Connecting" => "Connecting...",
                "Failover" => "Cancel retry",
                "Disconnecting" => "Disconnecting...",
                _ => "Connect"
            };

            StatusAccent = snap.State switch
            {
                "Connected" => "#22C55E",
                "Probing" or "Connecting" or "Failover" => "#D97706",
                "Degraded" or "RecoveryRequired" => "#EF4444",
                _ => "#64748B"
            };

            ProtocolDisplay = string.IsNullOrWhiteSpace(snap.Protocol) ? "Idle" : snap.Protocol;
            EndpointDisplay = string.IsNullOrWhiteSpace(snap.Endpoint) ? "--" : snap.Endpoint;
            MtuDisplay = snap.Mtu > 0 ? $"{snap.Mtu}" : "--";
            KillSwitchDisplay = snap.KillSwitchActive
                ? $"Active ({snap.KillSwitchMode})"
                : (string.Equals(snap.KillSwitchMode, "Off", StringComparison.OrdinalIgnoreCase) ? "Off" : $"Standby ({snap.KillSwitchMode})");

            if (string.Equals(SelectedMode, "FullAnycastPrivacy", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(snap.AnycastIp))
            {
                IpIdentityLabel = "Anycast IP";
                IpAddressDisplay = snap.AnycastIp;
            }
            else if (!string.IsNullOrWhiteSpace(snap.ResidentialIp))
            {
                IpIdentityLabel = "Residential IP";
                IpAddressDisplay = snap.ResidentialIp;
            }
            else
            {
                IpIdentityLabel = "Local IP";
                IpAddressDisplay = "--";
            }

            InterfaceDisplay = string.IsNullOrWhiteSpace(snap.InterfaceName) ? "Standby" : snap.InterfaceName;

            _reconnectAttempt = snap.ReconnectAttempt;
            _reconnectNextUtc = snap.ReconnectNextAttemptUtc;
            RefreshCountdownCore(now);

            RxSpeedDisplay = StatisticsTracker.FormatBytesPerSec(rxRate);
            TxSpeedDisplay = StatisticsTracker.FormatBytesPerSec(txRate);
            RxTotalDisplay = StatisticsTracker.FormatBytes(snap.Traffic.BytesRx);
            TxTotalDisplay = StatisticsTracker.FormatBytes(snap.Traffic.BytesTx);
            SparklinePoints = points;

            PingDisplay = StatisticsTracker.FormatRtt(snap.RttMs);
            JitterDisplay = StatisticsTracker.FormatJitter(snap.JitterMs, snap.RttMs);
            LossDisplay = StatisticsTracker.FormatPacketLoss(snap.PacketLossPct, snap.RttMs);

            MalwareBlocked = snap.NetShield.MalwareBlocked;
            TrackersBlocked = snap.NetShield.TrackersBlocked;
            AdsBlocked = snap.NetShield.AdsBlocked;
            TotalBlocked = snap.NetShield.TotalBlocked;

            ErrorBannerVisible = !string.IsNullOrWhiteSpace(snap.ErrorMessage);
            ErrorMessage = snap.ErrorMessage ?? string.Empty;
        });
    }

    public void RefreshCountdown(DateTimeOffset nowUtc)
    {
        _dispatch(() => RefreshCountdownCore(nowUtc));
    }

    private void RefreshCountdownCore(DateTimeOffset nowUtc)
    {
        var formatted = FormatReconnectCountdown(_reconnectAttempt, _reconnectNextUtc, nowUtc);
        ReconnectCountdownDisplay = formatted;
        HasReconnectCountdown = !string.IsNullOrEmpty(formatted);
    }

    [RelayCommand]
    private async Task ToggleConnectionAsync()
    {
        if (IsServiceActionInProgress)
        {
            return;
        }

        // If service is not yet installed/running, bootstrap it elevated and connect automatically.
        if (!IsServiceOnline)
        {
            var ready = await BootstrapServiceAsync().ConfigureAwait(false);
            if (!ready)
            {
                return;
            }

            try
            {
                if (!string.IsNullOrWhiteSpace(_pendingMode))
                {
                    var modeToApply = _pendingMode;
                    _pendingMode = null;
                    var modeSnap = await _api.SetModeAsync(modeToApply).ConfigureAwait(false);
                    ApplySnapshot(modeSnap);
                }

                var snap = await _api.ConnectAsync().ConfigureAwait(false);
                ApplySnapshot(snap);
            }
            catch (Exception ex)
            {
                _dispatch(() =>
                {
                    ErrorBannerVisible = true;
                    ErrorMessage = ex.Message;
                });
            }
            return;
        }

        try
        {
            StatusSnapshotDto snap = (IsConnected || State is "Probing" or "Connecting" or "Failover" or "Degraded")
                ? await _api.DisconnectAsync().ConfigureAwait(false)
                : await _api.ConnectAsync().ConfigureAwait(false);
            ApplySnapshot(snap);
        }
        catch (Exception ex)
        {
            _dispatch(() =>
            {
                ErrorBannerVisible = true;
                ErrorMessage = ex.Message;
            });
        }
    }

    [RelayCommand]
    private async Task SelectModeAsync(string mode)
    {
        if (string.IsNullOrWhiteSpace(mode))
        {
            return;
        }

        if (!IsServiceOnline)
        {
            _pendingMode = mode;
            _dispatch(() => SelectedMode = mode);
            return;
        }

        try
        {
            var snap = await _api.SetModeAsync(mode).ConfigureAwait(false);
            ApplySnapshot(snap);
        }
        catch (Exception ex)
        {
            _dispatch(() =>
            {
                ErrorBannerVisible = true;
                ErrorMessage = ex.Message;
            });
        }
    }

    [RelayCommand]
    private async Task InstallServiceAsync()
    {
        if (IsServiceActionInProgress)
        {
            return;
        }
        await BootstrapServiceAsync().ConfigureAwait(false);
    }

    private async Task<bool> BootstrapServiceAsync()
    {
        _dispatch(() =>
        {
            IsServiceActionInProgress = true;
            ErrorBannerVisible = false;
            ErrorMessage = string.Empty;
            ServiceActionStatus = "Requesting administrator permission to start AegisWarp2Service...";
            RefreshOfflineServiceCopy();
        });

        try
        {
            var result = await _ensureServiceRunning(CancellationToken.None).ConfigureAwait(false);
            if (!result.Succeeded)
            {
                _dispatch(() =>
                {
                    ServiceActionStatus = result.Message;
                    ErrorBannerVisible = true;
                    ErrorMessage = result.Message;
                });
                return false;
            }

            _dispatch(() => ServiceActionStatus = "Service started. Waiting for IPC channel...");

            // Wait up to 8 seconds for the Named Pipe server to begin accepting requests.
            for (var attempt = 0; attempt < 20; attempt++)
            {
                try
                {
                    var snap = await _api.GetStatusAsync().ConfigureAwait(false);
                    ApplySnapshot(snap);
                    _dispatch(() => ServiceActionStatus = string.Empty);
                    return true;
                }
                catch
                {
                    await Task.Delay(400).ConfigureAwait(false);
                }
            }

            const string timeoutMsg = "AegisWarp2Service started, but the local IPC pipe did not respond in time. Check Diagnostics for details.";
            _dispatch(() =>
            {
                ServiceActionStatus = timeoutMsg;
                ErrorBannerVisible = true;
                ErrorMessage = timeoutMsg;
            });
            return false;
        }
        finally
        {
            _dispatch(() =>
            {
                IsServiceActionInProgress = false;
                if (!IsServiceOnline)
                {
                    RefreshOfflineServiceCopy();
                }
            });
        }
    }
}
