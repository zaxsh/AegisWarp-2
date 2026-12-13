using AegisWarp.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisWarp.UI.ViewModels;

public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private readonly IAegisApiClient _api;
    private readonly CancellationTokenSource _cts = new();

    public DashboardViewModel Dashboard { get; }
    public InspectorViewModel Inspector { get; }
    public ProfilesViewModel Profiles { get; }
    public DiagnosticsViewModel Diagnostics { get; }
    public SettingsViewModel Settings { get; }

    [ObservableProperty] private string _activePage = "Dashboard";
    [ObservableProperty] private string _trayTooltip = "AegisWarp-2 — Disconnected";

    public event Action<string>? TrayTooltipChanged;

    public MainViewModel(IAegisApiClient api, Action<Action>? dispatch = null)
    {
        _api = api;
        Dashboard = new DashboardViewModel(api, new StatisticsTracker(), dispatch);
        Inspector = new InspectorViewModel(api, dispatch);
        Profiles = new ProfilesViewModel(api, dispatch);
        Diagnostics = new DiagnosticsViewModel(api, dispatch);
        Settings = new SettingsViewModel(api, dispatch);
    }

    public void StartBackgroundMonitoring()
    {
        _ = Task.Run(() => RunSseMonitorLoopAsync(_cts.Token));
        _ = Task.Run(() => RunCountdownTickLoopAsync(_cts.Token));
    }

    [RelayCommand]
    private async Task NavigateAsync(string page)
    {
        ActivePage = page;
        switch (page)
        {
            case "Inspector":
                await Inspector.RefreshAsync().ConfigureAwait(false);
                break;
            case "Profiles":
                await Profiles.LoadAsync().ConfigureAwait(false);
                break;
            case "Diagnostics":
                await Diagnostics.RefreshLogsAsync().ConfigureAwait(false);
                break;
            case "Settings":
                await Settings.LoadAsync().ConfigureAwait(false);
                break;
        }
    }

    private async Task RunCountdownTickLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                Dashboard.RefreshCountdown(DateTimeOffset.UtcNow);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task RunSseMonitorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var initial = await _api.GetStatusAsync(ct).ConfigureAwait(false);
                Dashboard.ApplySnapshot(initial);
                UpdateTrayText(initial.State, initial.Mode);

                await _api.StreamEventsAsync(snap =>
                {
                    Dashboard.ApplySnapshot(snap);
                    UpdateTrayText(snap.State, snap.Mode);
                }, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                Dashboard.ApplyServiceOffline();
                UpdateTrayText("Service Offline", string.Empty);
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    private void UpdateTrayText(string state, string mode)
    {
        var tip = string.IsNullOrEmpty(mode) ? $"AegisWarp-2 — {state}" : $"AegisWarp-2 — {state} ({mode})";
        TrayTooltip = tip;
        TrayTooltipChanged?.Invoke(tip);
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
        _api.Dispose();
    }
}
