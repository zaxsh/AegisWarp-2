using System.Collections.ObjectModel;
using AegisWarp.UI.Models;
using AegisWarp.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisWarp.UI.ViewModels;

public sealed partial class InspectorViewModel : ObservableObject
{
    private readonly IAegisApiClient _api;
    private readonly Action<Action> _dispatch;
    private List<DomainRecordDto> _allDomains = [];

    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private string _manualDomainInput = string.Empty;
    [ObservableProperty] private string _manualRouteSelection = "Direct";
    [ObservableProperty] private string _statusMessage = string.Empty;
    [ObservableProperty] private bool _hasDomains;

    public ObservableCollection<DomainRecordDto> FilteredDomains { get; } = [];
    public string[] AvailableRoutes { get; } = ["Auto", "Direct", "DpiBypass", "AnycastTunnel"];

    public InspectorViewModel(IAegisApiClient api, Action<Action>? dispatch = null)
    {
        _api = api;
        _dispatch = dispatch ?? (a => a());
    }

    partial void OnSearchQueryChanged(string value) => ApplyFilter();

    [RelayCommand]
    public async Task RefreshAsync()
    {
        try
        {
            var list = await _api.GetDomainsAsync().ConfigureAwait(false);
            _allDomains = list;
            _dispatch(() =>
            {
                ApplyFilter();
                StatusMessage = $"{list.Count} domain(s) tracked in Smart Router.";
            });
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Service unavailable: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task PinDirectRescueAsync(DomainRecordDto? record)
    {
        if (record is null || string.IsNullOrWhiteSpace(record.Domain))
        {
            return;
        }
        await SetOverrideInternalAsync(record.Domain, "Direct").ConfigureAwait(false);
    }

    [RelayCommand]
    private async Task SetAutoAsync(DomainRecordDto? record)
    {
        if (record is not null)
        {
            await SetOverrideInternalAsync(record.Domain, "Auto").ConfigureAwait(false);
        }
    }

    [RelayCommand]
    private async Task SetDpiAsync(DomainRecordDto? record)
    {
        if (record is not null)
        {
            await SetOverrideInternalAsync(record.Domain, "DpiBypass").ConfigureAwait(false);
        }
    }

    [RelayCommand]
    private async Task SetTunnelAsync(DomainRecordDto? record)
    {
        if (record is not null)
        {
            await SetOverrideInternalAsync(record.Domain, "AnycastTunnel").ConfigureAwait(false);
        }
    }

    [RelayCommand]
    private async Task PinManualDomainAsync()
    {
        var d = ManualDomainInput.Trim();
        if (string.IsNullOrWhiteSpace(d))
        {
            return;
        }
        await SetOverrideInternalAsync(d, ManualRouteSelection).ConfigureAwait(false);
        _dispatch(() => ManualDomainInput = string.Empty);
    }

    [RelayCommand]
    private async Task WipeCacheAsync()
    {
        try
        {
            await _api.WipeDomainCacheAsync().ConfigureAwait(false);
            _allDomains = [];
            _dispatch(() =>
            {
                FilteredDomains.Clear();
                HasDomains = false;
                StatusMessage = "Route cache wiped.";
            });
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Failed to wipe cache: {ex.Message}");
        }
    }

    private async Task SetOverrideInternalAsync(string domain, string route)
    {
        try
        {
            await _api.SetDomainOverrideAsync(domain, route).ConfigureAwait(false);
            _dispatch(() => StatusMessage = $"Set {domain} -> {route}");
            await RefreshAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Override failed: {ex.Message}");
        }
    }

    private void ApplyFilter()
    {
        FilteredDomains.Clear();
        var q = SearchQuery.Trim();
        foreach (var item in _allDomains)
        {
            if (string.IsNullOrEmpty(q) ||
                item.Domain.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                item.Route.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                FilteredDomains.Add(item);
            }
        }
        HasDomains = FilteredDomains.Count > 0;
    }
}
