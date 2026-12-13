using System.Collections.ObjectModel;
using System.IO;
using AegisWarp.UI.Models;
using AegisWarp.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;

namespace AegisWarp.UI.ViewModels;

public sealed partial class ProfilesViewModel : ObservableObject
{
    private readonly IAegisApiClient _api;
    private readonly Action<Action> _dispatch;
    private SettingsDto _currentSettings = new();

    [ObservableProperty] private string _splitTunnelMode = "Disabled";
    [ObservableProperty] private string _newCidrInput = string.Empty;
    [ObservableProperty] private string _newDomainInput = string.Empty;
    [ObservableProperty] private string _activeProfileId = "warp-default";
    [ObservableProperty] private string _statusMessage = string.Empty;

    public string[] SplitModes { get; } = ["Disabled", "Exclude", "Include"];
    public ObservableCollection<DiscoveredApp> DiscoveredApps { get; } = [];
    public ObservableCollection<string> SplitApps { get; } = [];
    public ObservableCollection<string> SplitCidrs { get; } = [];
    public ObservableCollection<string> SplitDomains { get; } = [];
    public ObservableCollection<WireGuardProfileDto> Profiles { get; } = [];

    public ProfilesViewModel(IAegisApiClient api, Action<Action>? dispatch = null)
    {
        _api = api;
        _dispatch = dispatch ?? (a => a());
    }

    [RelayCommand]
    public async Task LoadAsync()
    {
        var apps = await Task.Run(ServiceHelper.DiscoverInstalledApps).ConfigureAwait(false);
        _dispatch(() =>
        {
            DiscoveredApps.Clear();
            foreach (var a in apps)
            {
                DiscoveredApps.Add(a);
            }
        });

        try
        {
            var s = await _api.GetSettingsAsync().ConfigureAwait(false);
            _currentSettings = s;
            _dispatch(() =>
            {
                SplitTunnelMode = s.SplitTunnel.Mode;
                ActiveProfileId = s.ActiveProfileId;

                SplitApps.Clear();
                foreach (var x in s.SplitTunnel.Apps) SplitApps.Add(x);

                SplitCidrs.Clear();
                foreach (var x in s.SplitTunnel.CIDRsCompat()) SplitCidrs.Add(x);

                SplitDomains.Clear();
                foreach (var x in s.SplitTunnel.Domains) SplitDomains.Add(x);

                Profiles.Clear();
                foreach (var p in s.Profiles) Profiles.Add(p);

                StatusMessage = $"Loaded {Profiles.Count} profile(s) and {DiscoveredApps.Count} discovered app(s).";
            });
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Service offline: {ex.Message}");
        }
    }

    [RelayCommand]
    private void AddDiscoveredApp(DiscoveredApp? app)
    {
        if (app is null)
        {
            return;
        }
        if (!SplitApps.Contains(app.ExecutablePath, StringComparer.OrdinalIgnoreCase))
        {
            SplitApps.Add(app.ExecutablePath);
        }
    }

    [RelayCommand]
    private void BrowseExecutable()
    {
        var dlg = new OpenFileDialog
        {
            Filter = "Windows Executables (*.exe)|*.exe",
            Title = "Select Application Executable for Split Tunneling"
        };
        if (dlg.ShowDialog() == true && !SplitApps.Contains(dlg.FileName, StringComparer.OrdinalIgnoreCase))
        {
            SplitApps.Add(dlg.FileName);
        }
    }

    [RelayCommand]
    private void RemoveApp(string? path)
    {
        if (path is not null) SplitApps.Remove(path);
    }

    [RelayCommand]
    private void AddCidr()
    {
        var val = NewCidrInput.Trim();
        if (!string.IsNullOrEmpty(val) && !SplitCidrs.Contains(val, StringComparer.OrdinalIgnoreCase))
        {
            SplitCidrs.Add(val);
            NewCidrInput = string.Empty;
        }
    }

    [RelayCommand]
    private void RemoveCidr(string? cidr)
    {
        if (cidr is not null) SplitCidrs.Remove(cidr);
    }

    [RelayCommand]
    private void AddDomain()
    {
        var val = NewDomainInput.Trim();
        if (!string.IsNullOrEmpty(val) && !SplitDomains.Contains(val, StringComparer.OrdinalIgnoreCase))
        {
            SplitDomains.Add(val);
            NewDomainInput = string.Empty;
        }
    }

    [RelayCommand]
    private void RemoveDomain(string? domain)
    {
        if (domain is not null) SplitDomains.Remove(domain);
    }

    [RelayCommand]
    private async Task ImportWireGuardConfAsync()
    {
        var dlg = new OpenFileDialog
        {
            Filter = "WireGuard / AmneziaWG Config (*.conf)|*.conf|All Files (*.*)|*.*",
            Title = "Import BYO WireGuard / AmneziaWG Profile"
        };
        if (dlg.ShowDialog() != true)
        {
            return;
        }

        try
        {
            var text = await File.ReadAllTextAsync(dlg.FileName).ConfigureAwait(false);
            if (!text.Contains("[Interface]", StringComparison.OrdinalIgnoreCase) ||
                !text.Contains("[Peer]", StringComparison.OrdinalIgnoreCase))
            {
                _dispatch(() => StatusMessage = "Invalid WireGuard .conf file (missing [Interface] or [Peer]).");
                return;
            }
            var profile = new WireGuardProfileDto
            {
                Id = $"wg-{Guid.NewGuid():N}"[..12],
                Name = Path.GetFileNameWithoutExtension(dlg.FileName),
                Type = "wireguard",
                RawConfigPath = dlg.FileName,
                Mtu = 1280
            };
            _dispatch(() =>
            {
                Profiles.Add(profile);
                ActiveProfileId = profile.Id;
            });
            await SaveAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Import failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task ActivateProfileAsync(WireGuardProfileDto? profile)
    {
        if (profile is null)
        {
            return;
        }
        ActiveProfileId = profile.Id;
        await SaveAsync().ConfigureAwait(false);
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        try
        {
            _currentSettings.SplitTunnel.Mode = SplitTunnelMode;
            _currentSettings.SplitTunnel.Apps = SplitApps.ToList();
            _currentSettings.SplitTunnel.Cidrs = SplitCidrs.ToList();
            _currentSettings.SplitTunnel.Domains = SplitDomains.ToList();
            _currentSettings.Profiles = Profiles.ToList();
            _currentSettings.ActiveProfileId = ActiveProfileId;

            _currentSettings = await _api.UpdateSettingsAsync(_currentSettings).ConfigureAwait(false);
            _dispatch(() => StatusMessage = "Split Tunnel & Profile changes saved and applied.");
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Save failed: {ex.Message}");
        }
    }
}

internal static class SplitTunnelExtensions
{
    public static List<string> CIDRsCompat(this SplitTunnelConfigDto dto) => dto.Cidrs;
}
