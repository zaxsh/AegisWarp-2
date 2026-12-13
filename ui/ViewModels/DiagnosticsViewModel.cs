using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using System.Windows;
using AegisWarp.UI.Models;
using AegisWarp.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisWarp.UI.ViewModels;

public sealed partial class DiagnosticsViewModel : ObservableObject
{
    private readonly IAegisApiClient _api;
    private readonly Action<Action> _dispatch;

    [ObservableProperty] private bool _isDoctorRunning;
    [ObservableProperty] private string _doctorSummary = "Click 'Run self-test' to verify OS, BFE, WFP DLL, Wintun, NIC, DoH, and Anycast.";
    [ObservableProperty] private string _statusMessage = string.Empty;

    public ObservableCollection<DoctorCheckDto> DoctorChecks { get; } = [];
    public ObservableCollection<LogEntryDto> Logs { get; } = [];

    public DiagnosticsViewModel(IAegisApiClient api, Action<Action>? dispatch = null)
    {
        _api = api;
        _dispatch = dispatch ?? (a => a());
    }

    [RelayCommand]
    public async Task RunDoctorAsync()
    {
        _dispatch(() =>
        {
            IsDoctorRunning = true;
            DoctorSummary = "Running live self-diagnostic checks...";
        });

        try
        {
            DoctorReportDto? report = null;
            try
            {
                report = await _api.RunDoctorAsync().ConfigureAwait(false);
            }
            catch
            {
                // Fall back to executing local aegiswarp-core.exe --doctor --json when service is offline.
                report = await ServiceHelper.RunLocalDoctorAsync().ConfigureAwait(false);
            }

            _dispatch(() =>
            {
                DoctorChecks.Clear();
                if (report is null)
                {
                    DoctorSummary = "Unable to run doctor (aegiswarp-core.exe unavailable).";
                    return;
                }
                foreach (var c in report.Checks)
                {
                    DoctorChecks.Add(c);
                }
                var passed = report.Checks.Count(c => c.Status == "PASS");
                var warns = report.Checks.Count(c => c.Status == "WARN");
                var fails = report.Checks.Count(c => c.Status == "FAIL");
                DoctorSummary = report.Healthy
                    ? $"HEALTHY — {passed} passed, {warns} warnings, 0 failures."
                    : $"ISSUES DETECTED — {passed} passed, {warns} warnings, {fails} failures.";
            });
        }
        finally
        {
            _dispatch(() => IsDoctorRunning = false);
        }
    }

    [RelayCommand]
    public async Task RefreshLogsAsync()
    {
        try
        {
            var entries = await _api.GetLogsAsync().ConfigureAwait(false);
            _dispatch(() =>
            {
                Logs.Clear();
                foreach (var e in entries.AsEnumerable().Reverse())
                {
                    Logs.Add(e);
                }
                StatusMessage = $"Showing {Logs.Count} redacted in-memory log entries (zero disk logs).";
            });
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Service offline: {ex.Message}");
        }
    }

    [RelayCommand]
    private void CopyLogs()
    {
        var sb = new StringBuilder();
        foreach (var e in Logs.Reverse())
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"{e.TimestampUtc:HH:mm:ss} [{e.Level}] [{e.Component}] {e.Message}");
        }
        try
        {
            Clipboard.SetText(sb.ToString());
            StatusMessage = "Redacted diagnostic logs copied to clipboard.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Copy failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task ClearLogsAsync()
    {
        try
        {
            await _api.ClearLogsAsync().ConfigureAwait(false);
            _dispatch(() =>
            {
                Logs.Clear();
                StatusMessage = "In-memory ring log cleared.";
            });
        }
        catch (Exception ex)
        {
            _dispatch(() => StatusMessage = $"Clear failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task EmergencyRestoreInternetAsync()
    {
        try
        {
            await _api.RestoreInternetAsync().ConfigureAwait(false);
            _dispatch(() => StatusMessage = "Internet recovery completed (WFP filters purged, TUN removed, DNS flushed).");
        }
        catch
        {
            var res = await ServiceHelper.RunElevatedRestoreInternetAsync().ConfigureAwait(false);
            _dispatch(() => StatusMessage = res.Message);
        }
    }
}
