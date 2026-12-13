using System.IO;
using System.IO.Pipes;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using AegisWarp.UI.Models;

namespace AegisWarp.UI.Services;

public interface IAegisApiClient : IDisposable
{
    Task<StatusSnapshotDto> GetStatusAsync(CancellationToken ct = default);
    Task<StatusSnapshotDto> ConnectAsync(CancellationToken ct = default);
    Task<StatusSnapshotDto> DisconnectAsync(CancellationToken ct = default);
    Task<StatusSnapshotDto> SetModeAsync(string mode, CancellationToken ct = default);
    Task<SettingsDto> GetSettingsAsync(CancellationToken ct = default);
    Task<SettingsDto> UpdateSettingsAsync(SettingsDto settings, CancellationToken ct = default);
    Task<List<DomainRecordDto>> GetDomainsAsync(CancellationToken ct = default);
    Task SetDomainOverrideAsync(string domain, string route, CancellationToken ct = default);
    Task WipeDomainCacheAsync(CancellationToken ct = default);
    Task<NetShieldUpdateResultDto> UpdateNetShieldAsync(CancellationToken ct = default);
    Task<List<LogEntryDto>> GetLogsAsync(CancellationToken ct = default);
    Task ClearLogsAsync(CancellationToken ct = default);
    Task<StatusSnapshotDto> RestoreInternetAsync(CancellationToken ct = default);
    Task<DoctorReportDto> RunDoctorAsync(CancellationToken ct = default);
    Task StreamEventsAsync(Action<StatusSnapshotDto> onStatus, CancellationToken ct);
}

/// <summary>
/// HTTP/1.1 JSON + Server-Sent Events client tunneling directly over Windows Named Pipe \\.\pipe\AegisWarp2.
/// </summary>
public sealed class NamedPipeApiClient : IAegisApiClient
{
    public const string DefaultPipeName = "AegisWarp2";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly string _pipeName;
    private readonly HttpClient _httpClient;
    private readonly HttpClient _sseClient;

    public NamedPipeApiClient(string pipeName = DefaultPipeName)
    {
        _pipeName = pipeName;
        _httpClient = CreatePipeHttpClient(TimeSpan.FromSeconds(15));
        _sseClient = CreatePipeHttpClient(Timeout.InfiniteTimeSpan);
    }

    private HttpClient CreatePipeHttpClient(TimeSpan timeout)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectCallback = async (_, ct) =>
            {
                var stream = new NamedPipeClientStream(
                    ".",
                    _pipeName,
                    PipeDirection.InOut,
                    PipeOptions.Asynchronous);
                try
                {
                    await stream.ConnectAsync(3000, ct).ConfigureAwait(false);
                    return stream;
                }
                catch
                {
                    await stream.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            }
        };

        return new HttpClient(handler)
        {
            BaseAddress = new Uri("http://aegiswarp.pipe/"),
            Timeout = timeout
        };
    }

    public async Task<StatusSnapshotDto> GetStatusAsync(CancellationToken ct = default)
        => await _httpClient.GetFromJsonAsync<StatusSnapshotDto>("v1/status", JsonOptions, ct).ConfigureAwait(false)
           ?? new StatusSnapshotDto();

    public async Task<StatusSnapshotDto> ConnectAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync("v1/connect", null, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<StatusSnapshotDto>(JsonOptions, ct).ConfigureAwait(false)
               ?? new StatusSnapshotDto();
    }

    public async Task<StatusSnapshotDto> DisconnectAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync("v1/disconnect", null, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<StatusSnapshotDto>(JsonOptions, ct).ConfigureAwait(false)
               ?? new StatusSnapshotDto();
    }

    public async Task<StatusSnapshotDto> SetModeAsync(string mode, CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsJsonAsync("v1/mode", new { mode }, JsonOptions, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<StatusSnapshotDto>(JsonOptions, ct).ConfigureAwait(false)
               ?? new StatusSnapshotDto();
    }

    public async Task<SettingsDto> GetSettingsAsync(CancellationToken ct = default)
        => await _httpClient.GetFromJsonAsync<SettingsDto>("v1/settings", JsonOptions, ct).ConfigureAwait(false)
           ?? new SettingsDto();

    public async Task<SettingsDto> UpdateSettingsAsync(SettingsDto settings, CancellationToken ct = default)
    {
        using var resp = await _httpClient.PutAsJsonAsync("v1/settings", settings, JsonOptions, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<SettingsDto>(JsonOptions, ct).ConfigureAwait(false)
               ?? settings;
    }

    public async Task<List<DomainRecordDto>> GetDomainsAsync(CancellationToken ct = default)
        => await _httpClient.GetFromJsonAsync<List<DomainRecordDto>>("v1/domains", JsonOptions, ct).ConfigureAwait(false)
           ?? [];

    public async Task SetDomainOverrideAsync(string domain, string route, CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsJsonAsync("v1/domains/override", new { domain, route }, JsonOptions, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
    }

    public async Task WipeDomainCacheAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.DeleteAsync("v1/domains/cache", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
    }

    public async Task<NetShieldUpdateResultDto> UpdateNetShieldAsync(CancellationToken ct = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(TimeSpan.FromSeconds(90));
        using var resp = await _sseClient.PostAsync("v1/netshield/update", null, linked.Token).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<NetShieldUpdateResultDto>(JsonOptions, linked.Token).ConfigureAwait(false)
               ?? new NetShieldUpdateResultDto();
    }

    public async Task<List<LogEntryDto>> GetLogsAsync(CancellationToken ct = default)
        => await _httpClient.GetFromJsonAsync<List<LogEntryDto>>("v1/logs", JsonOptions, ct).ConfigureAwait(false)
           ?? [];

    public async Task ClearLogsAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.DeleteAsync("v1/logs", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
    }

    public async Task<StatusSnapshotDto> RestoreInternetAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync("v1/restore-internet", null, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<StatusSnapshotDto>(JsonOptions, ct).ConfigureAwait(false)
               ?? new StatusSnapshotDto();
    }

    public async Task<DoctorReportDto> RunDoctorAsync(CancellationToken ct = default)
        => await _httpClient.GetFromJsonAsync<DoctorReportDto>("v1/doctor", JsonOptions, ct).ConfigureAwait(false)
           ?? new DoctorReportDto();

    public async Task StreamEventsAsync(Action<StatusSnapshotDto> onStatus, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, "v1/events");
        req.Headers.Accept.ParseAdd("text/event-stream");
        using var resp = await _sseClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();

        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var reader = new StreamReader(stream);

        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null)
            {
                break;
            }
            if (!line.StartsWith("data: ", StringComparison.Ordinal))
            {
                continue;
            }
            var json = line[6..];
            var snap = JsonSerializer.Deserialize<StatusSnapshotDto>(json, JsonOptions);
            if (snap is not null)
            {
                onStatus(snap);
            }
        }
    }

    public void Dispose()
    {
        _httpClient.Dispose();
        _sseClient.Dispose();
    }
}
