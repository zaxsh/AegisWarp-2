using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using AegisWarp.UI.Models;
using Microsoft.Win32;

namespace AegisWarp.UI.Services;

public sealed record ServiceActionResult(bool Succeeded, string Message);

public static class ServiceHelper
{
    public const string ServiceName = "AegisWarp2Service";
    public const string UiVersion = "2.0.1";

    private static readonly JsonSerializerOptions CachedJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    /// <summary>
    /// Resolves the directory containing AegisWarp.exe deterministically for both normal and single-file builds.
    /// </summary>
    public static string GetAppDirectory()
    {
        var procPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(procPath))
        {
            var dir = Path.GetDirectoryName(procPath);
            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
            {
                return dir;
            }
        }
        return AppContext.BaseDirectory;
    }

    public static string? FindCoreExecutable()
    {
        var candidates = new[]
        {
            Path.Combine(GetAppDirectory(), "aegiswarp-core.exe"),
            Path.Combine(AppContext.BaseDirectory, "aegiswarp-core.exe")
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    /// <summary>
    /// Checks Windows SCM registration read-only (zero elevation required) to distinguish
    /// "not installed" from "installed but stopped".
    /// </summary>
    public static bool IsServiceRegistered()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{ServiceName}");
            return key is not null;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Installs/updates (if needed) and starts AegisWarp2Service via native elevated aegiswarp-core.exe --start-service,
    /// waiting for exit and returning the exact diagnostic output if anything fails.
    /// </summary>
    public static async Task<ServiceActionResult> EnsureServiceRunningElevatedAsync(CancellationToken ct = default)
    {
        var coreExe = FindCoreExecutable();
        if (coreExe is null)
        {
            return new ServiceActionResult(false, "aegiswarp-core.exe was not found next to AegisWarp.exe.");
        }

        var statusFile = Path.Combine(Path.GetTempPath(), $"aegiswarp2-svc-{Guid.NewGuid():N}.txt");
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = coreExe,
                Arguments = $"--start-service --status-file \"{statusFile}\"",
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return new ServiceActionResult(false, "Failed to launch elevated service setup process.");
            }

            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            var detail = TryReadAndDeleteStatusFile(statusFile);

            if (proc.ExitCode == 0)
            {
                return new ServiceActionResult(true, string.IsNullOrWhiteSpace(detail) ? "AegisWarp2Service is running." : detail);
            }

            var err = string.IsNullOrWhiteSpace(detail)
                ? $"Service setup exited with code {proc.ExitCode}."
                : detail;
            return new ServiceActionResult(false, err);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            TryDeleteFile(statusFile);
            return new ServiceActionResult(false, "Administrator permission was cancelled. Approve the UAC prompt to start AegisWarp2Service.");
        }
        catch (Exception ex)
        {
            TryDeleteFile(statusFile);
            return new ServiceActionResult(false, $"Could not start service: {ex.Message}");
        }
    }

    /// <summary>
    /// Synchronous convenience wrapper kept for backwards compatibility.
    /// </summary>
    public static bool LaunchElevatedInstallService(out string message)
    {
        var res = EnsureServiceRunningElevatedAsync().GetAwaiter().GetResult();
        message = res.Message;
        return res.Succeeded;
    }

    /// <summary>
    /// Runs aegiswarp-core.exe --doctor --json locally when the service is offline.
    /// </summary>
    public static async Task<DoctorReportDto?> RunLocalDoctorAsync(CancellationToken ct = default)
    {
        var coreExe = FindCoreExecutable();
        if (coreExe is null)
        {
            return null;
        }

        var psi = new ProcessStartInfo
        {
            FileName = coreExe,
            Arguments = "--doctor --json",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var proc = Process.Start(psi);
        if (proc is null)
        {
            return null;
        }
        var json = await proc.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }
        return JsonSerializer.Deserialize<DoctorReportDto>(json, CachedJsonOptions);
    }

    /// <summary>
    /// Launches UAC-elevated aegiswarp-core.exe --restore-internet as a fallback when service IPC is offline.
    /// </summary>
    public static async Task<ServiceActionResult> RunElevatedRestoreInternetAsync(CancellationToken ct = default)
    {
        var coreExe = FindCoreExecutable();
        if (coreExe is null)
        {
            return new ServiceActionResult(false, "aegiswarp-core.exe was not found next to AegisWarp.exe.");
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = coreExe,
                Arguments = "--restore-internet",
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return new ServiceActionResult(false, "Could not launch elevated recovery process.");
            }
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            return proc.ExitCode == 0
                ? new ServiceActionResult(true, "Internet recovery completed (WFP filters purged, TUN removed, DNS flushed).")
                : new ServiceActionResult(false, $"Recovery exited with code {proc.ExitCode}.");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new ServiceActionResult(false, "Administrator permission was cancelled.");
        }
        catch (Exception ex)
        {
            return new ServiceActionResult(false, $"Elevation failed: {ex.Message}");
        }
    }

    public static bool LaunchElevatedRestoreInternet(out string message)
    {
        var res = RunElevatedRestoreInternetAsync().GetAwaiter().GetResult();
        message = res.Message;
        return res.Succeeded;
    }

    /// <summary>
    /// Discovers installed browsers, chat apps, and launchers for 1-click Split Tunneling rules.
    /// </summary>
    public static List<DiscoveredApp> DiscoverInstalledApps()
    {
        var found = new Dictionary<string, DiscoveredApp>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string name, string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }
            var clean = path.Trim().Trim('"');
            if (File.Exists(clean) && clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                found.TryAdd(clean, new DiscoveredApp(name, clean));
            }
        }

        var wellKnown = new (string Name, string[] Paths)[]
        {
            ("Google Chrome", [@"C:\Program Files\Google\Chrome\Application\chrome.exe", @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"]),
            ("Microsoft Edge", [@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", @"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]),
            ("Mozilla Firefox", [@"C:\Program Files\Mozilla Firefox\firefox.exe"]),
            ("Brave Browser", [@"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"]),
            ("Steam", [@"C:\Program Files (x86)\Steam\steam.exe"]),
            ("Epic Games Launcher", [@"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe"])
        };

        foreach (var (name, paths) in wellKnown)
        {
            foreach (var p in paths)
            {
                TryAdd(name, p);
            }
        }

        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrEmpty(localApp))
        {
            TryAdd("Discord", Path.Combine(localApp, "Discord", "Update.exe"));
            TryAdd("Spotify", Path.Combine(localApp, "Spotify", "Spotify.exe"));
            var discordDir = Path.Combine(localApp, "Discord");
            if (Directory.Exists(discordDir))
            {
                foreach (var appDir in Directory.EnumerateDirectories(discordDir, "app-*"))
                {
                    TryAdd("Discord", Path.Combine(appDir, "Discord.exe"));
                }
            }
        }

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths");
            if (key is not null)
            {
                foreach (var subName in key.GetSubKeyNames().Take(40))
                {
                    if (!subName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    using var sub = key.OpenSubKey(subName);
                    var exePath = sub?.GetValue(null) as string;
                    TryAdd(Path.GetFileNameWithoutExtension(subName), exePath);
                }
            }
        }
        catch
        {
            // Ignore registry permission issues gracefully.
        }

        return found.Values.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static bool IsStartWithWindowsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: false);
            var val = key?.GetValue("AegisWarp2") as string;
            return !string.IsNullOrWhiteSpace(val);
        }
        catch
        {
            return false;
        }
    }

    public static void SetStartWithWindows(bool enabled)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: true);
            if (key is null)
            {
                return;
            }
            const string valueName = "AegisWarp2";
            if (enabled)
            {
                var exe = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName;
                if (!string.IsNullOrEmpty(exe))
                {
                    key.SetValue(valueName, $"\"{exe}\" --minimized");
                }
            }
            else
            {
                key.DeleteValue(valueName, throwOnMissingValue: false);
            }
        }
        catch
        {
            // Non-fatal in locked environments.
        }
    }

    private static string TryReadAndDeleteStatusFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var text = File.ReadAllText(path).Trim();
                File.Delete(path);
                if (text.StartsWith("OK:", StringComparison.OrdinalIgnoreCase))
                {
                    return text[3..].Trim();
                }
                return text;
            }
        }
        catch
        {
        }
        return string.Empty;
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }
}

/// <summary>
/// Pure Win32 Shell_NotifyIconW system tray host (zero System.Windows.Forms dependency!).
/// </summary>
public sealed class TrayIconService : IDisposable
{
    private const uint WmUser = 0x0400;
    private const uint WmTrayCallback = WmUser + 42;
    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;
    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;
    private const uint WmLbuttonDblClk = 0x0203;
    private const uint WmRbuttonUp = 0x0205;
    private const int IdiShield = 32518;

    private IntPtr _hwnd;
    private IntPtr _hIcon;
    private bool _added;
    private Action? _onOpen;
    private Action? _onContextMenu;

    public void Initialize(IntPtr hwnd, Action onOpen, Action onContextMenu)
    {
        _hwnd = hwnd;
        _onOpen = onOpen;
        _onContextMenu = onContextMenu;
        _hIcon = LoadIcon(IntPtr.Zero, new IntPtr(IdiShield));

        var nid = CreateData("AegisWarp-2 — Disconnected");
        _added = Shell_NotifyIcon(NimAdd, ref nid);
    }

    public void UpdateTooltip(string tip)
    {
        if (!_added || _hwnd == IntPtr.Zero)
        {
            return;
        }
        var nid = CreateData(tip);
        Shell_NotifyIcon(NimModify, ref nid);
    }

    public IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if ((uint)msg == WmTrayCallback)
        {
            var evt = (uint)(lParam.ToInt64() & 0xFFFF);
            if (evt == WmLbuttonDblClk)
            {
                _onOpen?.Invoke();
                handled = true;
            }
            else if (evt == WmRbuttonUp)
            {
                _onContextMenu?.Invoke();
                handled = true;
            }
        }
        return IntPtr.Zero;
    }

    private NotifyIconData CreateData(string tip)
    {
        return new NotifyIconData
        {
            cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
            hWnd = _hwnd,
            uID = 1,
            uFlags = NifMessage | NifIcon | NifTip,
            uCallbackMessage = WmTrayCallback,
            hIcon = _hIcon,
            szTip = tip.Length > 120 ? tip[..120] : tip
        };
    }

    public void Dispose()
    {
        if (_added && _hwnd != IntPtr.Zero)
        {
            var nid = new NotifyIconData
            {
                cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
                hWnd = _hwnd,
                uID = 1
            };
            Shell_NotifyIcon(NimDelete, ref nid);
            _added = false;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIcon(uint dwMessage, ref NotifyIconData lpData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadIcon(IntPtr hInstance, IntPtr lpIconName);
}
