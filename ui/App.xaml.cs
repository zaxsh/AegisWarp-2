using System.Windows;
using AegisWarp.UI.Services;
using AegisWarp.UI.ViewModels;

namespace AegisWarp.UI;

public partial class App : Application, IDisposable
{
    private const string SingleInstanceMutexName = @"Local\AegisWarp2_SingleInstance";
    private const string ActivationEventName = @"Local\AegisWarp2_Activate";

    private Mutex? _instanceMutex;
    private EventWaitHandle? _activationEvent;
    private CancellationTokenSource? _activationCts;
    private MainViewModel? _mainViewModel;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _instanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var createdNew);
        if (!createdNew)
        {
            // Signal the running instance to restore and focus its window cleanly.
            try
            {
                using var evt = EventWaitHandle.OpenExisting(ActivationEventName);
                evt.Set();
            }
            catch
            {
            }
            Shutdown(0);
            return;
        }

        _activationEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ActivationEventName);
        _activationCts = new CancellationTokenSource();

        var api = new NamedPipeApiClient();
        _mainViewModel = new MainViewModel(api, action =>
        {
            if (Dispatcher.CheckAccess())
            {
                action();
            }
            else
            {
                Dispatcher.BeginInvoke(action);
            }
        });

        _mainWindow = new MainWindow(_mainViewModel);
        MainWindow = _mainWindow;

        var startMinimized = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));
        if (!startMinimized)
        {
            _mainWindow.Show();
        }
        else
        {
            // Create window handle cleanly for tray icon callbacks even when minimized.
            _mainWindow.Show();
            _mainWindow.Hide();
        }

        _mainViewModel.StartBackgroundMonitoring();
        StartActivationListener(_activationCts.Token);
    }

    private void StartActivationListener(CancellationToken ct)
    {
        var evt = _activationEvent;
        if (evt is null)
        {
            return;
        }
        Task.Run(() =>
        {
            var handles = new WaitHandle[] { evt, ct.WaitHandle };
            while (!ct.IsCancellationRequested)
            {
                var idx = WaitHandle.WaitAny(handles);
                if (idx == 0)
                {
                    Dispatcher.BeginInvoke(() => _mainWindow?.RestoreFromTray());
                }
                else
                {
                    break;
                }
            }
        }, ct);
    }

    public void ExitCleanly()
    {
        Dispose();
        Shutdown(0);
    }

    public void Dispose()
    {
        _activationCts?.Cancel();
        _activationCts?.Dispose();
        _activationCts = null;

        _mainWindow?.PrepareForExit();
        _mainWindow?.Dispose();
        _mainWindow = null;

        _mainViewModel?.Dispose();
        _mainViewModel = null;

        _activationEvent?.Dispose();
        _activationEvent = null;

        if (_instanceMutex is not null)
        {
            try
            {
                _instanceMutex.ReleaseMutex();
            }
            catch
            {
            }
            _instanceMutex.Dispose();
            _instanceMutex = null;
        }

        GC.SuppressFinalize(this);
    }
}
