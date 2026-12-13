using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using AegisWarp.UI.Services;
using AegisWarp.UI.ViewModels;

namespace AegisWarp.UI;

public partial class MainWindow : Window, IDisposable
{
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwcpRound = 2;

    private readonly MainViewModel _vm;
    private readonly TrayIconService _tray = new();
    private readonly ContextMenu _trayMenu;
    private HwndSource? _hwndSource;
    private bool _allowExit;

    public MainWindow(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        DataContext = vm;
        _trayMenu = BuildTrayMenu();

        _vm.TrayTooltipChanged += tip => Dispatcher.BeginInvoke(() => _tray.UpdateTooltip(tip));
        SourceInitialized += OnSourceInitialized;
        StateChanged += OnWindowStateChanged;
        Closing += OnWindowClosing;
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        var helper = new WindowInteropHelper(this);
        TryApplyDarkDwmFrame(helper.Handle);

        _hwndSource = HwndSource.FromHwnd(helper.Handle);
        _hwndSource?.AddHook(_tray.WndProc);
        _tray.Initialize(helper.Handle, RestoreFromTray, ShowTrayMenu);
    }

    private static void TryApplyDarkDwmFrame(IntPtr hwnd)
    {
        try
        {
            var dark = 1;
            _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref dark, sizeof(int));
            var corner = DwmwcpRound;
            _ = DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref corner, sizeof(int));
        }
        catch
        {
            // Older Windows 10 builds ignore DWMWA_WINDOW_CORNER_PREFERENCE safely.
        }
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Maximized)
        {
            RootBorder.Padding = new Thickness(7);
            RootBorder.BorderThickness = new Thickness(0);
            MaximizeIcon.Data = Geometry.Parse("M 0,2.5 L 7,2.5 L 7,9.5 L 0,9.5 Z M 2.5,2.5 L 2.5,0 L 9.5,0 L 9.5,7 L 7,7");
            MaximizeButton.ToolTip = "Restore";
        }
        else
        {
            RootBorder.Padding = new Thickness(0);
            RootBorder.BorderThickness = new Thickness(1);
            MaximizeIcon.Data = Geometry.Parse("M 0,0 L 9,0 L 9,9 L 0,9 Z");
            MaximizeButton.ToolTip = "Maximize";
        }
    }

    private void OnMinimizeClick(object sender, RoutedEventArgs e)
        => WindowState = WindowState.Minimized;

    private void OnMaximizeRestoreClick(object sender, RoutedEventArgs e)
        => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void OnCloseClick(object sender, RoutedEventArgs e)
        => Close();

    private ContextMenu BuildTrayMenu()
    {
        var menu = new ContextMenu();

        var openItem = new MenuItem { Header = "Open AegisWarp" };
        openItem.Click += (_, _) => RestoreFromTray();
        menu.Items.Add(openItem);

        var toggleItem = new MenuItem { Header = "Connect / Disconnect" };
        toggleItem.Click += (_, _) => _vm.Dashboard.ToggleConnectionCommand.Execute(null);
        menu.Items.Add(toggleItem);

        menu.Items.Add(new Separator());

        var mSmart = new MenuItem { Header = "Mode: Smart Hybrid" };
        mSmart.Click += (_, _) => _vm.Dashboard.SelectModeCommand.Execute("SmartHybrid");
        menu.Items.Add(mSmart);

        var mZero = new MenuItem { Header = "Mode: Zero-VPN-IP" };
        mZero.Click += (_, _) => _vm.Dashboard.SelectModeCommand.Execute("ZeroVpnIpAccelerator");
        menu.Items.Add(mZero);

        var mFull = new MenuItem { Header = "Mode: Full Anycast" };
        mFull.Click += (_, _) => _vm.Dashboard.SelectModeCommand.Execute("FullAnycastPrivacy");
        menu.Items.Add(mFull);

        menu.Items.Add(new Separator());

        var exitItem = new MenuItem { Header = "Exit AegisWarp" };
        exitItem.Click += (_, _) => ((App)Application.Current).ExitCleanly();
        menu.Items.Add(exitItem);

        return menu;
    }

    private void ShowTrayMenu()
    {
        Dispatcher.BeginInvoke(() =>
        {
            _trayMenu.IsOpen = true;
        });
    }

    public void RestoreFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    public void PrepareForExit()
    {
        _allowExit = true;
        Dispose();
    }

    public void Dispose()
    {
        _hwndSource?.RemoveHook(_tray.WndProc);
        _tray.Dispose();
        GC.SuppressFinalize(this);
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (!_allowExit)
        {
            e.Cancel = true;
            Hide();
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
