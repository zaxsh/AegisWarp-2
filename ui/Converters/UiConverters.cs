using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;

namespace AegisWarp.UI.Converters;

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var flag = value is bool b && b;
        if (parameter is string p && string.Equals(p, "invert", StringComparison.OrdinalIgnoreCase))
        {
            flag = !flag;
        }
        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class StringEqualsToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var match = string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);
        return match ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class StringEqualsToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush ActiveBg = CreateFrozen(0x22, 0x26, 0x30);
    private static readonly SolidColorBrush InactiveBg = CreateFrozen(Colors.Transparent);

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var match = string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);
        return match ? ActiveBg : InactiveBg;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();

    private static SolidColorBrush CreateFrozen(byte r, byte g, byte b)
        => CreateFrozen(Color.FromRgb(r, g, b));

    private static SolidColorBrush CreateFrozen(Color c)
    {
        var brush = new SolidColorBrush(c);
        brush.Freeze();
        return brush;
    }
}

public sealed class StringEqualsToForegroundConverter : IValueConverter
{
    private static readonly SolidColorBrush ActiveFg = CreateFrozen(Color.FromRgb(0xED, 0xEF, 0xF3));
    private static readonly SolidColorBrush InactiveFg = CreateFrozen(Color.FromRgb(0x8E, 0x95, 0xA2));

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var match = string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);
        return match ? ActiveFg : InactiveFg;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();

    private static SolidColorBrush CreateFrozen(Color c)
    {
        var brush = new SolidColorBrush(c);
        brush.Freeze();
        return brush;
    }
}

public sealed class StringEqualsToBorderBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush ActiveBorder = CreateFrozen(Color.FromRgb(0x47, 0x4E, 0x5E));
    private static readonly SolidColorBrush InactiveBorder = CreateFrozen(Colors.Transparent);

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var match = string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);
        return match ? ActiveBorder : InactiveBorder;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();

    private static SolidColorBrush CreateFrozen(Color c)
    {
        var brush = new SolidColorBrush(c);
        brush.Freeze();
        return brush;
    }
}

public sealed class HexToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is string hex && !string.IsNullOrWhiteSpace(hex))
        {
            try
            {
                if (new BrushConverter().ConvertFromString(hex) is SolidColorBrush brush)
                {
                    if (brush.CanFreeze)
                    {
                        brush.Freeze();
                    }
                    return brush;
                }
            }
            catch
            {
            }
        }
        return Brushes.SlateGray;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class StatusBadgeBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush PassBrush = CreateFrozen(Color.FromRgb(0x34, 0xD3, 0x99));
    private static readonly SolidColorBrush WarnBrush = CreateFrozen(Color.FromRgb(0xEB, 0xB3, 0x05));
    private static readonly SolidColorBrush FailBrush = CreateFrozen(Color.FromRgb(0xF8, 0x71, 0x71));
    private static readonly SolidColorBrush InfoBrush = CreateFrozen(Color.FromRgb(0x93, 0xC5, 0xFD));
    private static readonly SolidColorBrush MutedBrush = CreateFrozen(Color.FromRgb(0x8E, 0x95, 0xA2));

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return (value?.ToString() ?? string.Empty) switch
        {
            "PASS" or "Direct" or "Connected" => PassBrush,
            "WARN" or "DpiBypass" or "Failover" => WarnBrush,
            "FAIL" or "Blocked" or "ERROR" or "Degraded" => FailBrush,
            "AnycastTunnel" or "INFO" => InfoBrush,
            _ => MutedBrush
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();

    private static SolidColorBrush CreateFrozen(Color c)
    {
        var brush = new SolidColorBrush(c);
        brush.Freeze();
        return brush;
    }
}

public sealed class MultiStringEqualsToVisibilityConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object parameter, CultureInfo culture)
    {
        if (values.Length < 2)
        {
            return Visibility.Collapsed;
        }
        var match = string.Equals(values[0]?.ToString(), values[1]?.ToString(), StringComparison.OrdinalIgnoreCase);
        if (parameter is string p && string.Equals(p, "invert", StringComparison.OrdinalIgnoreCase))
        {
            match = !match;
        }
        return match ? Visibility.Visible : Visibility.Collapsed;
    }

    public object[] ConvertBack(object value, Type[] targetTypes, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class EnumLabelConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var raw = value?.ToString() ?? string.Empty;
        return raw switch
        {
            "MalwareAndPhishing" => "Malware & phishing",
            "MalwareAdsAndTrackers" => "Malware, ads & trackers",
            "MalwareAdsTrackersAndAdult" => "Malware, ads, trackers & adult",
            "DropFallback" => "Drop & fall back to TCP",
            "PadInitial" => "Pad initial packet",
            "PassThrough" => "Pass through",
            "DpiBypass" => "DPI bypass",
            "AnycastTunnel" => "Anycast tunnel",
            "SmartHybrid" => "Smart Hybrid",
            "ZeroVpnIpAccelerator" => "Zero-VPN-IP",
            "FullAnycastPrivacy" => "Full Anycast",
            "warp" => "Cloudflare WARP (accountless)",
            "wireguard" => "Custom WireGuard config",
            _ => raw
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
