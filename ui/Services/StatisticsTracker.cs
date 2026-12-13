using System.Globalization;

namespace AegisWarp.UI.Services;

public readonly record struct SparklinePoint(double RxBytesPerSec, double TxBytesPerSec);

public sealed record ComputedTrafficStats(
    ulong TotalRxBytes,
    ulong TotalTxBytes,
    double RxBytesPerSec,
    double TxBytesPerSec,
    IReadOnlyList<SparklinePoint> Sparkline);

/// <summary>
/// Client-side statistics tracker enforcing monotonic counter rebasing on service restart,
/// EWMA smoothing (alpha=0.4), dt clamped to [0.05s, 10.0s], 5s stale decay to 0 B/s,
/// and a fixed 120-sample sparkline ring buffer.
/// </summary>
public sealed class StatisticsTracker
{
    public const int MaxSparklineSamples = 120;
    public const double EwmaAlpha = 0.4;
    public const double MinDeltaSeconds = 0.05;
    public const double MaxDeltaSeconds = 10.0;
    public static readonly TimeSpan StaleDecayWindow = TimeSpan.FromSeconds(5);

    private readonly object _gate = new();
    private readonly SparklinePoint[] _ring = new SparklinePoint[MaxSparklineSamples];
    private int _ringHead;
    private int _ringCount;

    private bool _initialized;
    private ulong _lastRx;
    private ulong _lastTx;
    private DateTimeOffset _lastSampleTime;
    private DateTimeOffset _lastActiveTime;
    private double _rxRate;
    private double _txRate;

    public ComputedTrafficStats Record(ulong cumulativeRx, ulong cumulativeTx, DateTimeOffset now)
    {
        lock (_gate)
        {
            if (!_initialized)
            {
                _initialized = true;
                _lastRx = cumulativeRx;
                _lastTx = cumulativeTx;
                _lastSampleTime = now;
                _lastActiveTime = now;
                _rxRate = 0;
                _txRate = 0;
                PushRing(new SparklinePoint(0, 0));
                return BuildSnapshot(cumulativeRx, cumulativeTx);
            }

            // Rebase cleanly on service restart / counter reset without underflow.
            if (cumulativeRx < _lastRx || cumulativeTx < _lastTx)
            {
                _lastRx = cumulativeRx;
                _lastTx = cumulativeTx;
                _lastSampleTime = now;
                _rxRate = 0;
                _txRate = 0;
                PushRing(new SparklinePoint(0, 0));
                return BuildSnapshot(cumulativeRx, cumulativeTx);
            }

            var dRx = cumulativeRx - _lastRx;
            var dTx = cumulativeTx - _lastTx;
            var dt = (now - _lastSampleTime).TotalSeconds;
            if (dt < MinDeltaSeconds)
            {
                dt = MinDeltaSeconds;
            }
            else if (dt > MaxDeltaSeconds)
            {
                dt = MaxDeltaSeconds;
            }

            if (dRx > 0 || dTx > 0)
            {
                var instRx = dRx / dt;
                var instTx = dTx / dt;
                _rxRate = EwmaAlpha * instRx + (1.0 - EwmaAlpha) * _rxRate;
                _txRate = EwmaAlpha * instTx + (1.0 - EwmaAlpha) * _txRate;
                _lastActiveTime = now;
            }
            else if (now - _lastActiveTime >= StaleDecayWindow)
            {
                _rxRate = 0;
                _txRate = 0;
            }
            else
            {
                _rxRate *= (1.0 - EwmaAlpha);
                _txRate *= (1.0 - EwmaAlpha);
                if (_rxRate < 1.0)
                {
                    _rxRate = 0;
                }
                if (_txRate < 1.0)
                {
                    _txRate = 0;
                }
            }

            _lastRx = cumulativeRx;
            _lastTx = cumulativeTx;
            _lastSampleTime = now;
            PushRing(new SparklinePoint(_rxRate, _txRate));
            return BuildSnapshot(cumulativeRx, cumulativeTx);
        }
    }

    public void Reset()
    {
        lock (_gate)
        {
            _initialized = false;
            _lastRx = 0;
            _lastTx = 0;
            _rxRate = 0;
            _txRate = 0;
            _ringHead = 0;
            _ringCount = 0;
        }
    }

    public static string FormatBytesPerSec(double bytesPerSec)
    {
        if (bytesPerSec <= 0.5)
        {
            return "0 B/s";
        }
        if (bytesPerSec < 1024)
        {
            return $"{bytesPerSec:F0} B/s";
        }
        if (bytesPerSec < 1024 * 1024)
        {
            return $"{bytesPerSec / 1024.0:F1} KB/s";
        }
        return $"{bytesPerSec / (1024.0 * 1024.0):F2} MB/s";
    }

    public static string FormatBytes(ulong bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes} B";
        }
        if (bytes < 1024UL * 1024UL)
        {
            return $"{bytes / 1024.0:F1} KB";
        }
        if (bytes < 1024UL * 1024UL * 1024UL)
        {
            return $"{bytes / (1024.0 * 1024.0):F2} MB";
        }
        return $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} GB";
    }

    public static string FormatRtt(double rttMs)
    {
        return rttMs <= 0.0 ? "--" : string.Format(CultureInfo.InvariantCulture, "{0:F1} ms", rttMs);
    }

    public static string FormatJitter(double jitterMs, double rttMs)
    {
        if (rttMs <= 0.0 && jitterMs <= 0.0)
        {
            return "--";
        }
        var clamped = jitterMs < 0.0 ? 0.0 : jitterMs;
        return string.Format(CultureInfo.InvariantCulture, "{0:F1} ms", clamped);
    }

    public static string FormatPacketLoss(double packetLossPct, double rttMs)
    {
        if (rttMs <= 0.0 && packetLossPct <= 0.0)
        {
            return "--";
        }
        var clamped = Math.Clamp(packetLossPct, 0.0, 100.0);
        return string.Format(CultureInfo.InvariantCulture, "{0:F0}%", clamped);
    }

    private void PushRing(SparklinePoint pt)
    {
        if (_ringCount < MaxSparklineSamples)
        {
            _ring[(_ringHead + _ringCount) % MaxSparklineSamples] = pt;
            _ringCount++;
            return;
        }
        _ring[_ringHead] = pt;
        _ringHead = (_ringHead + 1) % MaxSparklineSamples;
    }

    private ComputedTrafficStats BuildSnapshot(ulong rx, ulong tx)
    {
        var list = new SparklinePoint[_ringCount];
        for (var i = 0; i < _ringCount; i++)
        {
            list[i] = _ring[(_ringHead + i) % MaxSparklineSamples];
        }
        return new ComputedTrafficStats(rx, tx, _rxRate, _txRate, list);
    }
}
