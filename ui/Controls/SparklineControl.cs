using System.Windows;
using System.Windows.Media;
using AegisWarp.UI.Services;

namespace AegisWarp.UI.Controls;

/// <summary>
/// Minimalist vector sparkline rendering the 120-sample Rx/Tx throughput ring buffer.
/// </summary>
public sealed class SparklineControl : FrameworkElement
{
    public static readonly DependencyProperty SamplesProperty = DependencyProperty.Register(
        nameof(Samples),
        typeof(IReadOnlyList<SparklinePoint>),
        typeof(SparklineControl),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty IsActiveProperty = DependencyProperty.Register(
        nameof(IsActive),
        typeof(bool),
        typeof(SparklineControl),
        new FrameworkPropertyMetadata(false, FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<SparklinePoint>? Samples
    {
        get => (IReadOnlyList<SparklinePoint>?)GetValue(SamplesProperty);
        set => SetValue(SamplesProperty, value);
    }

    public bool IsActive
    {
        get => (bool)GetValue(IsActiveProperty);
        set => SetValue(IsActiveProperty, value);
    }

    private static readonly Pen GridPen = CreateFrozenPen(Color.FromArgb(26, 237, 239, 243), 1.0);
    private static readonly Pen ActiveRxPen = CreateFrozenPen(Color.FromRgb(0x34, 0xD3, 0x99), 1.75);
    private static readonly Pen IdleRxPen = CreateFrozenPen(Color.FromRgb(0x8E, 0x95, 0xA2), 1.5);
    private static readonly Pen TxPen = CreateFrozenPen(Color.FromArgb(165, 0x8E, 0x95, 0xA2), 1.25);

    private static readonly LinearGradientBrush ActiveRxFill = CreateFrozenGradient(
        Color.FromArgb(36, 0x34, 0xD3, 0x99),
        Color.FromArgb(0, 0x34, 0xD3, 0x99));

    private static readonly LinearGradientBrush IdleRxFill = CreateFrozenGradient(
        Color.FromArgb(24, 0x8E, 0x95, 0xA2),
        Color.FromArgb(0, 0x8E, 0x95, 0xA2));

    private static Pen CreateFrozenPen(Color color, double thickness)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        var pen = new Pen(brush, thickness)
        {
            LineJoin = PenLineJoin.Round,
            StartLineCap = PenLineCap.Round,
            EndLineCap = PenLineCap.Round
        };
        pen.Freeze();
        return pen;
    }

    private static LinearGradientBrush CreateFrozenGradient(Color top, Color bottom)
    {
        var g = new LinearGradientBrush(top, bottom, 90);
        g.Freeze();
        return g;
    }

    protected override void OnRender(DrawingContext drawingContext)
    {
        base.OnRender(drawingContext);
        var w = ActualWidth;
        var h = ActualHeight;
        if (w <= 4 || h <= 4)
        {
            return;
        }

        // Subtle horizontal baseline & midline guides.
        var yMid = Math.Round(h * 0.5) + 0.5;
        var yBot = Math.Round(h - 1.5) + 0.5;
        drawingContext.DrawLine(GridPen, new Point(0, yMid), new Point(w, yMid));
        drawingContext.DrawLine(GridPen, new Point(0, yBot), new Point(w, yBot));

        var rxPen = IsActive ? ActiveRxPen : IdleRxPen;
        var rxFill = IsActive ? ActiveRxFill : IdleRxFill;

        var pts = Samples;
        if (pts is null || pts.Count < 2)
        {
            drawingContext.DrawLine(rxPen, new Point(0, yBot), new Point(w, yBot));
            return;
        }

        double maxVal = 1024.0;
        foreach (var p in pts)
        {
            if (p.RxBytesPerSec > maxVal) maxVal = p.RxBytesPerSec;
            if (p.TxBytesPerSec > maxVal) maxVal = p.TxBytesPerSec;
        }

        var count = pts.Count;
        var stepX = w / Math.Max(1, StatisticsTracker.MaxSparklineSamples - 1);
        var offsetX = w - (count - 1) * stepX;

        var rxLine = new StreamGeometry();
        var rxArea = new StreamGeometry();
        var txLine = new StreamGeometry();

        using (var rCtx = rxLine.Open())
        using (var aCtx = rxArea.Open())
        using (var tCtx = txLine.Open())
        {
            for (var i = 0; i < count; i++)
            {
                var x = offsetX + i * stepX;
                var yRx = h - 2 - (pts[i].RxBytesPerSec / maxVal) * (h - 8);
                var yTx = h - 2 - (pts[i].TxBytesPerSec / maxVal) * (h - 8);
                var pRx = new Point(x, yRx);
                var pTx = new Point(x, yTx);

                if (i == 0)
                {
                    rCtx.BeginFigure(pRx, false, false);
                    aCtx.BeginFigure(new Point(x, h - 1), true, true);
                    aCtx.LineTo(pRx, false, false);
                    tCtx.BeginFigure(pTx, false, false);
                }
                else
                {
                    rCtx.LineTo(pRx, true, true);
                    aCtx.LineTo(pRx, false, false);
                    tCtx.LineTo(pTx, true, true);
                }

                if (i == count - 1)
                {
                    aCtx.LineTo(new Point(x, h - 1), false, false);
                }
            }
        }

        rxLine.Freeze();
        rxArea.Freeze();
        txLine.Freeze();

        drawingContext.DrawGeometry(rxFill, null, rxArea);
        drawingContext.DrawGeometry(null, TxPen, txLine);
        drawingContext.DrawGeometry(null, rxPen, rxLine);
    }
}
