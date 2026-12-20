using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using System.Windows.Media;
using NetWatch.Models;
// UseWindowsForms pulls System.Drawing in as an implicit global using, so pin the
// graphics types we use to their WPF equivalents.
using Brush = System.Windows.Media.Brush;
using Brushes = System.Windows.Media.Brushes;
using Color = System.Windows.Media.Color;
using Pen = System.Windows.Media.Pen;
using Point = System.Windows.Point;

namespace NetWatch.Controls;

/// <summary>
/// Lightweight, dependency-free line chart of sent / received bytes over time.
/// Feed it points with <see cref="SetData"/>; it redraws itself.
/// </summary>
public sealed class TrafficChart : FrameworkElement
{
    private IReadOnlyList<TrafficPoint> _points = System.Array.Empty<TrafficPoint>();
    private DateTime? _axisStart;
    private DateTime? _axisEnd;

    private static readonly Brush SentBrush = new SolidColorBrush(Color.FromRgb(0x25, 0x63, 0xEB)); // blue
    private static readonly Brush RecvBrush = new SolidColorBrush(Color.FromRgb(0x16, 0xA3, 0x4A)); // green
    private static readonly Brush RecvFill = new SolidColorBrush(Color.FromArgb(0x22, 0x16, 0xA3, 0x4A));
    private static readonly Brush GridBrush = new SolidColorBrush(Color.FromRgb(0xE5, 0xE7, 0xEB));
    private static readonly Brush TextBrush = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B));
    private static readonly Brush BackBrush = new SolidColorBrush(Color.FromRgb(0xFC, 0xFD, 0xFF));
    private static readonly Typeface Face = new("Segoe UI");

    static TrafficChart()
    {
        SentBrush.Freeze(); RecvBrush.Freeze(); RecvFill.Freeze();
        GridBrush.Freeze(); TextBrush.Freeze(); BackBrush.Freeze();
    }

    public TrafficChart()
    {
        MinHeight = 120;
        SnapsToDevicePixels = true;
    }

    /// <summary>
    /// Set the series. When axisStart/axisEnd are given the X axis spans that whole
    /// range (so multi-day ranges show dates), independent of where the data falls.
    /// </summary>
    public void SetData(IReadOnlyList<TrafficPoint>? points, DateTime? axisStart = null, DateTime? axisEnd = null)
    {
        _points = points ?? System.Array.Empty<TrafficPoint>();
        _axisStart = axisStart;
        _axisEnd = axisEnd;
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w <= 0 || h <= 0) return;

        dc.DrawRectangle(BackBrush, null, new Rect(0, 0, w, h));

        double padL = 58, padR = 12, padT = 24, padB = 22;
        double plotW = w - padL - padR;
        double plotH = h - padT - padB;
        if (plotW <= 10 || plotH <= 10) return;

        // Legend (always shown).
        DrawLegend(dc, padL, 6);

        long maxVal = 0;
        foreach (var p in _points)
        {
            if (p.BytesSent > maxVal) maxVal = p.BytesSent;
            if (p.BytesReceived > maxVal) maxVal = p.BytesReceived;
        }

        if (_points.Count == 0 || maxVal <= 0)
        {
            DrawCenteredText(dc, "No traffic in this range", w / 2, h / 2);
            return;
        }

        long tMin, tMax;
        if (_axisStart.HasValue && _axisEnd.HasValue && _axisEnd.Value > _axisStart.Value)
        {
            tMin = _axisStart.Value.Ticks;
            tMax = _axisEnd.Value.Ticks;
        }
        else
        {
            tMin = _points[0].Time.Ticks;
            tMax = _points[_points.Count - 1].Time.Ticks;
            if (tMax <= tMin) tMax = tMin + System.TimeSpan.TicksPerMinute; // single point → give it width
        }

        double XOf(long ticks) => padL + (tMax == tMin ? 0 : (double)(ticks - tMin) / (tMax - tMin) * plotW);
        double YOf(long val) => padT + plotH - (double)val / maxVal * plotH;

        var gridPen = new Pen(GridBrush, 1);
        // Horizontal grid lines + Y labels at 0, ½, 1.
        for (int i = 0; i <= 2; i++)
        {
            long val = (long)(maxVal * (i / 2.0));
            double y = YOf(val);
            dc.DrawLine(gridPen, new Point(padL, y), new Point(padL + plotW, y));
            DrawText(dc, FormatBytes(val), padL - 6, y, rightAlign: true, vCenter: true);
        }

        // X axis: several evenly spaced ticks across the range, with date labels for
        // multi-day ranges and times within a single day.
        var span = System.TimeSpan.FromTicks(tMax - tMin);
        string tfmt = span.TotalDays >= 2 ? "MM-dd" : span.TotalDays >= 1 ? "MM-dd HH:mm" : "HH:mm";
        const int tickCount = 4;
        for (int i = 0; i <= tickCount; i++)
        {
            long t = tMin + (long)((tMax - tMin) * (i / (double)tickCount));
            double x = XOf(t);
            dc.DrawLine(gridPen, new Point(x, padT), new Point(x, padT + plotH));
            var label = new DateTime(t).ToString(tfmt);
            bool rightAlign = i == tickCount;
            bool center = i != 0 && i != tickCount;
            var ft = MakeText(label);
            double lx = rightAlign ? x - ft.Width : center ? x - ft.Width / 2 : x;
            dc.DrawText(ft, new Point(lx, padT + plotH + 4));
        }

        // Received: filled area + line. Sent: line on top.
        var recvGeom = BuildLine(YOf, XOf, useRecv: true);
        var recvArea = BuildArea(YOf, XOf, padT + plotH, useRecv: true);
        if (recvArea != null) dc.DrawGeometry(RecvFill, null, recvArea);
        if (recvGeom != null) dc.DrawGeometry(null, new Pen(RecvBrush, 1.6), recvGeom);

        var sentGeom = BuildLine(YOf, XOf, useRecv: false);
        if (sentGeom != null) dc.DrawGeometry(null, new Pen(SentBrush, 1.6), sentGeom);

        // Keep a sparse connection visible even when it is represented by one
        // minute bucket. The timestamp is the actual bucket time shown on the axis.
        foreach (var p in _points)
        {
            if (p.BytesReceived > 0)
                dc.DrawEllipse(RecvBrush, null, new Point(XOf(p.Time.Ticks), YOf(p.BytesReceived)), 3, 3);
            if (p.BytesSent > 0)
                dc.DrawEllipse(SentBrush, null, new Point(XOf(p.Time.Ticks), YOf(p.BytesSent)), 3, 3);
        }

        var last = _points[^1].Time.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        DrawText(dc, $"Last activity: {last}", w - 12, 6, rightAlign: true, vCenter: false);
    }

    private Geometry? BuildLine(System.Func<long, double> yOf, System.Func<long, double> xOf, bool useRecv)
    {
        if (_points.Count == 0) return null;
        var geo = new StreamGeometry();
        using (var ctx = geo.Open())
        {
            bool first = true;
            foreach (var p in _points)
            {
                var pt = new Point(xOf(p.Time.Ticks), yOf(useRecv ? p.BytesReceived : p.BytesSent));
                if (first) { ctx.BeginFigure(pt, false, false); first = false; }
                else ctx.LineTo(pt, true, false);
            }
        }
        geo.Freeze();
        return geo;
    }

    private Geometry? BuildArea(System.Func<long, double> yOf, System.Func<long, double> xOf, double baseline, bool useRecv)
    {
        if (_points.Count == 0) return null;
        var geo = new StreamGeometry();
        using (var ctx = geo.Open())
        {
            var start = new Point(xOf(_points[0].Time.Ticks), baseline);
            ctx.BeginFigure(start, true, true);
            foreach (var p in _points)
                ctx.LineTo(new Point(xOf(p.Time.Ticks), yOf(useRecv ? p.BytesReceived : p.BytesSent)), true, false);
            ctx.LineTo(new Point(xOf(_points[_points.Count - 1].Time.Ticks), baseline), true, false);
        }
        geo.Freeze();
        return geo;
    }

    private void DrawLegend(DrawingContext dc, double x, double y)
    {
        dc.DrawRectangle(SentBrush, null, new Rect(x, y + 4, 12, 4));
        DrawText(dc, "Sent", x + 16, y + 6, rightAlign: false, vCenter: true);
        dc.DrawRectangle(RecvBrush, null, new Rect(x + 66, y + 4, 12, 4));
        DrawText(dc, "Received", x + 82, y + 6, rightAlign: false, vCenter: true);
    }

    private void DrawCenteredText(DrawingContext dc, string text, double cx, double cy)
    {
        var ft = MakeText(text);
        dc.DrawText(ft, new Point(cx - ft.Width / 2, cy - ft.Height / 2));
    }

    private void DrawText(DrawingContext dc, string text, double x, double y, bool rightAlign, bool vCenter)
    {
        var ft = MakeText(text);
        double dx = rightAlign ? x - ft.Width : x;
        double dy = vCenter ? y - ft.Height / 2 : y;
        dc.DrawText(ft, new Point(dx, dy));
    }

    private FormattedText MakeText(string text)
    {
        double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        // Qualify the enum: FrameworkElement also has an instance FlowDirection property.
        return new FormattedText(text, CultureInfo.InvariantCulture, System.Windows.FlowDirection.LeftToRight,
            Face, 11, TextBrush, dpi);
    }

    private static string FormatBytes(double bytes)
    {
        string[] units = { "B", "KB", "MB", "GB", "TB" };
        int u = 0;
        while (bytes >= 1024 && u < units.Length - 1) { bytes /= 1024; u++; }
        return string.Format(CultureInfo.InvariantCulture, u == 0 ? "{0:0} {1}" : "{0:0.#} {1}", bytes, units[u]);
    }
}
