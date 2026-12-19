using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using System.Windows.Media;
using NetWatch.Models;
using Brush = System.Windows.Media.Brush;
using Brushes = System.Windows.Media.Brushes;
using Color = System.Windows.Media.Color;
using Pen = System.Windows.Media.Pen;
using Point = System.Windows.Point;
using Size = System.Windows.Size;

namespace NetWatch.Controls;

/// <summary>Dependency-free pie chart with a legend. Feed it slices via <see cref="SetData"/>.</summary>
public sealed class PieChart : FrameworkElement
{
    private IReadOnlyList<PieSlice> _slices = System.Array.Empty<PieSlice>();
    private string _title = "";

    private static readonly Color[] Colors10 =
    {
        Color.FromRgb(0x25,0x63,0xEB), Color.FromRgb(0x16,0xA3,0x4A), Color.FromRgb(0xF5,0x9E,0x0B),
        Color.FromRgb(0xDC,0x26,0x26), Color.FromRgb(0x93,0x33,0xEA), Color.FromRgb(0x0D,0x94,0x88),
        Color.FromRgb(0xDB,0x27,0x77), Color.FromRgb(0x65,0xA3,0x0D), Color.FromRgb(0xEA,0x58,0x0C),
        Color.FromRgb(0x64,0x74,0x8B),
    };

    private static readonly Brush TextBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x33,0x41,0x55)));
    private static readonly Brush TitleBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x0F,0x17,0x2A)));
    private static readonly Typeface Face = new("Segoe UI");

    public PieChart() { MinHeight = 160; SnapsToDevicePixels = true; }

    private static Brush Freeze(Brush b) { b.Freeze(); return b; }

    public void SetData(string title, IReadOnlyList<PieSlice>? slices)
    {
        _title = title ?? "";
        _slices = slices ?? System.Array.Empty<PieSlice>();
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w <= 0 || h <= 0) return;
        dc.DrawRectangle(Brushes.White, null, new Rect(0, 0, w, h));

        // Title
        if (!string.IsNullOrEmpty(_title))
            dc.DrawText(Text(_title, 13, TitleBrush, true), new Point(10, 6));
        double top = 26;

        long total = 0;
        foreach (var s in _slices) total += s.Value;
        if (_slices.Count == 0 || total <= 0)
        {
            dc.DrawText(Text("No data", 12, TextBrush, false), new Point(12, top + 10));
            return;
        }

        double pieSize = Math.Min(w * 0.46, h - top - 12);
        if (pieSize < 40) pieSize = Math.Max(40, Math.Min(w, h) - top - 12);
        double R = pieSize / 2;
        double cx = 10 + R, cy = top + R + 4;

        double angle = -90; // start at top
        for (int i = 0; i < _slices.Count; i++)
        {
            double sweep = 360.0 * _slices[i].Value / total;
            var color = Colors10[i % Colors10.Length];
            DrawWedge(dc, cx, cy, R, angle, angle + sweep, color);
            angle += sweep;
        }

        // Legend
        double lx = cx + R + 18;
        double ly = top + 2;
        for (int i = 0; i < _slices.Count && ly < h - 14; i++)
        {
            var color = Colors10[i % Colors10.Length];
            dc.DrawRectangle(new SolidColorBrush(color), null, new Rect(lx, ly + 2, 11, 11));
            double pct = 100.0 * _slices[i].Value / total;
            var label = $"{_slices[i].Label}  ({pct:0.#}%)";
            dc.DrawText(Text(label, 11, TextBrush, false, w - lx - 16), new Point(lx + 16, ly));
            ly += 18;
        }
    }

    private static void DrawWedge(DrawingContext dc, double cx, double cy, double r, double a0, double a1, Color color)
    {
        var geo = new StreamGeometry();
        using (var ctx = geo.Open())
        {
            var p0 = OnCircle(cx, cy, r, a0);
            var p1 = OnCircle(cx, cy, r, a1);
            ctx.BeginFigure(new Point(cx, cy), true, true);
            ctx.LineTo(p0, true, false);
            ctx.ArcTo(p1, new Size(r, r), 0, (a1 - a0) > 180, SweepDirection.Clockwise, true, false);
        }
        geo.Freeze();
        dc.DrawGeometry(new SolidColorBrush(color), new Pen(Brushes.White, 1), geo);
    }

    private static Point OnCircle(double cx, double cy, double r, double deg)
    {
        double rad = deg * Math.PI / 180.0;
        return new Point(cx + r * Math.Cos(rad), cy + r * Math.Sin(rad));
    }

    private FormattedText Text(string s, double size, Brush brush, bool bold, double maxWidth = 0)
    {
        double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var tf = bold ? new Typeface(Face.FontFamily, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal) : Face;
        // Qualify the enum: FrameworkElement also has an instance FlowDirection property.
        var ft = new FormattedText(s, CultureInfo.InvariantCulture, System.Windows.FlowDirection.LeftToRight, tf, size, brush, dpi)
        {
            MaxLineCount = 1,
            Trimming = TextTrimming.CharacterEllipsis,
        };
        if (maxWidth > 0) ft.MaxTextWidth = maxWidth;
        return ft;
    }
}
