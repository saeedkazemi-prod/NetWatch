using System.Globalization;
using System.Windows.Data;

namespace NetWatch.Converters;

/// <summary>Formats a byte count as B / KB / MB / GB while binding to the raw numeric value (so columns still sort numerically).</summary>
public sealed class BytesToHumanConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object? parameter, CultureInfo culture)
    {
        double bytes = value switch
        {
            long l => l,
            int i => i,
            double d => d,
            _ => 0d,
        };

        string[] units = { "B", "KB", "MB", "GB", "TB", "PB" };
        int u = 0;
        while (bytes >= 1024 && u < units.Length - 1) { bytes /= 1024; u++; }
        var fmt = u == 0 ? "{0:0} {1}" : "{0:0.##} {1}";
        return string.Format(CultureInfo.InvariantCulture, fmt, bytes, units[u]);
    }

    public object ConvertBack(object value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
