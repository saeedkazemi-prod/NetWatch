using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace NetWatch;

/// <summary>Loads the embedded app icon for windows (WPF) and the tray (WinForms).</summary>
internal static class AppIcon
{
    private static readonly System.Uri Uri = new("pack://application:,,,/Resources/app.ico");
    private static readonly System.Uri AlertUri = new("pack://application:,,,/Resources/app_alert.ico");
    private static ImageSource? _image;

    /// <summary>Icon for WPF <c>Window.Icon</c>.</summary>
    public static ImageSource Image => _image ??= BitmapFrame.Create(Uri);

    /// <summary>Icon for the WinForms tray <c>NotifyIcon</c>.</summary>
    public static System.Drawing.Icon LoadTrayIcon() => LoadIcon(Uri);

    /// <summary>Red "threat" variant for the tray while an alert is active.</summary>
    public static System.Drawing.Icon LoadAlertTrayIcon() => LoadIcon(AlertUri);

    private static System.Drawing.Icon LoadIcon(System.Uri uri)
    {
        try
        {
            var info = System.Windows.Application.GetResourceStream(uri);
            if (info?.Stream != null) return new System.Drawing.Icon(info.Stream);
        }
        catch { /* fall back below */ }
        return System.Drawing.SystemIcons.Application;
    }
}
