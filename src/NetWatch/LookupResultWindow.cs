using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Navigation;
using NetWatch.Enrich;
// UseWindowsForms pulls System.Windows.Forms / System.Drawing in as implicit global
// usings, so these names collide. Aliases pin them to their WPF types.
using Button = System.Windows.Controls.Button;
using TextBox = System.Windows.Controls.TextBox;
using GroupBox = System.Windows.Controls.GroupBox;
using FontFamily = System.Windows.Media.FontFamily;
using Brush = System.Windows.Media.Brush;
using Brushes = System.Windows.Media.Brushes;
using HorizontalAlignment = System.Windows.HorizontalAlignment;

namespace NetWatch;

/// <summary>Shows a VirusTotal reputation result for a domain or IP.</summary>
public sealed class LookupResultWindow : Window
{
    public LookupResultWindow(VtResult r)
    {
        Title = "VirusTotal — " + r.Item;
        Width = 600;
        Height = 560;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Segoe UI");
        Icon = AppIcon.Image;

        var root = new DockPanel { Margin = new Thickness(16) };

        var close = new Button { Content = "Close", Width = 90, HorizontalAlignment = HorizontalAlignment.Right, IsCancel = true };
        close.Click += (_, _) => Close();
        DockPanel.SetDock(close, Dock.Bottom);
        root.Children.Add(close);

        // Clickable details link.
        if (!string.IsNullOrEmpty(r.Link))
        {
            var linkText = new TextBlock { Margin = new Thickness(0, 8, 0, 0) };
            var link = new Hyperlink(new Run("View full report on VirusTotal ↗"))
            {
                NavigateUri = SafeUri(r.Link),
            };
            link.RequestNavigate += OnNavigate;
            linkText.Inlines.Add(link);
            DockPanel.SetDock(linkText, Dock.Bottom);
            root.Children.Add(linkText);
        }

        var fields = new Grid { Margin = new Thickness(0, 0, 0, 12) };
        fields.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(140) });
        fields.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        DockPanel.SetDock(fields, Dock.Top);

        int row = 0;
        AddRow(fields, ref row, "Item", r.Item);
        AddRow(fields, ref row, "Type", r.IsIp ? "IP address" : "Domain");

        var verdictBrush = r.Malicious > 0 ? Brushes.Red
            : r.Suspicious > 0 ? Brushes.DarkOrange
            : string.IsNullOrEmpty(r.Verdict) ? Brushes.Black : Brushes.Green;
        AddRow(fields, ref row, "Verdict", string.IsNullOrEmpty(r.Verdict) ? "—" : r.Verdict, verdictBrush, bold: true);

        AddRow(fields, ref row, "Detections",
            $"{r.Malicious} malicious, {r.Suspicious} suspicious  (of {r.Total} engines)");
        AddRow(fields, ref row, "Owner", r.Owner);
        if (r.IsIp) AddRow(fields, ref row, "Country", r.Country);
        AddRow(fields, ref row, "Reputation", r.Reputation.ToString());
        if (!string.IsNullOrEmpty(r.Note))
            AddRow(fields, ref row, "Note", r.Note);
        root.Children.Add(fields);

        var rawGroup = new GroupBox { Header = "Raw VirusTotal response" };
        rawGroup.Content = new TextBox
        {
            Text = string.IsNullOrEmpty(r.Raw) ? "(no data)" : r.Raw,
            IsReadOnly = true,
            TextWrapping = TextWrapping.NoWrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Consolas, Courier New"),
            FontSize = 12,
        };
        root.Children.Add(rawGroup);

        Content = root;
    }

    private static System.Uri? SafeUri(string url)
        => System.Uri.TryCreate(url, System.UriKind.Absolute, out var u) ? u : null;

    private static void OnNavigate(object sender, RequestNavigateEventArgs e)
    {
        if (!UrlGuard.IsAllowed(e.Uri.AbsoluteUri)) return;
        try { Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true }); }
        catch { /* no default browser */ }
        e.Handled = true;
    }

    private static void AddRow(Grid grid, ref int row, string label, string value, Brush? valueBrush = null, bool bold = false)
    {
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var l = new TextBlock
        {
            Text = label,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 3, 8, 3),
        };
        Grid.SetRow(l, row);
        Grid.SetColumn(l, 0);
        grid.Children.Add(l);

        var v = new TextBox
        {
            Text = string.IsNullOrEmpty(value) ? "—" : value,
            IsReadOnly = true,
            BorderThickness = new Thickness(0),
            Background = Brushes.Transparent,
            Margin = new Thickness(0, 3, 0, 3),
            TextWrapping = TextWrapping.Wrap,
            FontWeight = bold ? FontWeights.Bold : FontWeights.Normal,
        };
        if (valueBrush != null) v.Foreground = valueBrush;
        Grid.SetRow(v, row);
        Grid.SetColumn(v, 1);
        grid.Children.Add(v);

        row++;
    }
}
