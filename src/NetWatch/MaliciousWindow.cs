using System;
using System.Net;
using System.Windows;
using NetWatch.Data;
using NetWatch.Models;
using NetWatch.Monitoring;
using Binding = System.Windows.Data.Binding;
using Button = System.Windows.Controls.Button;
using DataGrid = System.Windows.Controls.DataGrid;
using DataGridLength = System.Windows.Controls.DataGridLength;
using DataGridTextColumn = System.Windows.Controls.DataGridTextColumn;
using Dock = System.Windows.Controls.Dock;
using DockPanel = System.Windows.Controls.DockPanel;
using HorizontalAlignment = System.Windows.HorizontalAlignment;
using Orientation = System.Windows.Controls.Orientation;
using StackPanel = System.Windows.Controls.StackPanel;
using TextBlock = System.Windows.Controls.TextBlock;

namespace NetWatch;

/// <summary>
/// History of destinations VirusTotal flagged as malicious/suspicious, with the app(s)
/// that connected and a VirusTotal link. The user can open the report, jump to the
/// destination in the dashboard, or mark an item as "not malicious" (a false positive) —
/// which stops it from raising the alarm again.
/// </summary>
public sealed class MaliciousWindow : Window
{
    private readonly Database _db;
    private readonly Action<string> _showInDest;   // jump to By destination filtered to a dest
    private readonly Action _onAlertChanged;        // ask App to re-sync the tray + banner
    private readonly DataGrid _grid;

    public MaliciousWindow(Database db, Action<string> showInDest, Action onAlertChanged)
    {
        _db = db;
        _showInDest = showInDest;
        _onAlertChanged = onAlertChanged;

        Title = "Malicious destinations";
        Width = 1000;
        Height = 480;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new System.Windows.Media.FontFamily("Segoe UI");
        Icon = AppIcon.Image;

        var root = new DockPanel { Margin = new Thickness(14) };

        var hint = new TextBlock
        {
            Text = "Destinations VirusTotal flagged. Select one to open its report, show it in the dashboard, "
                 + "or set your verdict. Marking an item “Not malicious” stops it from raising the alarm again.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 8),
            Foreground = System.Windows.Media.Brushes.DimGray,
        };
        DockPanel.SetDock(hint, Dock.Top);
        root.Children.Add(hint);

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        DockPanel.SetDock(buttons, Dock.Bottom);

        buttons.Children.Add(MakeButton("Open in VirusTotal", 150, OpenVt));
        buttons.Children.Add(MakeButton("Show in Destinations", 160, ShowInDest));
        buttons.Children.Add(MakeButton("Mark not malicious", 150, () => SetStatus("dismissed")));
        buttons.Children.Add(MakeButton("Mark malicious", 130, () => SetStatus("active")));
        buttons.Children.Add(MakeButton("Remove", 90, RemoveSelected));
        var close = new Button { Content = "Close", Width = 80, IsCancel = true };
        close.Click += (_, _) => Close();
        buttons.Children.Add(close);
        root.Children.Add(buttons);

        _grid = new DataGrid
        {
            AutoGenerateColumns = false,
            IsReadOnly = true,
            CanUserAddRows = false,
            HeadersVisibility = System.Windows.Controls.DataGridHeadersVisibility.Column,
            SelectionMode = System.Windows.Controls.DataGridSelectionMode.Single,
            RowStyle = BuildRowStyle(),
        };
        _grid.Columns.Add(Col("Detected", nameof(MaliciousEntry.LastDetected), 140));
        _grid.Columns.Add(Col("Type", nameof(MaliciousEntry.Kind), 65));
        _grid.Columns.Add(Col("Destination", nameof(MaliciousEntry.Dest), 0, star: true));
        _grid.Columns.Add(Col("Application(s)", nameof(MaliciousEntry.Apps), 0, star: true));
        _grid.Columns.Add(Col("Detections", nameof(MaliciousEntry.Detections), 90));
        _grid.Columns.Add(Col("Status", nameof(MaliciousEntry.StatusDisplay), 110));
        _grid.MouseDoubleClick += (_, _) => OpenVt();
        root.Children.Add(_grid);

        Content = root;
        Loaded += (_, _) => Reload();
    }

    // Color rows by the user's/VirusTotal's verdict: malicious (active) = red, not-malicious
    // (dismissed) = green.
    private static Style BuildRowStyle()
    {
        var style = new Style(typeof(System.Windows.Controls.DataGridRow));

        var mal = new System.Windows.DataTrigger
        {
            Binding = new Binding(nameof(MaliciousEntry.Status)),
            Value = "active",
        };
        mal.Setters.Add(new Setter(System.Windows.Controls.DataGridRow.BackgroundProperty, SolidBrush(0xFD, 0xE2, 0xE1)));
        mal.Setters.Add(new Setter(System.Windows.Controls.DataGridRow.ForegroundProperty, SolidBrush(0xB0, 0x00, 0x20)));

        var safe = new System.Windows.DataTrigger
        {
            Binding = new Binding(nameof(MaliciousEntry.Status)),
            Value = "dismissed",
        };
        safe.Setters.Add(new Setter(System.Windows.Controls.DataGridRow.BackgroundProperty, SolidBrush(0xE6, 0xF4, 0xEA)));
        safe.Setters.Add(new Setter(System.Windows.Controls.DataGridRow.ForegroundProperty, SolidBrush(0x1B, 0x5E, 0x20)));

        style.Triggers.Add(mal);
        style.Triggers.Add(safe);
        return style;
    }

    private static System.Windows.Media.SolidColorBrush SolidBrush(byte r, byte g, byte b)
    {
        var br = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(r, g, b));
        br.Freeze();
        return br;
    }

    private static Button MakeButton(string text, double width, Action onClick)
    {
        var b = new Button { Content = text, Width = width, Margin = new Thickness(0, 0, 8, 0) };
        b.Click += (_, _) => onClick();
        return b;
    }

    private static DataGridTextColumn Col(string header, string path, double width, bool star = false)
        => new()
        {
            Header = header,
            Binding = new Binding(path),
            Width = star ? new DataGridLength(1, System.Windows.Controls.DataGridLengthUnitType.Star) : new DataGridLength(width),
        };

    private void Reload() => _grid.ItemsSource = _db.GetMaliciousLog();

    private MaliciousEntry? Selected => _grid.SelectedItem as MaliciousEntry;

    private void OpenVt()
    {
        if (Selected is not { } e) return;
        var url = !string.IsNullOrEmpty(e.Link) ? e.Link : VtUrlFor(e.Dest);
        if (!UrlGuard.IsAllowed(url)) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch { /* ignore */ }
    }

    private void ShowInDest()
    {
        if (Selected is not { } e) return;
        _showInDest?.Invoke(e.Dest);
        Close();
    }

    private void SetStatus(string status)
    {
        if (Selected is not { } e) return;
        _db.SetMaliciousStatus(e.Dest, status);

        // If the currently-active alert is for this destination and the user just marked it
        // "not malicious", clear the alarm too so the red marker goes away.
        if (status == "dismissed" && _db.GetMeta(DailyChecker.AlertDestKey) == e.Dest)
            _db.SetMeta(DailyChecker.AlertActiveKey, "");

        _onAlertChanged?.Invoke();
        Reload();
    }

    private void RemoveSelected()
    {
        if (Selected is not { } e) return;
        _db.RemoveMalicious(e.Dest);
        Reload();
    }

    private static string VtUrlFor(string dest)
    {
        if (string.IsNullOrEmpty(dest)) return "https://www.virustotal.com/";
        var kind = IPAddress.TryParse(dest, out _) ? "ip-address" : "domain";
        return $"https://www.virustotal.com/gui/{kind}/{dest}";
    }
}
