using System.Windows;
using NetWatch.Data;
using NetWatch.Models;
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

namespace NetWatch;

/// <summary>Lists IPs the daily VirusTotal check whitelisted, with a Remove action (re-checks it next time).</summary>
public sealed class WhitelistWindow : Window
{
    private readonly Database _db;
    private readonly DataGrid _grid;

    public WhitelistWindow(Database db)
    {
        _db = db;

        Title = "VirusTotal whitelist";
        Width = 900;
        Height = 460;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new System.Windows.Media.FontFamily("Segoe UI");
        Icon = AppIcon.Image;

        var root = new DockPanel { Margin = new Thickness(14) };

        var hint = new System.Windows.Controls.TextBlock
        {
            Text = "IPs found clean by the daily check are listed here and skipped on later days. Remove one to have it checked again.",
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

        var remove = new Button { Content = "Remove selected", Width = 130, Margin = new Thickness(0, 0, 8, 0) };
        remove.Click += (_, _) => RemoveSelected();
        var close = new Button { Content = "Close", Width = 90, IsCancel = true };
        close.Click += (_, _) => Close();
        buttons.Children.Add(remove);
        buttons.Children.Add(close);
        root.Children.Add(buttons);

        _grid = new DataGrid
        {
            AutoGenerateColumns = false,
            IsReadOnly = true,
            CanUserAddRows = false,
            HeadersVisibility = System.Windows.Controls.DataGridHeadersVisibility.Column,
            SelectionMode = System.Windows.Controls.DataGridSelectionMode.Single,
        };
        _grid.Columns.Add(Col("Type", nameof(WhitelistEntry.Kind), 70));
        _grid.Columns.Add(Col("Destination", nameof(WhitelistEntry.Dest), 0, star: true));
        _grid.Columns.Add(Col("Country", nameof(WhitelistEntry.Country), 70));
        _grid.Columns.Add(Col("Owner", nameof(WhitelistEntry.Owner), 160));
        _grid.Columns.Add(Col("Sent", nameof(WhitelistEntry.SentText), 80));
        _grid.Columns.Add(Col("Received", nameof(WhitelistEntry.ReceivedText), 80));
        _grid.Columns.Add(Col("Apps", nameof(WhitelistEntry.AppCount), 55));
        _grid.Columns.Add(Col("Added", nameof(WhitelistEntry.Added), 140));
        root.Children.Add(_grid);

        Content = root;
        Loaded += (_, _) => Reload();
    }

    private static DataGridTextColumn Col(string header, string path, double width, bool star = false)
        => new()
        {
            Header = header,
            Binding = new Binding(path),
            Width = star ? new DataGridLength(1, System.Windows.Controls.DataGridLengthUnitType.Star) : new DataGridLength(width),
        };

    private void Reload() => _grid.ItemsSource = _db.GetWhitelist();

    private void RemoveSelected()
    {
        if (_grid.SelectedItem is not WhitelistEntry entry) return;
        _db.RemoveFromWhitelist(entry.Dest);
        Reload();
    }
}
