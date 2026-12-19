using System.Windows;
using NetWatch.Data;
using NetWatch.Firewall;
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

/// <summary>Lists current Windows Firewall blocks created by NetWatch, with an Unblock action.</summary>
public sealed class BlockedWindow : Window
{
    private readonly Database _db;
    private readonly FirewallManager _fw;
    private readonly DataGrid _grid;

    public BlockedWindow(Database db, FirewallManager fw)
    {
        _db = db;
        _fw = fw;

        Title = "Blocked items — Windows Firewall";
        Width = 720;
        Height = 420;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new System.Windows.Media.FontFamily("Segoe UI");
        Icon = AppIcon.Image;

        var root = new DockPanel { Margin = new Thickness(14) };

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        DockPanel.SetDock(buttons, Dock.Bottom);

        var unblock = new Button { Content = "Unblock selected", Width = 130, Margin = new Thickness(0, 0, 8, 0) };
        unblock.Click += (_, _) => UnblockSelected();
        var close = new Button { Content = "Close", Width = 90, IsCancel = true };
        close.Click += (_, _) => Close();
        buttons.Children.Add(unblock);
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
        _grid.Columns.Add(Col("Type", nameof(BlockEntry.KindDisplay), 110));
        _grid.Columns.Add(Col("Blocked", nameof(BlockEntry.Key), 0, star: true));
        _grid.Columns.Add(Col("Name", nameof(BlockEntry.Label), 160));
        _grid.Columns.Add(Col("Created", nameof(BlockEntry.Created), 140));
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

    private void Reload() => _grid.ItemsSource = _db.GetBlocks();

    private void UnblockSelected()
    {
        if (_grid.SelectedItem is not BlockEntry entry) return;

        var res = _fw.Remove(entry.RuleName);
        _db.RemoveBlock(entry.Kind, entry.Key);
        Reload();

        if (!res.Ok)
            System.Windows.MessageBox.Show(this,
                "Removed from the list, but the firewall rule may not have been deleted:\n" + res.Error,
                "NetWatch", MessageBoxButton.OK, MessageBoxImage.Warning);
    }
}
