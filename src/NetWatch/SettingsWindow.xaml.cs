using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows;
using NetWatch.Collector;

namespace NetWatch;

public partial class SettingsWindow : Window
{
    private readonly SettingsStore _store;
    private readonly ObservableCollection<string> _cidrs = new();
    private readonly ObservableCollection<string> _domains = new();

    public SettingsWindow(SettingsStore store)
    {
        InitializeComponent();
        _store = store;

        var s = store.Current;
        ChkPrivate.IsChecked = s.ExcludePrivateRanges;
        ChkLoopback.IsChecked = s.IncludeLoopback;
        ChkOnline.IsChecked = s.EnableOnlineLookups;
        VtKeyInput.Text = s.VirusTotalApiKey;
        ChkDaily.IsChecked = s.DailyCheckEnabled;
        ChkGeo.IsChecked = s.AutoGeoLookup;
        foreach (var c in s.ExcludedCidrs) _cidrs.Add(c);
        foreach (var d in s.ExcludedDomains) _domains.Add(d);

        CidrList.ItemsSource = _cidrs;
        DomainList.ItemsSource = _domains;
    }

    private void BtnAddCidr_Click(object sender, RoutedEventArgs e)
    {
        var text = CidrInput.Text?.Trim() ?? "";
        if (text.Length == 0) return;
        if (!IsValidCidr(text))
        {
            System.Windows.MessageBox.Show(this, "Not a valid CIDR. Example: 10.0.0.0/8 or 2001:db8::/32",
                "NetWatch", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!_cidrs.Contains(text)) _cidrs.Add(text);
        CidrInput.Clear();
    }

    private void BtnRemoveCidr_Click(object sender, RoutedEventArgs e)
    {
        if (CidrList.SelectedItem is string sel) _cidrs.Remove(sel);
    }

    private void BtnAddDomain_Click(object sender, RoutedEventArgs e)
    {
        var text = (DomainInput.Text?.Trim() ?? "").TrimStart('.').ToLowerInvariant();
        if (text.Length == 0) return;
        if (!_domains.Contains(text)) _domains.Add(text);
        DomainInput.Clear();
    }

    private void BtnRemoveDomain_Click(object sender, RoutedEventArgs e)
    {
        if (DomainList.SelectedItem is string sel) _domains.Remove(sel);
    }

    private void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        var settings = new Settings
        {
            ExcludePrivateRanges = ChkPrivate.IsChecked == true,
            IncludeLoopback = ChkLoopback.IsChecked == true,
            EnableOnlineLookups = ChkOnline.IsChecked == true,
            VirusTotalApiKey = VtKeyInput.Text?.Trim() ?? "",
            DailyCheckEnabled = ChkDaily.IsChecked == true,
            AutoGeoLookup = ChkGeo.IsChecked == true,
            ExcludedCidrs = _cidrs.ToList(),
            ExcludedDomains = _domains.ToList(),
        };
        _store.Save(settings);
        DialogResult = true;
        Close();
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private static bool IsValidCidr(string text)
    {
        var parts = text.Split('/');
        if (parts.Length != 2) return false;
        if (!System.Net.IPAddress.TryParse(parts[0], out var ip)) return false;
        if (!int.TryParse(parts[1], out var prefix)) return false;
        int max = ip.GetAddressBytes().Length * 8;
        return prefix >= 0 && prefix <= max;
    }
}
