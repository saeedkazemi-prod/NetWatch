using System.Linq;
using System.Windows;
using NetWatch.Collector;
using NetWatch.Data;
using NetWatch.Enrich;
using NetWatch.Firewall;
using NetWatch.Monitoring;
using WinForms = System.Windows.Forms;

namespace NetWatch;

public partial class App : System.Windows.Application
{
    private SettingsStore _store = null!;
    private Database _db = null!;
    private EtwCollector _collector = null!;
    private VirusTotalService _vt = null!;
    private FirewallManager _firewall = null!;
    private DailyChecker _daily = null!;
    private GeoEnricher _geo = null!;
    private WinForms.NotifyIcon _tray = null!;
    private WinForms.ToolStripMenuItem _clearAlertItem = null!;
    private MainWindow? _window;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Keep the collector alive after the dashboard window is closed.
        ShutdownMode = ShutdownMode.OnExplicitShutdown;

        _store = new SettingsStore();

        _db = new Database();
        _db.Initialize();

        _vt = new VirusTotalService(_db, _store);
        _firewall = new FirewallManager();
        _daily = new DailyChecker(_db, _store, _vt, Notify, ReportMalicious);
        _geo = new GeoEnricher(_db, _store);

        _collector = new EtwCollector(_db, _store);
        try
        {
            _collector.Start();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(
                "Failed to start traffic collection.\n" +
                "The app must be run as Administrator (ETW kernel tracing requires elevation).\n\n" + ex.Message,
                "NetWatch", MessageBoxButton.OK, MessageBoxImage.Error);
        }

        SetupTray();
        _daily.Start();
        _geo.Start();
        RefreshAlertState(); // restore a red tray marker if a threat was pending from before

        bool startMinimized = e.Args.Any(a =>
            a.Equals("--minimized", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("--tray", StringComparison.OrdinalIgnoreCase));

        if (!startMinimized) ShowDashboard();
    }

    private void SetupTray()
    {
        _tray = new WinForms.NotifyIcon
        {
            Icon = AppIcon.LoadTrayIcon(),
            Visible = true,
            Text = "NetWatch — Network Monitor",
        };

        var menu = new WinForms.ContextMenuStrip();
        menu.Items.Add("Open dashboard", null, (_, _) => ShowDashboard());
        menu.Items.Add("Settings…", null, (_, _) => OpenSettings());
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add("Run VirusTotal check now", null, (_, _) => _daily.RunNow());
        menu.Items.Add("VirusTotal whitelist…", null, (_, _) => OpenWhitelist());
        menu.Items.Add("Malicious list…", null, (_, _) => { ShowDashboard(); _window?.OpenMaliciousList(); });
        _clearAlertItem = new WinForms.ToolStripMenuItem("Clear threat alert") { Enabled = false };
        _clearAlertItem.Click += (_, _) => ClearAlert();
        menu.Items.Add(_clearAlertItem);
        menu.Items.Add(new WinForms.ToolStripSeparator());

        var autostart = new WinForms.ToolStripMenuItem("Start with Windows")
        {
            Checked = Autostart.IsEnabled(),
            CheckOnClick = true,
        };
        var revertingAutostart = false;
        autostart.CheckedChanged += (_, _) =>
        {
            if (revertingAutostart) return;
            if (autostart.Checked && !Autostart.IsInProtectedLocation())
            {
                var answer = System.Windows.MessageBox.Show(
                    "NetWatch will start with administrator rights at every logon, but this copy " +
                    "is in a folder that normal programs can modify. Malware running as your user " +
                    "could replace NetWatch.exe and gain administrator rights.\n\n" +
                    "Safer: move NetWatch to C:\\Program Files\\NetWatch first.\n\n" +
                    "Enable Start with Windows anyway?",
                    "NetWatch — Security warning",
                    System.Windows.MessageBoxButton.YesNo,
                    System.Windows.MessageBoxImage.Warning,
                    System.Windows.MessageBoxResult.No);
                if (answer != System.Windows.MessageBoxResult.Yes)
                {
                    revertingAutostart = true;
                    autostart.Checked = false;
                    revertingAutostart = false;
                    return;
                }
            }
            try { Autostart.Set(autostart.Checked); }
            catch { /* ignore registry write failures */ }
        };
        menu.Items.Add(autostart);

        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => ExitApp());

        _tray.ContextMenuStrip = menu;
        _tray.DoubleClick += (_, _) => ShowDashboard();
        // Clicking the threat balloon opens the dashboard (where the banner + links live).
        _tray.BalloonTipClicked += (_, _) => ShowDashboard();
    }

    private void ShowDashboard()
    {
        if (_window == null)
        {
            _window = new MainWindow(_db, _collector, _store, _vt, _firewall, ReportMalicious);
            _window.AlertCleared += ClearAlert;
            _window.AlertStateChanged += RefreshAlertStateSafe;
            _window.Closed += (_, _) => _window = null;
        }

        _window.Show();
        if (_window.WindowState == WindowState.Minimized)
            _window.WindowState = WindowState.Normal;
        _window.Activate();
        _window.RefreshAlertBanner();
    }

    private void OpenSettings()
    {
        var win = new SettingsWindow(_store);
        if (_window != null && _window.IsVisible) win.Owner = _window;
        win.ShowDialog();
    }

    private void OpenWhitelist()
    {
        var win = new WhitelistWindow(_db);
        if (_window != null && _window.IsVisible) win.Owner = _window;
        win.ShowDialog();
    }

    // Called by the daily checker (any thread) → show a tray balloon on the UI thread.
    private void Notify(NotifyLevel level, string title, string message)
    {
        Dispatcher.BeginInvoke(() =>
        {
            var icon = level switch
            {
                NotifyLevel.Error => WinForms.ToolTipIcon.Error,
                NotifyLevel.Warning => WinForms.ToolTipIcon.Warning,
                _ => WinForms.ToolTipIcon.Info,
            };
            try { _tray?.ShowBalloonTip(12000, title, message, icon); } catch { /* ignore */ }
        });
    }

    // Central handler for a malicious/suspicious VirusTotal result (from the background
    // scanner OR a manual check). Records it in the malicious history, and — unless the
    // user has already marked this destination as "not malicious" — raises the persistent
    // alert (red tray + banner) and a clickable toast. Safe to call from any thread.
    public void ReportMalicious(string dest, VtResult res)
    {
        string apps = "";
        try { apps = _db.GetAppNamesForDest(dest); } catch { /* ignore */ }

        var status = _db.GetMaliciousStatus(dest);
        _db.UpsertMalicious(dest, res.IsIp, res.Malicious, res.Total, apps, res.Link ?? "");

        if (status == "dismissed") return; // user said it's a false positive → never alarm again

        var detail = $"{dest} ({res.Malicious} malicious of {res.Total} engines)";
        var appPart = string.IsNullOrEmpty(apps) ? "" : $"\nApp(s): {apps}";
        var msg = "⛔ Malicious destination flagged by VirusTotal:\n" + detail + appPart;

        _db.SetMeta(DailyChecker.AlertActiveKey, "1");
        _db.SetMeta(DailyChecker.AlertMsgKey, msg);
        _db.SetMeta(DailyChecker.AlertTimeKey, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        _db.SetMeta(DailyChecker.AlertDestKey, dest);
        _db.SetMeta(DailyChecker.AlertLinkKey, res.Link ?? "");
        _db.SetMeta(DailyChecker.AlertAppsKey, apps);

        RefreshAlertStateSafe();
        Notify(NotifyLevel.Error, "NetWatch — Threat detected", msg + "\nClick to open NetWatch.");
    }

    // Persistent threat marker: red tray icon + enabled "Clear" item + window banner,
    // driven by the alert flag in the database (survives restarts until cleared).
    private void RefreshAlertState()
    {
        bool active = _db.GetMeta(DailyChecker.AlertActiveKey) == "1";
        try
        {
            _tray.Icon = active ? AppIcon.LoadAlertTrayIcon() : AppIcon.LoadTrayIcon();
            _tray.Text = active ? "NetWatch — Threat detected (open to review)" : "NetWatch — Network Monitor";
        }
        catch { /* ignore icon errors */ }
        if (_clearAlertItem != null) _clearAlertItem.Enabled = active;
        _window?.RefreshAlertBanner();
    }

    private void RefreshAlertStateSafe() => Dispatcher.BeginInvoke(new Action(RefreshAlertState));

    private void ClearAlert()
    {
        _db.SetMeta(DailyChecker.AlertActiveKey, "");
        RefreshAlertState();
    }

    private void ExitApp()
    {
        try { _daily.Stop(); } catch { /* ignore */ }
        try { _geo.Stop(); } catch { /* ignore */ }
        try { _collector.Stop(); } catch { /* ignore */ }
        if (_tray != null)
        {
            _tray.Visible = false;
            _tray.Dispose();
        }
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _daily?.Stop(); } catch { /* ignore */ }
        try { _geo?.Stop(); } catch { /* ignore */ }
        try { _collector?.Stop(); } catch { /* ignore */ }
        base.OnExit(e);
    }
}
