using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using NetWatch.Collector;

namespace NetWatch;

/// <summary>User-editable settings, persisted as JSON next to the database.</summary>
public sealed class Settings
{
    /// <summary>Exclude the well-known private / internal ranges (RFC1918, loopback, link-local, CGNAT).</summary>
    public bool ExcludePrivateRanges { get; set; } = true;

    /// <summary>Extra CIDR ranges to exclude, e.g. "203.0.113.0/24" or "2001:db8::/32".</summary>
    public List<string> ExcludedCidrs { get; set; } = new();

    /// <summary>Domains to hide. Suffix match: "example.com" also hides "cdn.example.com".</summary>
    public List<string> ExcludedDomains { get; set; } = new();

    /// <summary>Allow on-demand online lookups (VirusTotal).</summary>
    public bool EnableOnlineLookups { get; set; } = true;

    /// <summary>VirusTotal API key (v3). Get a free one at virustotal.com → Profile → API key.</summary>
    public string VirusTotalApiKey { get; set; } = "";

    /// <summary>Run a daily VirusTotal check of the top destination IPs.</summary>
    public bool DailyCheckEnabled { get; set; } = true;

    /// <summary>Automatically resolve country + owner for every destination IP via ip-api.com
    /// (free, no key). Fills the Country/Owner columns and the Overview owner/country charts —
    /// including for domain traffic — without using VirusTotal quota.</summary>
    public bool AutoGeoLookup { get; set; } = true;

    /// <summary>Local time of day for the daily check, "HH:mm".</summary>
    public string DailyCheckTime { get; set; } = "12:00";
}

/// <summary>Loads/saves <see cref="Settings"/> and exposes a compiled <see cref="ExclusionFilter"/>.</summary>
public sealed class SettingsStore
{
    private readonly string _path;
    private readonly object _lock = new();

    public Settings Current { get; private set; }

    /// <summary>Recompiled whenever settings change; safe to read from any thread.</summary>
    public volatile ExclusionFilter Filter;

    /// <summary>Raised after a successful save (on the caller's thread).</summary>
    public event Action? Changed;

    public SettingsStore(string? path = null)
    {
        _path = path ?? DefaultPath();
        Current = Load(_path);
        Filter = ExclusionFilter.FromSettings(Current);
    }

    public static string DefaultPath()
    {
        var dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetWatch");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "settings.json");
    }

    private static Settings Load(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var json = File.ReadAllText(path);
                var s = JsonSerializer.Deserialize<Settings>(json);
                if (s != null) return s;
            }
        }
        catch { /* fall back to defaults on any parse error */ }
        return new Settings();
    }

    public void Save(Settings settings)
    {
        lock (_lock)
        {
            Current = settings;
            Filter = ExclusionFilter.FromSettings(settings);
            try
            {
                var json = JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(_path, json);
            }
            catch { /* ignore disk errors; in-memory settings still apply */ }
        }
        Changed?.Invoke();
    }
}
