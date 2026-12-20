using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetWatch.Collector;

namespace NetWatch;

/// <summary>User-editable settings, persisted as JSON next to the database.</summary>
public sealed class Settings
{
    /// <summary>Exclude the well-known private / internal ranges (RFC1918, loopback, link-local, CGNAT).</summary>
    public bool ExcludePrivateRanges { get; set; } = true;

    /// <summary>Record loopback traffic such as 127.0.0.1 and ::1. Off by default to reduce noise.</summary>
    public bool IncludeLoopback { get; set; } = false;

    /// <summary>Extra CIDR ranges to exclude, e.g. "203.0.113.0/24" or "2001:db8::/32".</summary>
    public List<string> ExcludedCidrs { get; set; } = new();

    /// <summary>Domains to hide. Suffix match: "example.com" also hides "cdn.example.com".</summary>
    public List<string> ExcludedDomains { get; set; } = new();

    /// <summary>Allow on-demand online lookups (VirusTotal).</summary>
    public bool EnableOnlineLookups { get; set; } = true;

    /// <summary>VirusTotal API key (v3). Kept in memory only; persisted with Windows DPAPI.</summary>
    [JsonIgnore]
    public string VirusTotalApiKey { get; set; } = "";

    /// <summary>DPAPI-protected VirusTotal key stored in settings.json.</summary>
    [JsonPropertyName("VirusTotalApiKeyProtected")]
    public string VirusTotalApiKeyProtected { get; set; } = "";

    /// <summary>Run a daily VirusTotal check of the top destination IPs.</summary>
    public bool DailyCheckEnabled { get; set; } = true;

    /// <summary>Automatically resolve country + owner for every destination IP via an HTTPS
    /// geo lookup (free, no key). Fills the Country/Owner columns and the Overview owner/country charts —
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
                var json = File.ReadAllText(path, Encoding.UTF8);
                var s = JsonSerializer.Deserialize<Settings>(json);
                if (s != null)
                {
                    s.VirusTotalApiKey = SettingsCrypto.Unprotect(s.VirusTotalApiKeyProtected);

                    // Migrate the pre-DPAPI format once. It is intentionally read
                    // only for compatibility and is removed on the next save.
                    using var doc = JsonDocument.Parse(json);
                    if (s.VirusTotalApiKey.Length == 0 &&
                        doc.RootElement.TryGetProperty("VirusTotalApiKey", out var legacy) &&
                        legacy.ValueKind == JsonValueKind.String)
                    {
                        s.VirusTotalApiKey = legacy.GetString() ?? "";
                    }
                    return s;
                }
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
                settings.VirusTotalApiKeyProtected = SettingsCrypto.Protect(settings.VirusTotalApiKey);
                var json = JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(_path, json, Encoding.UTF8);
            }
            catch { /* ignore disk errors; in-memory settings still apply */ }
        }
        Changed?.Invoke();
    }
}

/// <summary>Small Windows-only DPAPI wrapper. The key can only be decrypted by this user.</summary>
internal static class SettingsCrypto
{
    private const int CryptProtectUiForbidden = 0x1;

    public static string Protect(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var plain = Encoding.UTF8.GetBytes(value);
        var input = new Blob(plain);
        try
        {
            if (!CryptProtectData(ref input, null, IntPtr.Zero, null, IntPtr.Zero,
                    CryptProtectUiForbidden, out var output))
                return "";
            try { return Convert.ToBase64String(output.ToArray()); }
            finally { LocalFree(output.Data); }
        }
        finally { input.Dispose(); }
    }

    public static string Unprotect(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "";
        try
        {
            var input = new Blob(Convert.FromBase64String(value));
            try
            {
                if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, null, IntPtr.Zero,
                        CryptProtectUiForbidden, out var output))
                    return "";
                try { return Encoding.UTF8.GetString(output.ToArray()); }
                finally { LocalFree(output.Data); }
            }
            finally { input.Dispose(); }
        }
        catch { return ""; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob : IDisposable
    {
        public int Length;
        public IntPtr Data;

        public Blob(byte[] bytes)
        {
            Length = bytes.Length;
            Data = Marshal.AllocHGlobal(Length);
            Marshal.Copy(bytes, 0, Data, Length);
        }

        public byte[] ToArray()
        {
            var bytes = new byte[Length];
            if (Length > 0) Marshal.Copy(Data, bytes, 0, Length);
            return bytes;
        }

        public void Dispose()
        {
            if (Data != IntPtr.Zero) Marshal.FreeHGlobal(Data);
            Data = IntPtr.Zero;
            Length = 0;
        }
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref Blob dataIn, string? description,
        IntPtr entropy, string? reserved, IntPtr prompt, int flags, out Blob dataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob dataIn, IntPtr description,
        IntPtr entropy, string? reserved, IntPtr prompt, int flags, out Blob dataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
