using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using NetWatch.Data;

namespace NetWatch.Enrich;

/// <summary>Result of a VirusTotal reputation check for a domain or IP.</summary>
public sealed class VtResult
{
    public string Item { get; set; } = "";
    public bool IsIp { get; set; }
    public int Malicious { get; set; }
    public int Suspicious { get; set; }
    public int Harmless { get; set; }
    public int Undetected { get; set; }
    public int Total { get; set; }
    public string Verdict { get; set; } = "";     // Malicious / Suspicious / Clean
    public string Owner { get; set; } = "";        // AS owner (IP) or registrar (domain)
    public string Country { get; set; } = "";
    public int Reputation { get; set; }
    public string Link { get; set; } = "";         // VirusTotal GUI details URL
    public string Raw { get; set; } = "";
    public string Note { get; set; } = "";         // error / info message
}

/// <summary>
/// On-demand VirusTotal (API v3) lookups for a selected domain or IP. Only runs
/// when the user asks, so the free-tier rate limit (4/min, 500/day) is easy to
/// stay under. Requires an API key set in Settings.
/// </summary>
public sealed class VirusTotalService
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(25) };

    private readonly Database _db;
    private readonly SettingsStore _settings;

    public VirusTotalService(Database db, SettingsStore settings)
    {
        _db = db;
        _settings = settings;
    }

    public async Task<VtResult> CheckAsync(string rawItem)
    {
        var item = Sanitize(rawItem);
        var res = new VtResult { Item = item };
        if (string.IsNullOrEmpty(item)) { res.Note = "Nothing to check."; return res; }

        res.IsIp = IPAddress.TryParse(item, out _);
        res.Link = res.IsIp
            ? "https://www.virustotal.com/gui/ip-address/" + item
            : "https://www.virustotal.com/gui/domain/" + item;

        if (!_settings.Current.EnableOnlineLookups)
        {
            res.Note = "Online lookups are disabled in Settings.";
            return res;
        }

        var key = (_settings.Current.VirusTotalApiKey ?? "").Trim();
        if (key.Length == 0)
        {
            res.Note = "Set your VirusTotal API key in Settings first.";
            return res;
        }

        var url = res.IsIp
            ? "https://www.virustotal.com/api/v3/ip_addresses/" + item
            : "https://www.virustotal.com/api/v3/domains/" + Uri.EscapeDataString(item);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Add("x-apikey", key);
            using var resp = await Http.SendAsync(req).ConfigureAwait(false);
            var json = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            res.Raw = json;

            if (!resp.IsSuccessStatusCode)
            {
                res.Note = ((int)resp.StatusCode) switch
                {
                    401 => "Invalid VirusTotal API key.",
                    404 => "Not found in VirusTotal.",
                    429 => "VirusTotal rate limit reached (free tier: 4/min, 500/day). Try again shortly.",
                    _ => $"VirusTotal HTTP {(int)resp.StatusCode}.",
                };
                return res;
            }

            Parse(json, res);

            _db.UpsertVt(item, res.IsIp, res.Malicious, res.Suspicious, res.Total,
                         res.Owner, res.Country, res.Reputation, res.Link);

            // For IPs, mirror owner/country into ip_info so the grid columns fill in.
            if (res.IsIp && (res.Country.Length > 0 || res.Owner.Length > 0))
                _db.UpsertGeo(item, res.Country, res.Country, res.Owner);
        }
        catch (Exception ex)
        {
            res.Note = "VirusTotal error: " + ex.Message;
        }

        return res;
    }

    private static void Parse(string json, VtResult res)
    {
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("data", out var data)) return;
        if (!data.TryGetProperty("attributes", out var attr)) return;

        if (attr.TryGetProperty("last_analysis_stats", out var stats) && stats.ValueKind == JsonValueKind.Object)
        {
            res.Malicious = Int(stats, "malicious");
            res.Suspicious = Int(stats, "suspicious");
            res.Harmless = Int(stats, "harmless");
            res.Undetected = Int(stats, "undetected");
            res.Total = res.Malicious + res.Suspicious + res.Harmless + res.Undetected + Int(stats, "timeout");
        }

        res.Reputation = Int(attr, "reputation");
        // Owner only for IPs (AS owner). A domain's "registrar" is misleading, so leave it blank.
        res.Owner = Str(attr, "as_owner");
        res.Country = Str(attr, "country");

        // More than one detection → Malicious; a single detection or a suspicious flag → Suspicious.
        res.Verdict = res.Malicious > 1 ? "Malicious"
            : (res.Malicious == 1 || res.Suspicious > 0) ? "Suspicious" : "Clean";
    }

    /// <summary>Strip scheme/path/port so we send VirusTotal a bare domain or IP.</summary>
    private static string Sanitize(string? item)
    {
        var s = (item ?? "").Trim();
        if (s.Length == 0) return "";
        if (IPAddress.TryParse(s, out _)) return s; // IPv6 literals contain colons — keep as-is

        int scheme = s.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) s = s[(scheme + 3)..];
        int slash = s.IndexOf('/');
        if (slash >= 0) s = s[..slash];
        int colon = s.IndexOf(':');
        if (colon >= 0) s = s[..colon]; // domain:port
        return s.TrimEnd('.').ToLowerInvariant();
    }

    private static int Int(JsonElement el, string name)
        => el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i) ? i : 0;

    private static string Str(JsonElement el, string name)
        => el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
}
