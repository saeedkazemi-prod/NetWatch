using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using NetWatch.Collector;
using NetWatch.Data;

namespace NetWatch.Enrich;

/// <summary>
/// Background geo/owner enricher. Fills <c>ip_info</c> (country + owner) for every remote IP
/// that lacks it — including the IPs behind <b>domain</b> traffic, since each connection to a
/// domain already recorded the IP it went to — using ip-api.com's free batch endpoint (up to
/// 100 IPs per request, paced under its ~15 requests/min limit; no API key, HTTP only).
///
/// This makes the Country/Owner columns and the Overview "by owner" / "by country" charts fill
/// in automatically, without spending any VirusTotal quota (VirusTotal stays only for the
/// malicious verdict).
/// </summary>
public sealed class GeoEnricher : IDisposable
{
    private const string BatchUrl =
        "http://ip-api.com/batch?fields=status,message,query,countryCode,country,isp,org,as,asname";
    private const int BatchSize = 100;                                   // ip-api max IPs per batch
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(6); // ~10 batches/min, under the 15/min cap

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };

    private readonly Database _db;
    private readonly SettingsStore _settings;

    private System.Threading.Timer? _timer;
    private volatile bool _running;
    private DateTime _pausedUntil = DateTime.MinValue;

    public GeoEnricher(Database db, SettingsStore settings)
    {
        _db = db;
        _settings = settings;
    }

    public void Start()
        => _timer = new System.Threading.Timer(_ => Tick(), null, TimeSpan.FromSeconds(8), Interval);

    public void Stop() { _timer?.Dispose(); _timer = null; }
    public void Dispose() => Stop();

    private void Tick()
    {
        if (_running) return;
        if (!_settings.Current.AutoGeoLookup) return;
        if (DateTime.Now < _pausedUntil) return;
        _ = RunAsync();
    }

    private async Task RunAsync()
    {
        if (_running) return;
        _running = true;
        try
        {
            var candidates = _db.GetIpsMissingGeo(BatchSize);

            // Only look up public IPs (samples already drop private ranges, but double-check).
            var ips = new List<string>();
            foreach (var ip in candidates)
                if (IPAddress.TryParse(ip, out var addr) && NetUtil.IsRecordableRemote(addr) && !NetUtil.IsPrivate(addr))
                    ips.Add(ip);

            if (ips.Count == 0) return;

            var body = JsonSerializer.Serialize(ips);
            using var req = new HttpRequestMessage(HttpMethod.Post, BatchUrl)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };

            using var resp = await Http.SendAsync(req).ConfigureAwait(false);

            if ((int)resp.StatusCode == 429)      // rate-limited — back off a minute
            {
                _pausedUntil = DateTime.Now.AddSeconds(60);
                return;
            }
            if (!resp.IsSuccessStatusCode)         // transient server/network issue — short pause
            {
                _pausedUntil = DateTime.Now.AddSeconds(30);
                return;
            }

            var json = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return;

            foreach (var el in doc.RootElement.EnumerateArray())
            {
                var ip = Str(el, "query");
                if (ip.Length == 0) continue;

                if (Str(el, "status") != "success")
                {
                    // Record the attempt (empty geo) so this IP is skipped for a while (see GetIpsMissingGeo).
                    _db.UpsertGeo(ip, "", "", "");
                    continue;
                }

                var cc = Str(el, "countryCode");
                var country = Str(el, "country");
                var owner = FirstNonEmpty(Str(el, "org"), Str(el, "isp"), Str(el, "asname"), StripAs(Str(el, "as")));
                _db.UpsertGeo(ip, cc, country, owner);
            }
        }
        catch { /* transient error — retry next tick */ }
        finally { _running = false; }
    }

    private static string FirstNonEmpty(params string[] values)
    {
        foreach (var v in values)
            if (!string.IsNullOrWhiteSpace(v)) return v.Trim();
        return "";
    }

    /// <summary>Turn "AS15169 Google LLC" into "Google LLC" (drop the leading ASxxxx token).</summary>
    private static string StripAs(string asField)
    {
        var s = (asField ?? "").Trim();
        if (s.Length == 0) return "";
        int sp = s.IndexOf(' ');
        return sp > 0 ? s[(sp + 1)..].Trim() : s;
    }

    private static string Str(JsonElement el, string name)
        => el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
}
