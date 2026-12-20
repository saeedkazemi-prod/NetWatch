using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using Microsoft.Data.Sqlite;
using NetWatch.Models;

namespace NetWatch.Data;

/// <summary>
/// SQLite storage. The dashboard reads from the minute-resolution <c>samples</c>
/// table so every view can be filtered by an arbitrary date+time window. The
/// day-aggregated <c>connections</c> table is still written for completeness.
/// Each call opens a pooled connection (WAL) so writer and readers stay concurrent.
/// </summary>
public sealed class Database
{
    private readonly string _connectionString;

    public string DbPath { get; }

    public Database(string? dbPath = null)
    {
        DbPath = dbPath ?? DefaultDbPath();
        Directory.CreateDirectory(Path.GetDirectoryName(DbPath)!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true,
            Cache = SqliteCacheMode.Shared,
        }.ToString();
    }

    public static string DefaultDbPath()
    {
        var dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetWatch");
        return Path.Combine(dir, "netwatch.db");
    }

    private SqliteConnection Open()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using (var pragma = conn.CreateCommand())
        {
            pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;";
            pragma.ExecuteNonQuery();
        }
        return conn;
    }

    public void Initialize()
    {
        using var conn = Open();

        // Migrate older schemas by dropping tables that lack a new column (derived data
        // that refills). vt_whitelist gained 'dest'; samples gained 'protocol'.
        DropIfMissingColumn(conn, "vt_whitelist", "dest");
        DropIfMissingColumn(conn, "samples", "protocol");

        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
CREATE TABLE IF NOT EXISTS connections (
    day            TEXT    NOT NULL,
    process_name   TEXT    NOT NULL,
    process_path   TEXT    NOT NULL,
    protocol       TEXT    NOT NULL,
    remote_ip      TEXT    NOT NULL,
    remote_port    INTEGER NOT NULL,
    domain         TEXT    NOT NULL DEFAULT '',
    bytes_sent     INTEGER NOT NULL DEFAULT 0,
    bytes_received INTEGER NOT NULL DEFAULT 0,
    first_seen     TEXT    NOT NULL,
    last_seen      TEXT    NOT NULL,
    PRIMARY KEY (day, process_path, remote_ip, remote_port, protocol)
);
CREATE INDEX IF NOT EXISTS idx_conn_ip ON connections(remote_ip);

CREATE TABLE IF NOT EXISTS ip_info (
    ip            TEXT PRIMARY KEY,
    country_code  TEXT NOT NULL DEFAULT '',
    country       TEXT NOT NULL DEFAULT '',
    org           TEXT NOT NULL DEFAULT '',
    whois_org     TEXT NOT NULL DEFAULT '',
    whois_country TEXT NOT NULL DEFAULT '',
    whois_net     TEXT NOT NULL DEFAULT '',
    updated       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vt_info (
    item        TEXT PRIMARY KEY,
    is_ip       INTEGER NOT NULL DEFAULT 0,
    malicious   INTEGER NOT NULL DEFAULT 0,
    suspicious  INTEGER NOT NULL DEFAULT 0,
    total       INTEGER NOT NULL DEFAULT 0,
    owner       TEXT NOT NULL DEFAULT '',
    country     TEXT NOT NULL DEFAULT '',
    reputation  INTEGER NOT NULL DEFAULT 0,
    link        TEXT NOT NULL DEFAULT '',
    updated     TEXT NOT NULL DEFAULT ''
);

-- Minute-resolution traffic; the source for every time-windowed dashboard view.
CREATE TABLE IF NOT EXISTS samples (
    bucket         TEXT    NOT NULL,   -- 'yyyy-MM-dd HH:mm' (local minute)
    process_path   TEXT    NOT NULL,
    process_name   TEXT    NOT NULL DEFAULT '',
    protocol       TEXT    NOT NULL DEFAULT '',
    remote_ip      TEXT    NOT NULL,
    remote_port    INTEGER NOT NULL DEFAULT 0,
    domain         TEXT    NOT NULL DEFAULT '',
    bytes_sent     INTEGER NOT NULL DEFAULT 0,
    bytes_received INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, process_path, remote_ip, remote_port, protocol)
);
CREATE INDEX IF NOT EXISTS idx_samples_bucket ON samples(bucket);
CREATE INDEX IF NOT EXISTS idx_samples_app    ON samples(process_path);
CREATE INDEX IF NOT EXISTS idx_samples_dest   ON samples(domain, remote_ip);

CREATE TABLE IF NOT EXISTS blocks (
    kind      TEXT NOT NULL,
    key       TEXT NOT NULL,
    label     TEXT NOT NULL DEFAULT '',
    rule_name TEXT NOT NULL DEFAULT '',
    created   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, key)
);

CREATE TABLE IF NOT EXISTS vt_whitelist (
    dest           TEXT PRIMARY KEY,
    is_ip          INTEGER NOT NULL DEFAULT 0,
    country        TEXT NOT NULL DEFAULT '',
    owner          TEXT NOT NULL DEFAULT '',
    bytes_sent     INTEGER NOT NULL DEFAULT 0,
    bytes_received INTEGER NOT NULL DEFAULT 0,
    app_count      INTEGER NOT NULL DEFAULT 0,
    added          TEXT NOT NULL DEFAULT '',
    last_checked   TEXT NOT NULL DEFAULT ''
);

-- Destinations we've asked VirusTotal about recently (so we don't re-check within 24h).
CREATE TABLE IF NOT EXISTS vt_checked (
    dest       TEXT PRIMARY KEY,
    checked_at TEXT NOT NULL DEFAULT ''
);

-- History of destinations VirusTotal flagged as malicious/suspicious. status is the
-- user's verdict: 'active' (real threat, keeps alarming) or 'dismissed' (user said it's
-- a false positive, never alarm on it again).
CREATE TABLE IF NOT EXISTS malicious_log (
    dest           TEXT PRIMARY KEY,
    is_ip          INTEGER NOT NULL DEFAULT 0,
    malicious      INTEGER NOT NULL DEFAULT 0,
    total          INTEGER NOT NULL DEFAULT 0,
    apps           TEXT NOT NULL DEFAULT '',
    link           TEXT NOT NULL DEFAULT '',
    first_detected TEXT NOT NULL DEFAULT '',
    last_detected  TEXT NOT NULL DEFAULT '',
    count          INTEGER NOT NULL DEFAULT 0,
    status         TEXT NOT NULL DEFAULT 'active'
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);";
        cmd.ExecuteNonQuery();

        // Bound growth: drop samples older than 60 days.
        using var prune = conn.CreateCommand();
        prune.CommandText = "DELETE FROM samples WHERE substr(bucket,1,10) < $cutoff;";
        prune.Parameters.AddWithValue("$cutoff", DateTime.Now.AddDays(-60).ToString("yyyy-MM-dd"));
        prune.ExecuteNonQuery();
    }

    private static void DropIfMissingColumn(SqliteConnection conn, string table, string column)
    {
        using var chk = conn.CreateCommand();
        chk.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=$t;";
        chk.Parameters.AddWithValue("$t", table);
        if (Convert.ToInt64(chk.ExecuteScalar() ?? 0L) == 0) return; // table absent

        chk.CommandText = $"SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name=$c;";
        chk.Parameters.AddWithValue("$c", column);
        if (Convert.ToInt64(chk.ExecuteScalar() ?? 0L) == 0)
        {
            chk.CommandText = $"DROP TABLE {table};";
            chk.Parameters.Clear();
            chk.ExecuteNonQuery();
        }
    }

    // ---- meta (key/value) --------------------------------------------------

    public string? GetMeta(string key)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT value FROM meta WHERE key = $k;";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar() as string;
    }

    public void SetMeta(string key, string value)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO meta (key, value) VALUES ($k, $v) ON CONFLICT(key) DO UPDATE SET value = excluded.value;";
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", value ?? "");
        cmd.ExecuteNonQuery();
    }

    // ---- VirusTotal whitelist + check log ---------------------------------

    public void AddToWhitelist(WhitelistEntry e)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT INTO vt_whitelist (dest, is_ip, country, owner, bytes_sent, bytes_received, app_count, added, last_checked)
VALUES ($dest, $isip, $country, $owner, $sent, $recv, $apps, $added, $checked)
ON CONFLICT(dest) DO UPDATE SET
    is_ip=excluded.is_ip, country=excluded.country, owner=excluded.owner,
    bytes_sent=excluded.bytes_sent, bytes_received=excluded.bytes_received,
    app_count=excluded.app_count, last_checked=excluded.last_checked;";
        var now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        cmd.Parameters.AddWithValue("$dest", e.Dest);
        cmd.Parameters.AddWithValue("$isip", e.IsIp ? 1 : 0);
        cmd.Parameters.AddWithValue("$country", e.Country ?? "");
        cmd.Parameters.AddWithValue("$owner", e.Owner ?? "");
        cmd.Parameters.AddWithValue("$sent", e.BytesSent);
        cmd.Parameters.AddWithValue("$recv", e.BytesReceived);
        cmd.Parameters.AddWithValue("$apps", e.AppCount);
        cmd.Parameters.AddWithValue("$added", string.IsNullOrEmpty(e.Added) ? now : e.Added);
        cmd.Parameters.AddWithValue("$checked", string.IsNullOrEmpty(e.LastChecked) ? now : e.LastChecked);
        cmd.ExecuteNonQuery();
    }

    public void RemoveFromWhitelist(string dest)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM vt_whitelist WHERE dest = $dest;";
        cmd.Parameters.AddWithValue("$dest", dest);
        cmd.ExecuteNonQuery();
    }

    public List<WhitelistEntry> GetWhitelist()
    {
        var list = new List<WhitelistEntry>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT dest, is_ip, country, owner, bytes_sent, bytes_received, app_count, added, last_checked
FROM vt_whitelist ORDER BY added DESC;";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new WhitelistEntry
            {
                Dest = r.GetString(0),
                IsIp = r.GetInt64(1) != 0,
                Country = r.GetString(2),
                Owner = r.GetString(3),
                BytesSent = r.GetInt64(4),
                BytesReceived = r.GetInt64(5),
                AppCount = r.GetInt32(6),
                Added = r.GetString(7),
                LastChecked = r.GetString(8),
            });
        return list;
    }

    public void RecordChecked(string dest)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO vt_checked (dest, checked_at) VALUES ($d, $t) ON CONFLICT(dest) DO UPDATE SET checked_at = excluded.checked_at;";
        cmd.Parameters.AddWithValue("$d", dest);
        cmd.Parameters.AddWithValue("$t", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        cmd.ExecuteNonQuery();
    }

    /// <summary>
    /// Busiest destinations of the last 24h that are neither whitelisted nor checked
    /// within the last 24h — the scanner's work queue (top by traffic first).
    /// </summary>
    public List<WhitelistEntry> GetCheckCandidates(int limit, IReadOnlyList<string> excludedDomains)
    {
        var list = new List<WhitelistEntry>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT CASE WHEN c.domain <> '' THEN c.domain ELSE c.remote_ip END AS dest,
       SUM(c.bytes_sent) AS sent, SUM(c.bytes_received) AS recv,
       COUNT(DISTINCT c.process_path) AS apps
FROM samples c
WHERE c.bucket >= $since
  AND (CASE WHEN c.domain <> '' THEN c.domain ELSE c.remote_ip END) NOT IN (SELECT dest FROM vt_whitelist)
  AND (CASE WHEN c.domain <> '' THEN c.domain ELSE c.remote_ip END) NOT IN
        (SELECT dest FROM vt_checked WHERE checked_at > $cutoff){excl}
GROUP BY dest
ORDER BY (SUM(c.bytes_sent) + SUM(c.bytes_received)) DESC
LIMIT $limit;";
        var since = DateTime.Now.AddHours(-24);
        cmd.Parameters.AddWithValue("$since", since.ToString("yyyy-MM-dd HH:mm"));
        cmd.Parameters.AddWithValue("$cutoff", since.ToString("yyyy-MM-dd HH:mm:ss"));
        cmd.Parameters.AddWithValue("$limit", limit);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new WhitelistEntry
            {
                Dest = r.GetString(0),
                BytesSent = r.GetInt64(1),
                BytesReceived = r.GetInt64(2),
                AppCount = r.GetInt32(3),
            });
        return list;
    }

    // ---- writers -----------------------------------------------------------

    /// <summary>Add a batch of aggregated increments to the day table.</summary>
    public void UpsertBatch(IReadOnlyCollection<ConnectionDelta> deltas)
    {
        if (deltas.Count == 0) return;
        using var conn = Open();
        using var tx = conn.BeginTransaction();
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = @"
INSERT INTO connections
    (day, process_name, process_path, protocol, remote_ip, remote_port, domain,
     bytes_sent, bytes_received, first_seen, last_seen)
VALUES
    ($day, $pname, $ppath, $proto, $ip, $port, $domain, $sent, $recv, $first, $last)
ON CONFLICT(day, process_path, remote_ip, remote_port, protocol) DO UPDATE SET
    bytes_sent     = bytes_sent     + excluded.bytes_sent,
    bytes_received = bytes_received + excluded.bytes_received,
    last_seen      = MAX(last_seen, excluded.last_seen),
    first_seen     = MIN(first_seen, excluded.first_seen),
    domain         = CASE WHEN excluded.domain <> '' THEN excluded.domain ELSE connections.domain END,
    process_name   = CASE WHEN excluded.process_name <> '' THEN excluded.process_name ELSE connections.process_name END;";
        var pDay = P(cmd, "$day"); var pName = P(cmd, "$pname"); var pPath = P(cmd, "$ppath");
        var pProto = P(cmd, "$proto"); var pIp = P(cmd, "$ip"); var pPort = P(cmd, "$port");
        var pDomain = P(cmd, "$domain"); var pSent = P(cmd, "$sent"); var pRecv = P(cmd, "$recv");
        var pFirst = P(cmd, "$first"); var pLast = P(cmd, "$last");
        foreach (var d in deltas)
        {
            pDay.Value = d.Day; pName.Value = d.ProcessName; pPath.Value = d.ProcessPath;
            pProto.Value = d.Protocol; pIp.Value = d.RemoteIp; pPort.Value = d.RemotePort;
            pDomain.Value = d.Domain; pSent.Value = d.BytesSent; pRecv.Value = d.BytesReceived;
            pFirst.Value = d.FirstSeen; pLast.Value = d.LastSeen;
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    /// <summary>Add minute-bucketed samples (chart + time-windowed views) in one transaction.</summary>
    public void UpsertSamples(IReadOnlyCollection<ConnectionDelta> deltas)
    {
        if (deltas.Count == 0) return;
        using var conn = Open();
        using var tx = conn.BeginTransaction();
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = @"
INSERT INTO samples (bucket, process_path, process_name, protocol, remote_ip, remote_port, domain, bytes_sent, bytes_received)
VALUES ($bucket, $ppath, $pname, $proto, $ip, $port, $domain, $sent, $recv)
ON CONFLICT(bucket, process_path, remote_ip, remote_port, protocol) DO UPDATE SET
    bytes_sent     = bytes_sent     + excluded.bytes_sent,
    bytes_received = bytes_received + excluded.bytes_received,
    process_name   = CASE WHEN excluded.process_name <> '' THEN excluded.process_name ELSE process_name END,
    domain         = CASE WHEN excluded.domain <> '' THEN excluded.domain ELSE domain END;";
        var pBucket = P(cmd, "$bucket"); var pPath = P(cmd, "$ppath"); var pName = P(cmd, "$pname");
        var pProto = P(cmd, "$proto"); var pIp = P(cmd, "$ip"); var pPort = P(cmd, "$port");
        var pDomain = P(cmd, "$domain"); var pSent = P(cmd, "$sent"); var pRecv = P(cmd, "$recv");
        foreach (var d in deltas)
        {
            pBucket.Value = d.LastSeen.Length >= 16 ? d.LastSeen[..16] : d.LastSeen;
            pPath.Value = d.ProcessPath; pName.Value = d.ProcessName; pProto.Value = d.Protocol;
            pIp.Value = d.RemoteIp; pPort.Value = d.RemotePort; pDomain.Value = d.Domain;
            pSent.Value = d.BytesSent; pRecv.Value = d.BytesReceived;
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    private static SqliteParameter P(SqliteCommand cmd, string name)
    {
        var p = cmd.CreateParameter(); p.ParameterName = name; cmd.Parameters.Add(p); return p;
    }

    public void BackfillDomain(string remoteIp, string domain)
    {
        if (string.IsNullOrEmpty(remoteIp) || string.IsNullOrEmpty(domain)) return;
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE connections SET domain = $d WHERE remote_ip = $ip AND domain = '';";
        cmd.Parameters.AddWithValue("$d", domain);
        cmd.Parameters.AddWithValue("$ip", remoteIp);
        cmd.ExecuteNonQuery();
    }

    // ---- IP enrichment (geo + WHOIS) --------------------------------------

    public void UpsertGeo(string ip, string countryCode, string country, string org)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT INTO ip_info (ip, country_code, country, org, updated)
VALUES ($ip, $cc, $country, $org, $upd)
ON CONFLICT(ip) DO UPDATE SET
    country_code = excluded.country_code, country = excluded.country,
    org = excluded.org, updated = excluded.updated;";
        cmd.Parameters.AddWithValue("$ip", ip);
        cmd.Parameters.AddWithValue("$cc", countryCode ?? "");
        cmd.Parameters.AddWithValue("$country", country ?? "");
        cmd.Parameters.AddWithValue("$org", org ?? "");
        cmd.Parameters.AddWithValue("$upd", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        cmd.ExecuteNonQuery();
    }

    public void UpsertWhois(string ip, string whoisOrg, string whoisCountry, string whoisNet)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT INTO ip_info (ip, whois_org, whois_country, whois_net, updated)
VALUES ($ip, $org, $country, $net, $upd)
ON CONFLICT(ip) DO UPDATE SET
    whois_org = excluded.whois_org, whois_country = excluded.whois_country,
    whois_net = excluded.whois_net, updated = excluded.updated;";
        cmd.Parameters.AddWithValue("$ip", ip);
        cmd.Parameters.AddWithValue("$org", whoisOrg ?? "");
        cmd.Parameters.AddWithValue("$country", whoisCountry ?? "");
        cmd.Parameters.AddWithValue("$net", whoisNet ?? "");
        cmd.Parameters.AddWithValue("$upd", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        cmd.ExecuteNonQuery();
    }

    public void UpsertVt(string item, bool isIp, int malicious, int suspicious, int total,
                         string owner, string country, int reputation, string link)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT INTO vt_info (item, is_ip, malicious, suspicious, total, owner, country, reputation, link, updated)
VALUES ($item, $isip, $mal, $susp, $total, $owner, $country, $rep, $link, $upd)
ON CONFLICT(item) DO UPDATE SET
    is_ip=excluded.is_ip, malicious=excluded.malicious, suspicious=excluded.suspicious,
    total=excluded.total, owner=excluded.owner, country=excluded.country,
    reputation=excluded.reputation, link=excluded.link, updated=excluded.updated;";
        cmd.Parameters.AddWithValue("$item", item);
        cmd.Parameters.AddWithValue("$isip", isIp ? 1 : 0);
        cmd.Parameters.AddWithValue("$mal", malicious);
        cmd.Parameters.AddWithValue("$susp", suspicious);
        cmd.Parameters.AddWithValue("$total", total);
        cmd.Parameters.AddWithValue("$owner", owner ?? "");
        cmd.Parameters.AddWithValue("$country", country ?? "");
        cmd.Parameters.AddWithValue("$rep", reputation);
        cmd.Parameters.AddWithValue("$link", link ?? "");
        cmd.Parameters.AddWithValue("$upd", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        cmd.ExecuteNonQuery();
    }

    public IpInfo? GetIpInfo(string ip)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT ip, country_code, country, org, whois_org, whois_country, whois_net, updated
FROM ip_info WHERE ip = $ip;";
        cmd.Parameters.AddWithValue("$ip", ip);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new IpInfo
        {
            Ip = r.GetString(0), CountryCode = r.GetString(1), Country = r.GetString(2), Org = r.GetString(3),
            WhoisOrg = r.GetString(4), WhoisCountry = r.GetString(5), WhoisNet = r.GetString(6), Updated = r.GetString(7),
        };
    }

    /// <summary>
    /// Distinct public remote IPs (from all traffic, including domains) that still have no
    /// country in ip_info. Rows that were attempted but came back empty are skipped for a
    /// while (via the 'updated' timestamp) so we don't hammer un-resolvable IPs every tick.
    /// </summary>
    public List<string> GetIpsMissingGeo(int limit)
    {
        var list = new List<string>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT DISTINCT c.remote_ip FROM samples c
LEFT JOIN ip_info gi ON gi.ip = c.remote_ip
WHERE c.remote_ip <> ''
  AND (gi.ip IS NULL OR (gi.country_code = '' AND (gi.updated = '' OR gi.updated < $retry)))
LIMIT $lim;";
        cmd.Parameters.AddWithValue("$retry", DateTime.Now.AddHours(-6).ToString("yyyy-MM-dd HH:mm:ss"));
        cmd.Parameters.AddWithValue("$lim", limit);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }

    // ---- Firewall blocks ---------------------------------------------------

    public void AddBlock(string kind, string key, string label, string ruleName)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT INTO blocks (kind, key, label, rule_name, created)
VALUES ($kind, $key, $label, $rule, $created)
ON CONFLICT(kind, key) DO UPDATE SET label=excluded.label, rule_name=excluded.rule_name, created=excluded.created;";
        cmd.Parameters.AddWithValue("$kind", kind);
        cmd.Parameters.AddWithValue("$key", key);
        cmd.Parameters.AddWithValue("$label", label ?? "");
        cmd.Parameters.AddWithValue("$rule", ruleName ?? "");
        cmd.Parameters.AddWithValue("$created", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        cmd.ExecuteNonQuery();
    }

    public void RemoveBlock(string kind, string key)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM blocks WHERE kind = $kind AND key = $key;";
        cmd.Parameters.AddWithValue("$kind", kind);
        cmd.Parameters.AddWithValue("$key", key);
        cmd.ExecuteNonQuery();
    }

    public bool IsBlocked(string kind, string key)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM blocks WHERE kind = $kind AND key = $key LIMIT 1;";
        cmd.Parameters.AddWithValue("$kind", kind);
        cmd.Parameters.AddWithValue("$key", key);
        using var r = cmd.ExecuteReader();
        return r.Read();
    }

    public List<BlockEntry> GetBlocks()
    {
        var list = new List<BlockEntry>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT kind, key, label, rule_name, created FROM blocks ORDER BY created DESC;";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new BlockEntry
            {
                Kind = r.GetString(0), Key = r.GetString(1), Label = r.GetString(2),
                RuleName = r.GetString(3), Created = r.GetString(4),
            });
        return list;
    }

    // ---- Malicious history -------------------------------------------------

    /// <summary>
    /// Record (or refresh) a destination VirusTotal flagged. A brand-new row starts as
    /// 'active'; on a repeat hit the counters/apps/link refresh but the user's verdict
    /// (status) is preserved, so a dismissed false-positive stays dismissed.
    /// </summary>
    public void UpsertMalicious(string dest, bool isIp, int malicious, int total, string apps, string link)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT INTO malicious_log (dest, is_ip, malicious, total, apps, link, first_detected, last_detected, count, status)
VALUES ($dest, $isip, $mal, $total, $apps, $link, $now, $now, 1, 'active')
ON CONFLICT(dest) DO UPDATE SET
    is_ip=excluded.is_ip, malicious=excluded.malicious, total=excluded.total,
    apps=CASE WHEN excluded.apps <> '' THEN excluded.apps ELSE malicious_log.apps END,
    link=CASE WHEN excluded.link <> '' THEN excluded.link ELSE malicious_log.link END,
    last_detected=excluded.last_detected, count=malicious_log.count + 1;";
        var now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        cmd.Parameters.AddWithValue("$dest", dest);
        cmd.Parameters.AddWithValue("$isip", isIp ? 1 : 0);
        cmd.Parameters.AddWithValue("$mal", malicious);
        cmd.Parameters.AddWithValue("$total", total);
        cmd.Parameters.AddWithValue("$apps", apps ?? "");
        cmd.Parameters.AddWithValue("$link", link ?? "");
        cmd.Parameters.AddWithValue("$now", now);
        cmd.ExecuteNonQuery();
    }

    /// <summary>The user's verdict for a destination: "active", "dismissed", or null if never flagged.</summary>
    public string? GetMaliciousStatus(string dest)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT status FROM malicious_log WHERE dest = $d;";
        cmd.Parameters.AddWithValue("$d", dest);
        return cmd.ExecuteScalar() as string;
    }

    public void SetMaliciousStatus(string dest, string status)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE malicious_log SET status = $s WHERE dest = $d;";
        cmd.Parameters.AddWithValue("$s", status);
        cmd.Parameters.AddWithValue("$d", dest);
        cmd.ExecuteNonQuery();
    }

    public void RemoveMalicious(string dest)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM malicious_log WHERE dest = $d;";
        cmd.Parameters.AddWithValue("$d", dest);
        cmd.ExecuteNonQuery();
    }

    public List<MaliciousEntry> GetMaliciousLog()
    {
        var list = new List<MaliciousEntry>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT dest, is_ip, malicious, total, apps, link, first_detected, last_detected, count, status
FROM malicious_log ORDER BY last_detected DESC;";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new MaliciousEntry
            {
                Dest = r.GetString(0),
                IsIp = r.GetInt64(1) != 0,
                Malicious = r.GetInt32(2),
                Total = r.GetInt32(3),
                Apps = r.GetString(4),
                Link = r.GetString(5),
                FirstDetected = r.GetString(6),
                LastDetected = r.GetString(7),
                Count = r.GetInt32(8),
                Status = r.GetString(9),
            });
        return list;
    }

    /// <summary>Distinct app names that connected to a destination in the last 7 days (comma-joined).</summary>
    public string GetAppNamesForDest(string dest)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT DISTINCT CASE WHEN c.process_name <> '' THEN c.process_name ELSE c.process_path END AS app
FROM samples c
WHERE (c.domain = $key OR (c.domain = '' AND c.remote_ip = $key))
  AND c.bucket >= $since
ORDER BY app
LIMIT 8;";
        cmd.Parameters.AddWithValue("$key", dest);
        cmd.Parameters.AddWithValue("$since", DateTime.Now.AddDays(-7).ToString("yyyy-MM-dd HH:mm"));
        var names = new List<string>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                if (!r.IsDBNull(0) && r.GetString(0).Length > 0)
                    names.Add(r.GetString(0));
        return string.Join(", ", names);
    }

    // ---- Dashboard queries (time-windowed over samples) --------------------
    // from/to are 'yyyy-MM-dd HH:mm' and compared against samples.bucket.

    /// <summary>Earliest sample minute recorded today, or null if none.</summary>
    public string? GetFirstBucketToday()
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT MIN(bucket) FROM samples WHERE substr(bucket,1,10) = $d;";
        cmd.Parameters.AddWithValue("$d", DateTime.Now.ToString("yyyy-MM-dd"));
        return cmd.ExecuteScalar() as string;
    }

    /// <summary>Returns the first and last recorded minute for a destination.</summary>
    public (string? first, string? last) GetDestinationRange(string destination)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT MIN(c.bucket), MAX(c.bucket)
FROM samples c
WHERE c.domain = $key OR (c.domain = '' AND c.remote_ip = $key);";
        cmd.Parameters.AddWithValue("$key", destination);
        using var r = cmd.ExecuteReader();
        if (r.Read())
            return (r.IsDBNull(0) ? null : r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1));
        return (null, null);
    }

    public (long sent, long received) GetTotals(string from, string to, IReadOnlyList<string> excludedDomains)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT COALESCE(SUM(c.bytes_sent),0), COALESCE(SUM(c.bytes_received),0)
FROM samples c WHERE c.bucket BETWEEN $from AND $to{excl};";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        using var r = cmd.ExecuteReader();
        if (r.Read()) return (r.GetInt64(0), r.GetInt64(1));
        return (0, 0);
    }

    public List<AppUsage> GetApps(string from, string to, IReadOnlyList<string> excludedDomains)
    {
        var list = new List<AppUsage>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT c.process_path, MAX(c.process_name) AS name,
       SUM(c.bytes_sent), SUM(c.bytes_received),
       COUNT(DISTINCT c.remote_ip || ':' || c.remote_port), MAX(c.bucket)
FROM samples c
WHERE c.bucket BETWEEN $from AND $to{excl}
GROUP BY c.process_path
ORDER BY (SUM(c.bytes_sent) + SUM(c.bytes_received)) DESC;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new AppUsage
            {
                ProcessPath = r.GetString(0),
                ProcessName = r.IsDBNull(1) ? "" : r.GetString(1),
                BytesSent = r.GetInt64(2),
                BytesReceived = r.GetInt64(3),
                DestinationCount = r.GetInt32(4),
                LastSeen = ParseTime(r.IsDBNull(5) ? null : r.GetString(5)),
            });
        return list;
    }

    public List<DestinationRow> GetDestinationsForApp(string processPath, string from, string to, IReadOnlyList<string> excludedDomains)
    {
        var list = new List<DestinationRow>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT c.domain, c.remote_ip, c.remote_port, c.protocol,
       SUM(c.bytes_sent), SUM(c.bytes_received), MAX(c.bucket),
       COALESCE(gi.country_code,''), COALESCE(gi.country,''), COALESCE(gi.org,''), COALESCE(gi.whois_org,'')
FROM samples c LEFT JOIN ip_info gi ON gi.ip = c.remote_ip
WHERE c.process_path = $p AND c.bucket BETWEEN $from AND $to{excl}
GROUP BY c.remote_ip, c.remote_port, c.protocol, c.domain
ORDER BY (SUM(c.bytes_sent) + SUM(c.bytes_received)) DESC;";
        cmd.Parameters.AddWithValue("$p", processPath);
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new DestinationRow
            {
                Domain = r.GetString(0), RemoteIp = r.GetString(1), RemotePort = r.GetInt32(2), Protocol = r.GetString(3),
                BytesSent = r.GetInt64(4), BytesReceived = r.GetInt64(5), LastSeen = ParseTime(r.IsDBNull(6) ? null : r.GetString(6)),
                CountryCode = r.GetString(7), Country = r.GetString(8), Org = r.GetString(9), WhoisOrg = r.GetString(10),
            });
        return list;
    }

    public List<DestinationUsage> GetDestinations(string from, string to, IReadOnlyList<string> excludedDomains)
    {
        var list = new List<DestinationUsage>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT CASE WHEN c.domain <> '' THEN c.domain ELSE c.remote_ip END AS dest,
       MAX(c.remote_ip), MAX(c.domain),
       SUM(c.bytes_sent), SUM(c.bytes_received),
       COUNT(DISTINCT c.process_path), MAX(c.bucket),
       MAX(COALESCE(gi.country_code,'')), MAX(COALESCE(gi.country,'')),
       MAX(COALESCE(gi.org,'')), MAX(COALESCE(gi.whois_org,''))
FROM samples c LEFT JOIN ip_info gi ON gi.ip = c.remote_ip
WHERE c.bucket BETWEEN $from AND $to{excl}
GROUP BY dest
ORDER BY (SUM(c.bytes_sent) + SUM(c.bytes_received)) DESC;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new DestinationUsage
            {
                Destination = r.GetString(0),
                RemoteIp = r.IsDBNull(1) ? "" : r.GetString(1),
                Domain = r.IsDBNull(2) ? "" : r.GetString(2),
                BytesSent = r.GetInt64(3), BytesReceived = r.GetInt64(4), AppCount = r.GetInt32(5),
                LastSeen = ParseTime(r.IsDBNull(6) ? null : r.GetString(6)),
                CountryCode = r.GetString(7), Country = r.GetString(8), Org = r.GetString(9), WhoisOrg = r.GetString(10),
            });
        return list;
    }

    public List<AppRow> GetAppsForDestination(string destinationKey, string from, string to, IReadOnlyList<string> excludedDomains)
    {
        var list = new List<AppRow>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT c.process_path, MAX(c.process_name), SUM(c.bytes_sent), SUM(c.bytes_received), MAX(c.bucket)
FROM samples c
WHERE c.bucket BETWEEN $from AND $to
  AND (c.domain = $key OR (c.domain = '' AND c.remote_ip = $key)){excl}
GROUP BY c.process_path
ORDER BY (SUM(c.bytes_sent) + SUM(c.bytes_received)) DESC;";
        cmd.Parameters.AddWithValue("$key", destinationKey);
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new AppRow
            {
                ProcessPath = r.GetString(0), ProcessName = r.IsDBNull(1) ? "" : r.GetString(1),
                BytesSent = r.GetInt64(2), BytesReceived = r.GetInt64(3), LastSeen = ParseTime(r.IsDBNull(4) ? null : r.GetString(4)),
            });
        return list;
    }

    public List<DestinationRow> GetAllDestinations(string from, string to, IReadOnlyList<string> excludedDomains)
    {
        var list = new List<DestinationRow>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT c.domain, c.remote_ip, c.remote_port, c.protocol,
       SUM(c.bytes_sent), SUM(c.bytes_received), MAX(c.bucket),
       COALESCE(gi.country_code,''), COALESCE(gi.country,''), COALESCE(gi.org,''), COALESCE(gi.whois_org,'')
FROM samples c LEFT JOIN ip_info gi ON gi.ip = c.remote_ip
WHERE c.bucket BETWEEN $from AND $to{excl}
GROUP BY c.remote_ip, c.remote_port, c.protocol, c.domain
ORDER BY (SUM(c.bytes_sent) + SUM(c.bytes_received)) DESC;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new DestinationRow
            {
                Domain = r.GetString(0), RemoteIp = r.GetString(1), RemotePort = r.GetInt32(2), Protocol = r.GetString(3),
                BytesSent = r.GetInt64(4), BytesReceived = r.GetInt64(5), LastSeen = ParseTime(r.IsDBNull(6) ? null : r.GetString(6)),
                CountryCode = r.GetString(7), Country = r.GetString(8), Org = r.GetString(9), WhoisOrg = r.GetString(10),
            });
        return list;
    }

    public List<AppRow> GetAllAppRows(string from, string to, IReadOnlyList<string> excludedDomains)
    {
        var list = new List<AppRow>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT c.process_path, MAX(c.process_name), SUM(c.bytes_sent), SUM(c.bytes_received), MAX(c.bucket)
FROM samples c WHERE c.bucket BETWEEN $from AND $to{excl}
GROUP BY c.process_path
ORDER BY (SUM(c.bytes_sent) + SUM(c.bytes_received)) DESC;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new AppRow
            {
                ProcessPath = r.GetString(0), ProcessName = r.IsDBNull(1) ? "" : r.GetString(1),
                BytesSent = r.GetInt64(2), BytesReceived = r.GetInt64(3), LastSeen = ParseTime(r.IsDBNull(4) ? null : r.GetString(4)),
            });
        return list;
    }

    // ---- time series -------------------------------------------------------

    public List<TrafficPoint> GetAppSeries(string processPath, string from, string to, IReadOnlyList<string> excludedDomains)
        => Series(cmd => cmd.Parameters.AddWithValue("$p", processPath), "c.process_path = $p", from, to, excludedDomains);

    public List<TrafficPoint> GetAppEndpointSeries(string processPath, string remoteIp, string from, string to, IReadOnlyList<string> excludedDomains)
        => Series(cmd => { cmd.Parameters.AddWithValue("$p", processPath); cmd.Parameters.AddWithValue("$ip", remoteIp); },
                  "c.process_path = $p AND c.remote_ip = $ip", from, to, excludedDomains, exactMinutes: true);

    public List<TrafficPoint> GetDestinationSeries(string destinationKey, string from, string to, IReadOnlyList<string> excludedDomains)
        => Series(cmd => cmd.Parameters.AddWithValue("$key", destinationKey),
                  "(c.domain = $key OR (c.domain = '' AND c.remote_ip = $key))", from, to, excludedDomains, exactMinutes: true);

    public List<TrafficPoint> GetDestinationAppSeries(string destinationKey, string processPath, string from, string to, IReadOnlyList<string> excludedDomains)
        => Series(cmd => { cmd.Parameters.AddWithValue("$key", destinationKey); cmd.Parameters.AddWithValue("$p", processPath); },
                  "(c.domain = $key OR (c.domain = '' AND c.remote_ip = $key)) AND c.process_path = $p", from, to, excludedDomains, exactMinutes: true);

    public List<TrafficPoint> GetTotalSeries(string from, string to, IReadOnlyList<string> excludedDomains)
        => Series(_ => { }, null, from, to, excludedDomains);

    private List<TrafficPoint> Series(Action<SqliteCommand> addParams, string? predicate, string from, string to, IReadOnlyList<string> excludedDomains, bool exactMinutes = false)
    {
        var list = new List<TrafficPoint>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        var bucketExpr = !exactMinutes && Hourly(from, to) ? "substr(c.bucket,1,13) || ':00'" : "c.bucket";
        var where = "c.bucket BETWEEN $from AND $to" + (predicate != null ? " AND " + predicate : "");
        cmd.CommandText = $@"
SELECT {bucketExpr} AS b, SUM(c.bytes_sent), SUM(c.bytes_received)
FROM samples c WHERE {where}{excl}
GROUP BY b ORDER BY b;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        addParams(cmd);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new TrafficPoint
            {
                Time = ParseTime(r.IsDBNull(0) ? null : r.GetString(0)),
                BytesSent = r.GetInt64(1),
                BytesReceived = r.GetInt64(2),
            });
        return list;
    }

    // ---- pie chart data ----------------------------------------------------

    public List<PieSlice> GetTopDestinationsByBytes(string from, string to, IReadOnlyList<string> excludedDomains, int topN)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT CASE WHEN c.domain <> '' THEN c.domain ELSE c.remote_ip END AS label,
       SUM(c.bytes_sent + c.bytes_received) AS total
FROM samples c WHERE c.bucket BETWEEN $from AND $to{excl}
GROUP BY label ORDER BY total DESC;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        return ReadPie(cmd, topN);
    }

    public List<PieSlice> GetTopAppsByBytes(string from, string to, IReadOnlyList<string> excludedDomains, int topN)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT MAX(c.process_name) AS label, SUM(c.bytes_sent + c.bytes_received) AS total
FROM samples c WHERE c.bucket BETWEEN $from AND $to{excl}
GROUP BY c.process_path ORDER BY total DESC;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        return ReadPie(cmd, topN);
    }

    public List<PieSlice> GetBytesByOwner(string from, string to, IReadOnlyList<string> excludedDomains, int topN)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT CASE WHEN COALESCE(NULLIF(gi.whois_org,''), NULLIF(gi.org,'')) IS NULL OR COALESCE(NULLIF(gi.whois_org,''), NULLIF(gi.org,'')) = ''
            THEN 'Unknown' ELSE COALESCE(NULLIF(gi.whois_org,''), gi.org) END AS label,
       SUM(c.bytes_sent + c.bytes_received) AS total
FROM samples c LEFT JOIN ip_info gi ON gi.ip = c.remote_ip
WHERE c.bucket BETWEEN $from AND $to{excl}
GROUP BY label ORDER BY total DESC;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        return ReadPie(cmd, topN);
    }

    public List<PieSlice> GetBytesByCountry(string from, string to, IReadOnlyList<string> excludedDomains, int topN)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        var excl = DomainExclusion(cmd, excludedDomains);
        cmd.CommandText = $@"
SELECT CASE WHEN gi.country_code IS NULL OR gi.country_code = '' THEN 'Unknown' ELSE gi.country_code END AS label,
       SUM(c.bytes_sent + c.bytes_received) AS total
FROM samples c LEFT JOIN ip_info gi ON gi.ip = c.remote_ip
WHERE c.bucket BETWEEN $from AND $to{excl}
GROUP BY label ORDER BY total DESC;";
        cmd.Parameters.AddWithValue("$from", from);
        cmd.Parameters.AddWithValue("$to", to);
        return ReadPie(cmd, topN);
    }

    /// <summary>Read (label,total) rows; keep the top (topN-1) and fold the rest into "Other".</summary>
    private static List<PieSlice> ReadPie(SqliteCommand cmd, int topN)
    {
        var all = new List<PieSlice>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var label = r.IsDBNull(0) ? "" : r.GetString(0);
                var val = r.IsDBNull(1) ? 0 : r.GetInt64(1);
                if (val <= 0) continue;
                all.Add(new PieSlice { Label = string.IsNullOrEmpty(label) ? "Unknown" : label, Value = val });
            }

        if (all.Count <= topN) return all;
        var top = all.GetRange(0, topN - 1);
        long other = 0;
        for (int i = topN - 1; i < all.Count; i++) other += all[i].Value;
        if (other > 0) top.Add(new PieSlice { Label = "Other", Value = other });
        return top;
    }

    // ---- helpers -----------------------------------------------------------

    private static bool Hourly(string from, string to)
    {
        if (DateTime.TryParseExact(from, "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var f) &&
            DateTime.TryParseExact(to, "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t))
            return (t - f) > TimeSpan.FromHours(26);
        return false;
    }

    private static string DomainExclusion(SqliteCommand cmd, IReadOnlyList<string>? excluded)
    {
        if (excluded == null || excluded.Count == 0) return "";
        var sb = new StringBuilder(" AND NOT (");
        bool first = true;
        for (int i = 0; i < excluded.Count; i++)
        {
            var d = (excluded[i] ?? "").Trim().TrimStart('.').ToLowerInvariant();
            if (d.Length == 0) continue;
            if (!first) sb.Append(" OR ");
            first = false;
            sb.Append($"LOWER(c.domain) = $exd{i} OR LOWER(c.domain) LIKE $exdot{i}");
            cmd.Parameters.AddWithValue($"$exd{i}", d);
            cmd.Parameters.AddWithValue($"$exdot{i}", "%." + d);
        }
        sb.Append(')');
        return first ? "" : sb.ToString();
    }

    private static DateTime ParseTime(string? value)
    {
        if (!string.IsNullOrEmpty(value) &&
            DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt))
            return dt;
        return DateTime.MinValue;
    }
}
