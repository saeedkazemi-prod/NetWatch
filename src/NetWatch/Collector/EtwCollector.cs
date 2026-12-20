using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using NetWatch.Data;
using NetWatch.Models;

namespace NetWatch.Collector;

/// <summary>
/// The background collector. Opens a real-time ETW session, subscribes to the
/// kernel TCP/UDP data events and the DNS-Client provider, aggregates traffic
/// per (process, remote endpoint) in memory, and flushes increments to SQLite
/// every few seconds.
/// </summary>
public sealed class EtwCollector : IDisposable
{
    private const string SessionName = "NetWatch-Session";
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(5);

    private readonly Database _db;
    private readonly SettingsStore _settings;
    private readonly ProcessResolver _procs = new();
    private readonly DnsCache _dns = new();
    private readonly ConcurrentDictionary<string, byte> _reverseTried = new();

    private TraceEventSession? _session;
    private Thread? _processThread;
    // Fully qualified: with UseWindowsForms there is also a System.Windows.Forms.Timer.
    private System.Threading.Timer? _flushTimer;
    private volatile bool _running;

    private readonly object _lock = new();
    private Dictionary<AggKey, Agg> _agg = new();

    /// <summary>Human-readable status/diagnostic messages for the UI.</summary>
    public event Action<string>? Status;

    public bool IsRunning => _running;

    public EtwCollector(Database db, SettingsStore settings)
    {
        _db = db;
        _settings = settings;
    }

    public void Start()
    {
        if (_running) return;
        _running = true;

        _session = new TraceEventSession(SessionName) { StopOnDispose = true };

        // Per-process TCP/UDP send & receive with byte counts.
        _session.EnableKernelProvider(
            KernelTraceEventParser.Keywords.NetworkTCPIP |
            KernelTraceEventParser.Keywords.Process);
        // Resolve destination IPs back to domain names.
        _session.EnableProvider("Microsoft-Windows-DNS-Client");

        var k = _session.Source.Kernel;
        // Cache process image information at process start. Short-lived tools
        // (for example curl) may exit before a network event is flushed, making
        // a later OpenProcess lookup impossible.
        k.ProcessStartGroup += p => _procs.Remember(
            p.ProcessID,
            string.IsNullOrWhiteSpace(p.ImageFileName) ? p.KernelImageFileName : p.ImageFileName);

        // We pass BOTH endpoints (saddr/sport and daddr/dport) and let OnTransfer pick the one
        // that is NOT this machine as the remote. This is direction-agnostic: the kernel's
        // send/recv events don't orient saddr/daddr consistently, so relying on "recv peer =
        // saddr" misfiled received bytes under the LOCAL address (they showed up as "localhost").
        k.TcpIpSend     += d => OnTransfer(GetPid(d), d.saddr, d.sport, d.daddr, d.dport, "TCP", d.size, sent: true);
        k.TcpIpRecv     += d => OnTransfer(GetPid(d), d.saddr, d.sport, d.daddr, d.dport, "TCP", d.size, sent: false);
        // The four IPv6 handlers below are the only place tied to the IPv6 TraceData types.
        k.TcpIpSendIPV6 += d => OnTransfer(GetPid(d), d.saddr, d.sport, d.daddr, d.dport, "TCP", d.size, sent: true);
        k.TcpIpRecvIPV6 += d => OnTransfer(GetPid(d), d.saddr, d.sport, d.daddr, d.dport, "TCP", d.size, sent: false);
        k.UdpIpSend     += d => OnTransfer(GetPid(d), d.saddr, d.sport, d.daddr, d.dport, "UDP", d.size, sent: true);
        k.UdpIpRecv     += d => OnTransfer(GetPid(d), d.saddr, d.sport, d.daddr, d.dport, "UDP", d.size, sent: false);
        k.UdpIpSendIPV6 += d => OnTransfer(GetPid(d), d.saddr, d.sport, d.daddr, d.dport, "UDP", d.size, sent: true);
        k.UdpIpRecvIPV6 += d => OnTransfer(GetPid(d), d.saddr, d.sport, d.daddr, d.dport, "UDP", d.size, sent: false);

        _session.Source.Dynamic.All += OnDnsEvent;

        _processThread = new Thread(RunProcessing)
        {
            IsBackground = true,
            Name = "NetWatch-ETW",
        };
        _processThread.Start();

        _flushTimer = new System.Threading.Timer(_ => SafeFlush(), null, FlushInterval, FlushInterval);
        Status?.Invoke("Collecting network traffic…");
    }

    private void RunProcessing()
    {
        try
        {
            _session!.Source.Process(); // blocks until the session is disposed
        }
        catch (Exception ex)
        {
            Status?.Invoke("Collector stopped: " + ex.Message);
        }
    }

    // Prefer the payload "PID" (the connection OWNER) over the event-header ProcessID.
    //
    // This matters for RECEIVE events: Windows raises the kernel TcpIp/UdpIp receive event
    // in a system/deferred (DISPATCH) context, so the event-header ProcessID is usually the
    // System process (PID 4) or whatever happened to be running — not the socket owner. The
    // owner is carried in the event payload's "PID" field and is correct for both directions.
    // Preferring the header here is what made apps like Telegram show Sent traffic but 0
    // Received (their receives were being filed under "System").
    private static int GetPid(TraceEvent d)
    {
        try
        {
            if (d.PayloadByName("PID") is int pid && pid > 0) return pid;
        }
        catch { /* field not present on this event */ }
        return d.ProcessID > 0 ? d.ProcessID : 0;
    }

    private void OnTransfer(int pid, IPAddress? saddr, int sport, IPAddress? daddr, int dport,
                            string proto, int size, bool sent)
    {
        if (size <= 0) return;

        // Choose the remote endpoint = whichever side is NOT this machine. This fixes received
        // bytes being recorded against the local address ("localhost").
        IPAddress? remote; int remotePort;
        bool sLocal = NetUtil.IsLocalMachineAddress(saddr);
        bool dLocal = NetUtil.IsLocalMachineAddress(daddr);
        if (dLocal && !sLocal) { remote = saddr; remotePort = sport; }
        else if (sLocal && !dLocal) { remote = daddr; remotePort = dport; }
        else { // ambiguous (both or neither recognized) → fall back to packet direction
            if (sent) { remote = daddr; remotePort = dport; } else { remote = saddr; remotePort = sport; }
        }

        if (!NetUtil.IsRecordableRemote(remote, _settings.Current.IncludeLoopback)) return;
        if (_settings.Filter.IsIpExcluded(remote!)) return; // private / custom-CIDR exclusions

        var (name, path) = _procs.Resolve(pid);
        var ipStr = remote!.ToString();
        var key = new AggKey(path, proto, ipStr, remotePort);
        var now = DateTime.Now;

        lock (_lock)
        {
            if (!_agg.TryGetValue(key, out var a))
            {
                a = new Agg { ProcessName = name, FirstSeen = now };
                _agg[key] = a;
            }
            if (sent) a.BytesSent += size; else a.BytesReceived += size;
            a.LastSeen = now;
        }
    }

    private void OnDnsEvent(TraceEvent data)
    {
        // DNS-Client "query completed" carries the queried name and result list.
        if ((int)data.ID != 3008) return;
        if (!data.ProviderName.Equals("Microsoft-Windows-DNS-Client", StringComparison.OrdinalIgnoreCase))
            return;

        var name = data.PayloadByName("QueryName") as string;
        var results = data.PayloadByName("QueryResults") as string;
        if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(results)) return;

        // Example: "type:  5 alias.example.com;::ffff:23.1.2.3;23.1.2.3;"
        foreach (var raw in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var token = raw;
            int sp = token.LastIndexOf(' ');
            if (sp >= 0) token = token[(sp + 1)..];

            if (IPAddress.TryParse(token, out var ip))
            {
                _dns.Set(ip.ToString(), name);
                if (ip.IsIPv4MappedToIPv6)
                    _dns.Set(ip.MapToIPv4().ToString(), name);
            }
        }
    }

    private void SafeFlush()
    {
        try { Flush(); }
        catch (Exception ex) { Status?.Invoke("Database write failed: " + ex.Message); }
    }

    private void Flush()
    {
        Dictionary<AggKey, Agg> snapshot;
        lock (_lock)
        {
            if (_agg.Count == 0) return;
            snapshot = _agg;
            _agg = new Dictionary<AggKey, Agg>();
        }

        var deltas = new List<ConnectionDelta>(snapshot.Count);
        foreach (var (key, a) in snapshot)
        {
            _dns.TryGet(key.RemoteIp, out var domain);
            deltas.Add(new ConnectionDelta
            {
                Day = a.FirstSeen.ToString("yyyy-MM-dd"),
                ProcessName = a.ProcessName,
                ProcessPath = key.ProcessPath,
                Protocol = key.Protocol,
                RemoteIp = key.RemoteIp,
                RemotePort = key.RemotePort,
                Domain = domain,
                BytesSent = a.BytesSent,
                BytesReceived = a.BytesReceived,
                FirstSeen = a.FirstSeen.ToString("yyyy-MM-dd HH:mm:ss"),
                LastSeen = a.LastSeen.ToString("yyyy-MM-dd HH:mm:ss"),
            });
        }

        _db.UpsertBatch(deltas);
        _db.UpsertSamples(deltas);
        ReverseResolveUnknown(deltas);
    }

    // Best-effort PTR lookups for public IPs whose domain we never saw in DNS.
    private void ReverseResolveUnknown(List<ConnectionDelta> deltas)
    {
        foreach (var d in deltas)
        {
            if (!string.IsNullOrEmpty(d.Domain)) continue;
            if (!IPAddress.TryParse(d.RemoteIp, out var ip)) continue;
            if (NetUtil.IsPrivate(ip)) continue;
            if (!_reverseTried.TryAdd(d.RemoteIp, 1)) continue;

            var ipStr = d.RemoteIp;
            _ = Task.Run(async () =>
            {
                try
                {
                    var entry = await Dns.GetHostEntryAsync(ipStr).ConfigureAwait(false);
                    var host = entry.HostName;
                    if (!string.IsNullOrEmpty(host) && !host.Equals(ipStr, StringComparison.OrdinalIgnoreCase))
                    {
                        _dns.Set(ipStr, host);
                        _db.BackfillDomain(ipStr, host);
                    }
                }
                catch { /* no PTR record — leave it as a bare IP */ }
            });
        }
    }

    public void Stop()
    {
        if (!_running) return;
        _running = false;

        _flushTimer?.Dispose();
        _flushTimer = null;

        try { Flush(); } catch { /* ignore final-flush errors */ }

        try { _session?.Dispose(); } catch { /* stops Source.Process() */ }
        _session = null;
        _processThread = null;

        Status?.Invoke("Stopped");
    }

    public void Dispose() => Stop();

    private readonly record struct AggKey(string ProcessPath, string Protocol, string RemoteIp, int RemotePort);

    private sealed class Agg
    {
        public string ProcessName = "";
        public long BytesSent;
        public long BytesReceived;
        public DateTime FirstSeen;
        public DateTime LastSeen;
    }
}
