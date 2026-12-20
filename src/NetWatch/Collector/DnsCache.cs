using System.Collections.Concurrent;

namespace NetWatch.Collector;

/// <summary>Thread-safe IP address to domain name map, filled from DNS-Client events.</summary>
public sealed class DnsCache
{
    private const int MaxEntries = 20000;
    private readonly ConcurrentDictionary<string, string> _map = new();

    public void Set(string ip, string domain)
    {
        if (string.IsNullOrWhiteSpace(ip) || string.IsNullOrWhiteSpace(domain)) return;
        if (_map.Count > MaxEntries) _map.Clear();
        _map[ip] = domain;
    }

    public bool TryGet(string ip, out string domain)
    {
        if (_map.TryGetValue(ip, out var d)) { domain = d; return true; }
        domain = "";
        return false;
    }
}
