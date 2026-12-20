using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace NetWatch.Collector;

/// <summary>
/// Immutable snapshot of the exclusion rules. Rebuilt whenever settings change.
/// IP-range rules are applied at collection time; domain rules are applied by the
/// dashboard queries (a domain is only known after DNS resolves).
/// </summary>
public sealed class ExclusionFilter
{
    private readonly bool _excludePrivate;
    private readonly bool _includeLoopback;
    private readonly List<Cidr> _cidrs;
    private readonly List<string> _domains; // lowercased

    private ExclusionFilter(bool excludePrivate, bool includeLoopback, List<Cidr> cidrs, List<string> domains)
    {
        _excludePrivate = excludePrivate;
        _includeLoopback = includeLoopback;
        _cidrs = cidrs;
        _domains = domains;
    }

    public IReadOnlyList<string> ExcludedDomains => _domains;

    public static ExclusionFilter FromSettings(Settings s)
    {
        var cidrs = new List<Cidr>();
        foreach (var raw in s.ExcludedCidrs)
        {
            if (Cidr.TryParse(raw, out var c)) cidrs.Add(c);
        }

        var domains = new List<string>();
        foreach (var d in s.ExcludedDomains)
        {
            var t = d?.Trim().TrimStart('.').ToLowerInvariant();
            if (!string.IsNullOrEmpty(t)) domains.Add(t);
        }

        return new ExclusionFilter(s.ExcludePrivateRanges, s.IncludeLoopback, cidrs, domains);
    }

    /// <summary>True if the IP should NOT be recorded (private-when-enabled, or in a custom CIDR).</summary>
    public bool IsIpExcluded(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return !_includeLoopback;
        if (_excludePrivate && NetUtil.IsPrivate(ip)) return true;
        foreach (var c in _cidrs)
            if (c.Contains(ip)) return true;
        return false;
    }

    /// <summary>True if a resolved domain matches an excluded suffix.</summary>
    public bool IsDomainExcluded(string? domain)
    {
        if (string.IsNullOrEmpty(domain)) return false;
        var d = domain.ToLowerInvariant();
        foreach (var ex in _domains)
            if (d == ex || d.EndsWith("." + ex, StringComparison.Ordinal)) return true;
        return false;
    }

    /// <summary>A parsed CIDR block supporting IPv4 and IPv6.</summary>
    private readonly struct Cidr
    {
        private readonly byte[] _network;
        private readonly int _prefix;
        private readonly AddressFamily _family;

        private Cidr(byte[] network, int prefix, AddressFamily family)
        {
            _network = network;
            _prefix = prefix;
            _family = family;
        }

        public static bool TryParse(string? text, out Cidr cidr)
        {
            cidr = default;
            if (string.IsNullOrWhiteSpace(text)) return false;

            var parts = text.Trim().Split('/');
            if (parts.Length != 2) return false;
            if (!IPAddress.TryParse(parts[0], out var ip)) return false;
            if (!int.TryParse(parts[1], out var prefix)) return false;

            var bytes = ip.GetAddressBytes();
            int maxBits = bytes.Length * 8;
            if (prefix < 0 || prefix > maxBits) return false;

            cidr = new Cidr(bytes, prefix, ip.AddressFamily);
            return true;
        }

        public bool Contains(IPAddress ip)
        {
            if (ip.AddressFamily != _family) return false;
            var b = ip.GetAddressBytes();
            if (b.Length != _network.Length) return false;

            int fullBytes = _prefix / 8;
            for (int i = 0; i < fullBytes; i++)
                if (b[i] != _network[i]) return false;

            int remaining = _prefix % 8;
            if (remaining == 0) return true;

            int mask = (byte)(0xFF << (8 - remaining));
            return (b[fullBytes] & mask) == (_network[fullBytes] & mask);
        }
    }
}
