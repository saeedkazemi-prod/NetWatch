using System.Globalization;

namespace NetWatch.Models;

/// <summary>A destination (IP or domain) the daily VirusTotal check found clean and whitelisted,
/// with a snapshot of its stats at the time it was checked.</summary>
public sealed class WhitelistEntry
{
    public string Dest { get; set; } = "";      // IP or domain (the key)
    public bool IsIp { get; set; }
    public string Country { get; set; } = "";
    public string Owner { get; set; } = "";
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public int AppCount { get; set; }
    public string Added { get; set; } = "";
    public string LastChecked { get; set; } = "";

    public string Kind => IsIp ? "IP" : "Domain";
    public string SentText => Human(BytesSent);
    public string ReceivedText => Human(BytesReceived);

    private static string Human(double bytes)
    {
        string[] u = { "B", "KB", "MB", "GB", "TB" };
        int i = 0;
        while (bytes >= 1024 && i < u.Length - 1) { bytes /= 1024; i++; }
        return string.Format(CultureInfo.InvariantCulture, i == 0 ? "{0:0} {1}" : "{0:0.##} {1}", bytes, u[i]);
    }
}
