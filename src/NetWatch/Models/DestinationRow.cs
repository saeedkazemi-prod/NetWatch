namespace NetWatch.Models;

/// <summary>Detail row: one remote endpoint that a selected application talked to.</summary>
public sealed class DestinationRow
{
    public string Domain { get; set; } = "";
    public string RemoteIp { get; set; } = "";
    public int RemotePort { get; set; }
    public string Protocol { get; set; } = "";
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public long TotalBytes => BytesSent + BytesReceived;
    public DateTime LastSeen { get; set; }

    // Enrichment
    public string CountryCode { get; set; } = "";
    public string Country { get; set; } = "";
    public string Org { get; set; } = "";
    public string WhoisOrg { get; set; } = "";

    /// <summary>Best owner label: WHOIS company if looked up, otherwise the ISP/org.</summary>
    public string Owner => string.IsNullOrEmpty(WhoisOrg) ? Org : WhoisOrg;
}
