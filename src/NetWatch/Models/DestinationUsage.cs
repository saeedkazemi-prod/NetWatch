namespace NetWatch.Models;

/// <summary>A single destination row in the "By destination" view.</summary>
public sealed class DestinationUsage
{
    /// <summary>Display key: domain when known, otherwise the IP address.</summary>
    public string Destination { get; set; } = "";
    public string RemoteIp { get; set; } = "";
    public string Domain { get; set; } = "";
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public long TotalBytes => BytesSent + BytesReceived;
    public int AppCount { get; set; }
    public DateTime LastSeen { get; set; }

    // Enrichment (representative IP for the destination group)
    public string CountryCode { get; set; } = "";
    public string Country { get; set; } = "";
    public string Org { get; set; } = "";
    public string WhoisOrg { get; set; } = "";

    public string Owner => string.IsNullOrEmpty(WhoisOrg) ? Org : WhoisOrg;
}
