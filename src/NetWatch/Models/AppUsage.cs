namespace NetWatch.Models;

/// <summary>A single application row in the "By application" view.</summary>
public sealed class AppUsage
{
    public string ProcessName { get; set; } = "";
    public string ProcessPath { get; set; } = "";
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public long TotalBytes => BytesSent + BytesReceived;
    public int DestinationCount { get; set; }
    public DateTime LastSeen { get; set; }
}
