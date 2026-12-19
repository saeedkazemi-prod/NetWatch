namespace NetWatch.Models;

/// <summary>Detail row: one application that talked to a selected destination.</summary>
public sealed class AppRow
{
    public string ProcessName { get; set; } = "";
    public string ProcessPath { get; set; } = "";
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public long TotalBytes => BytesSent + BytesReceived;
    public DateTime LastSeen { get; set; }
}
