namespace NetWatch.Models;

/// <summary>
/// An aggregated increment produced by the collector between two flushes.
/// The database ADDS these byte counts onto the matching stored row.
/// </summary>
public sealed class ConnectionDelta
{
    public string Day { get; set; } = "";          // yyyy-MM-dd (local time)
    public string ProcessName { get; set; } = "";
    public string ProcessPath { get; set; } = "";
    public string Protocol { get; set; } = "";      // TCP / UDP
    public string RemoteIp { get; set; } = "";
    public int RemotePort { get; set; }
    public string Domain { get; set; } = "";
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public string FirstSeen { get; set; } = "";     // yyyy-MM-dd HH:mm:ss (sortable)
    public string LastSeen { get; set; } = "";
}
