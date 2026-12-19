namespace NetWatch.Models;

/// <summary>One time bucket on the traffic-over-time chart.</summary>
public sealed class TrafficPoint
{
    public DateTime Time { get; set; }
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
}
