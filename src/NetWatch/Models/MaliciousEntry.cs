namespace NetWatch.Models;

/// <summary>A destination VirusTotal flagged as malicious, with history + the user's verdict.</summary>
public sealed class MaliciousEntry
{
    public string Dest { get; set; } = "";
    public bool IsIp { get; set; }
    public int Malicious { get; set; }
    public int Total { get; set; }
    public string Apps { get; set; } = "";
    public string Link { get; set; } = "";
    public string FirstDetected { get; set; } = "";
    public string LastDetected { get; set; } = "";
    public int Count { get; set; }
    public string Status { get; set; } = "active";   // 'active' or 'dismissed' (user said not malicious)

    public string Kind => IsIp ? "IP" : "Domain";
    public string Detections => $"{Malicious}/{Total}";
    public string StatusDisplay => Status == "dismissed" ? "Not malicious" : "Malicious";
}
