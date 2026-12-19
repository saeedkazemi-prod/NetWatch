namespace NetWatch.Models;

/// <summary>A Windows Firewall block created by NetWatch (a whole app, or a remote IP).</summary>
public sealed class BlockEntry
{
    public string Kind { get; set; } = "";      // "app" or "ip"
    public string Key { get; set; } = "";        // exe path or IP address
    public string Label { get; set; } = "";
    public string RuleName { get; set; } = "";    // the netsh rule name
    public string Created { get; set; } = "";

    public string KindDisplay => Kind == "app" ? "Application" : "IP address";
}
