namespace NetWatch;

/// <summary>
/// NetWatch runs elevated and opens links with ShellExecute, so only plain
/// https links to VirusTotal are ever allowed (values can come from the
/// user-writable database or from remote data).
/// </summary>
internal static class UrlGuard
{
    public static bool IsAllowed(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return false;
        if (u.Scheme != Uri.UriSchemeHttps) return false;
        var host = u.IdnHost.ToLowerInvariant();
        return host == "virustotal.com" || host.EndsWith(".virustotal.com", StringComparison.Ordinal);
    }
}
