using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace NetWatch.Collector;

/// <summary>
/// Maps a process id to (friendly name, full image path), with a cache so we do
/// not hit the OS on every network event. Short-lived processes can disappear
/// between the ETW event and resolution, so several lightweight fallbacks are
/// deliberately tried before displaying only the PID.
/// </summary>
public sealed class ProcessResolver
{
    private const int MaxCacheEntries = 5000;
    private readonly ConcurrentDictionary<int, (string name, string path)> _cache = new();

    public (string name, string path) Resolve(int pid)
    {
        if (pid <= 0) return ("System", "System");
        if (pid == 4) return ("System", "System");

        if (_cache.TryGetValue(pid, out var cached)) return cached;

        var resolved = ResolveUncached(pid);
        // Only cache confident results (real path). Unknowns stay uncached so a
        // later event for the same pid can still resolve once it is queryable.
        if (resolved.path is not null && !resolved.path.StartsWith("PID "))
            _cache[pid] = resolved;
        return resolved;
    }

    /// <summary>
    /// Seeds the cache from the ETW process-start event. This is important for
    /// short-lived processes such as curl: by the time their network event is
    /// handled, the process may already have exited and no longer be queryable.
    /// </summary>
    public void Remember(int pid, string? imagePath)
    {
        if (pid <= 0 || string.IsNullOrWhiteSpace(imagePath)) return;

        var path = imagePath.Trim();
        if (path.Length == 0) return;

        var name = Path.GetFileName(path);
        if (string.IsNullOrWhiteSpace(name)) return;
        if (!name.Contains('.', StringComparison.Ordinal)) name += ".exe";

        if (_cache.Count > MaxCacheEntries) _cache.Clear();
        _cache[pid] = (name, path);
    }

    private static (string name, string path) ResolveUncached(int pid)
    {
        // 1) QueryFullProcessImageName (needs only PROCESS_QUERY_LIMITED_INFORMATION).
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h != IntPtr.Zero)
        {
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                if (QueryFullProcessImageName(h, 0, sb, ref size))
                {
                    var path = sb.ToString(0, size);
                    if (!string.IsNullOrEmpty(path))
                        return (Path.GetFileName(path), path);
                }
            }
            finally { CloseHandle(h); }
        }

        // 2) GetProcessImageFileName can still work when QueryFullProcessImageName
        // does not return a path (for example for some protected/short-lived apps).
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h != IntPtr.Zero)
        {
            try
            {
                var sb = new StringBuilder(1024);
                int length = sb.Capacity;
                if (GetProcessImageFileName(h, sb, length) > 0)
                {
                    var path = sb.ToString();
                    if (!string.IsNullOrEmpty(path))
                        return (Path.GetFileName(path), path);
                }
            }
            finally { CloseHandle(h); }
        }

        // 3) Managed fallback. MainModule can provide the full path even when
        // QueryFullProcessImageName failed; ProcessName is the final useful name.
        try
        {
            using var p = Process.GetProcessById(pid);
            try
            {
                var path = p.MainModule?.FileName;
                if (!string.IsNullOrEmpty(path))
                    return (Path.GetFileName(path), path);
            }
            catch { /* MainModule may be denied for protected processes. */ }

            var name = p.ProcessName;
            if (!string.IsNullOrEmpty(name))
                return (name + ".exe", name + ".exe");
        }
        catch { /* process already exited or not accessible */ }

        // 4) Unknown. Keep the PID explicit so the UI makes clear that process
        // resolution failed, rather than silently attributing traffic elsewhere.
        return ($"PID {pid}", $"PID {pid}");
    }

    private const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int GetProcessImageFileName(IntPtr hProcess, StringBuilder lpImageFileName, int nSize);
}
