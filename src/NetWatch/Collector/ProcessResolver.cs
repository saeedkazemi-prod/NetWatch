using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace NetWatch.Collector;

/// <summary>
/// Maps a process id to (friendly name, full image path), with a cache so we do
/// not hit the OS on every network event. Uses QueryFullProcessImageName, which
/// works for most processes when running elevated.
/// </summary>
public sealed class ProcessResolver
{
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

        // 2) Managed fallback (gives at least the process name).
        try
        {
            using var p = Process.GetProcessById(pid);
            var name = p.ProcessName;
            if (!string.IsNullOrEmpty(name))
                return (name + ".exe", name + ".exe");
        }
        catch { /* process already exited or not accessible */ }

        // 3) Unknown.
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
}
