using System.Diagnostics;
using System.IO;

namespace NetWatch;

/// <summary>
/// Auto-start via a Task Scheduler task that runs at logon with highest
/// privileges — so NetWatch starts elevated without a UAC prompt (a plain
/// Run-key entry can't launch a requireAdministrator app silently).
/// Requires the app to be elevated when toggling (it is).
/// </summary>
internal static class Autostart
{
    private const string TaskName = "NetWatch";

    /// <summary>
    /// True when the running EXE lives somewhere only administrators can write
    /// (Program Files / Windows). An elevated logon task pointing at a user-writable
    /// location would let any user-level process swap the EXE and gain admin.
    /// </summary>
    public static bool IsInProtectedLocation()
    {
        var exe = Process.GetCurrentProcess().MainModule?.FileName;
        if (string.IsNullOrEmpty(exe)) return false;
        var full = Path.GetFullPath(exe);
        foreach (var folder in new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        })
        {
            if (string.IsNullOrEmpty(folder)) continue;
            var prefix = Path.GetFullPath(folder).TrimEnd('\\') + "\\";
            if (full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public static bool IsEnabled()
    {
        var r = Run($"/Query /TN \"{TaskName}\"");
        return r.ok;
    }

    public static void Set(bool enabled)
    {
        if (enabled)
        {
            var exe = Process.GetCurrentProcess().MainModule?.FileName;
            if (string.IsNullOrEmpty(exe)) return;
            // /RL HIGHEST → elevated (no UAC at logon); /SC ONLOGON → at this user's logon.
            Run($"/Create /TN \"{TaskName}\" /TR \"\\\"{exe}\\\" --minimized\" /SC ONLOGON /RL HIGHEST /F");
        }
        else
        {
            Run($"/Delete /TN \"{TaskName}\" /F");
        }
    }

    private static (bool ok, string output) Run(string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            };
            using var p = Process.Start(psi);
            if (p == null) return (false, "Could not start schtasks.");
            string outp = p.StandardOutput.ReadToEnd();
            string err = p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            return (p.HasExited && p.ExitCode == 0, string.IsNullOrWhiteSpace(err) ? outp.Trim() : err.Trim());
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }
}
