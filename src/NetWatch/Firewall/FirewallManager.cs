using System.Diagnostics;
using System.Text;

namespace NetWatch.Firewall;

/// <summary>
/// Creates and removes Windows Firewall rules via netsh. Blocking a whole app
/// uses an outbound+inbound "program" rule; blocking an IP uses a "remoteip"
/// rule. Requires the app to run elevated (it does).
/// </summary>
public sealed class FirewallManager
{
    public sealed record Result(bool Ok, string RuleName, string Error);

    public Result BlockApp(string exePath, string label)
    {
        var name = RuleName("app", exePath);
        // Make it idempotent: clear any previous rule with this name first.
        RunNetsh($"advfirewall firewall delete rule name=\"{name}\"");

        var outR = RunNetsh($"advfirewall firewall add rule name=\"{name}\" dir=out action=block program=\"{exePath}\" enable=yes");
        var inR = RunNetsh($"advfirewall firewall add rule name=\"{name}\" dir=in action=block program=\"{exePath}\" enable=yes");

        return (outR.ok && inR.ok)
            ? new Result(true, name, "")
            : new Result(false, name, Join(outR.output, inR.output));
    }

    public Result BlockIp(string ip)
    {
        var name = RuleName("ip", ip);
        RunNetsh($"advfirewall firewall delete rule name=\"{name}\"");

        var outR = RunNetsh($"advfirewall firewall add rule name=\"{name}\" dir=out action=block remoteip=\"{ip}\" enable=yes");
        var inR = RunNetsh($"advfirewall firewall add rule name=\"{name}\" dir=in action=block remoteip=\"{ip}\" enable=yes");

        return (outR.ok && inR.ok)
            ? new Result(true, name, "")
            : new Result(false, name, Join(outR.output, inR.output));
    }

    public Result Remove(string ruleName)
    {
        var r = RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}\"");
        return new Result(r.ok, ruleName, r.ok ? "" : r.output);
    }

    private static string RuleName(string kind, string key)
        => $"NetWatch_{kind}_{Fnv1a(key):x8}";

    private static (bool ok, string output) RunNetsh(string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            };
            using var p = Process.Start(psi);
            if (p == null) return (false, "Could not start netsh.");
            string outp = p.StandardOutput.ReadToEnd();
            string err = p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            bool ok = p.HasExited && p.ExitCode == 0;
            return (ok, string.IsNullOrWhiteSpace(err) ? outp.Trim() : err.Trim());
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static string Join(string a, string b)
    {
        var s = (a + " " + b).Trim();
        return string.IsNullOrEmpty(s) ? "netsh failed (are you running as Administrator?)" : s;
    }

    private static uint Fnv1a(string s)
    {
        uint hash = 2166136261;
        foreach (char c in s)
        {
            hash ^= c;
            hash *= 16777619;
        }
        return hash;
    }
}
