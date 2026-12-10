using System.Text;
using System.Text.RegularExpressions;

namespace ThreatDetector.Rules;

/// <summary>Security log cleared (1102) or System log cleared (104).</summary>
public sealed class SecurityLogClearedRule : IDetectionRule
{
    public string RuleId => "WTD-002";

    public IEnumerable<Alert> Analyze(IReadOnlyList<SecurityEvent> events) =>
        events
            .Where(e => e.EventId == 1102 || (e.EventId == 104 && e.Provider.Contains("Eventlog", StringComparison.OrdinalIgnoreCase)))
            .Select(e => new Alert(
                RuleId,
                e.EventId == 1102 ? "Security event log cleared" : "System event log cleared",
                Severity.High,
                ["T1070.001"],
                e.Computer,
                e.Timestamp,
                $"Event log cleared by {e.Field("SubjectUserName")}. Attackers clear logs to hide their activity.",
                new Dictionary<string, string>
                {
                    ["user"] = $@"{e.Field("SubjectDomainName")}\{e.Field("SubjectUserName")}".Trim('\\'),
                    ["eventId"] = e.EventId.ToString(System.Globalization.CultureInfo.InvariantCulture),
                }));
}

/// <summary>PowerShell started with -EncodedCommand (4688 or Sysmon 1). The command is decoded for the analyst.</summary>
public sealed partial class EncodedPowerShellRule : IDetectionRule
{
    public string RuleId => "WTD-003";

    [GeneratedRegex(@"(?:^|\s)[-/]e(?:c|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+([A-Za-z0-9+/=]{16,})", RegexOptions.IgnoreCase)]
    private static partial Regex EncodedArgument();

    public IEnumerable<Alert> Analyze(IReadOnlyList<SecurityEvent> events)
    {
        foreach (var e in events)
        {
            var (image, commandLine, user, parent) = e.IsSysmon && e.EventId == 1
                ? (e.Field("Image"), e.Field("CommandLine"), e.Field("User"), e.Field("ParentImage"))
                : e.EventId == 4688
                    ? (e.Field("NewProcessName"), e.Field("CommandLine"), e.Field("SubjectUserName"), e.Field("ParentProcessName"))
                    : (string.Empty, string.Empty, string.Empty, string.Empty);

            var exe = Path.GetFileName(image.Replace('\\', '/'));
            if (!exe.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) &&
                !exe.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var match = EncodedArgument().Match(commandLine);
            if (!match.Success)
            {
                continue;
            }

            yield return new Alert(
                RuleId,
                "PowerShell run with an encoded command",
                Severity.High,
                ["T1059.001", "T1027"],
                e.Computer,
                e.Timestamp,
                "PowerShell was started with a base64-encoded command, a common way to hide malicious scripts.",
                new Dictionary<string, string>
                {
                    ["user"] = user,
                    ["parentProcess"] = parent,
                    ["commandLine"] = commandLine,
                    ["decodedCommand"] = TryDecode(match.Groups[1].Value),
                });
        }
    }

    /// <summary>-EncodedCommand is base64 of UTF-16LE text.</summary>
    public static string TryDecode(string blob)
    {
        try
        {
            return Encoding.Unicode.GetString(Convert.FromBase64String(blob));
        }
        catch (FormatException)
        {
            return "(could not decode)";
        }
    }
}

/// <summary>A new service (7045) whose binary runs from a user-writable folder or through a script host.</summary>
public sealed class SuspiciousServiceInstallRule : IDetectionRule
{
    private static readonly string[] Indicators =
    [
        "cmd.exe /c", "cmd /c", "powershell", "pwsh", "mshta", "rundll32", "regsvr32",
        @"\temp\", @"\appdata\", @"\users\public\", @"\programdata\", @"\windows\tasks\",
        ".bat", ".ps1", ".vbs", ".js",
    ];

    public string RuleId => "WTD-004";

    public IEnumerable<Alert> Analyze(IReadOnlyList<SecurityEvent> events)
    {
        foreach (var e in events.Where(e => e.EventId == 7045))
        {
            var imagePath = e.Field("ImagePath");
            var hits = Indicators.Where(i => imagePath.Contains(i, StringComparison.OrdinalIgnoreCase)).ToList();
            if (hits.Count == 0)
            {
                continue;
            }

            yield return new Alert(
                RuleId,
                "Suspicious service installed",
                Severity.High,
                ["T1543.003", "T1569.002"],
                e.Computer,
                e.Timestamp,
                $"Service '{e.Field("ServiceName")}' runs from a suspicious location or through a script host.",
                new Dictionary<string, string>
                {
                    ["serviceName"] = e.Field("ServiceName"),
                    ["imagePath"] = imagePath,
                    ["account"] = e.Field("AccountName"),
                    ["indicators"] = string.Join(", ", hits),
                });
        }
    }
}

/// <summary>A member added to a privileged group (4728 global, 4732 local, 4756 universal).</summary>
public sealed class PrivilegedGroupChangeRule : IDetectionRule
{
    private static readonly HashSet<string> PrivilegedGroups = new(StringComparer.OrdinalIgnoreCase)
    {
        "Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins", "Account Operators",
        "Backup Operators", "Server Operators", "Remote Desktop Users", "DnsAdmins",
    };

    public string RuleId => "WTD-005";

    public IEnumerable<Alert> Analyze(IReadOnlyList<SecurityEvent> events) =>
        events
            .Where(e => (e.EventId is 4728 or 4732 or 4756) && PrivilegedGroups.Contains(e.Field("TargetUserName")))
            .Select(e => new Alert(
                RuleId,
                "Member added to a privileged group",
                e.Field("TargetUserName").EndsWith("Admins", StringComparison.OrdinalIgnoreCase) ? Severity.Critical : Severity.High,
                ["T1098"],
                e.Computer,
                e.Timestamp,
                $"{Member(e)} was added to '{e.Field("TargetUserName")}' by {e.Field("SubjectUserName")}.",
                new Dictionary<string, string>
                {
                    ["group"] = e.Field("TargetUserName"),
                    ["member"] = Member(e),
                    ["changedBy"] = e.Field("SubjectUserName"),
                }));

    private static string Member(SecurityEvent e)
    {
        var name = e.Field("MemberName");
        return string.IsNullOrEmpty(name) || name == "-" ? e.Field("MemberSid") : name;
    }
}

/// <summary>A process opens LSASS with rights that allow reading its memory (Sysmon 10).</summary>
public sealed class LsassAccessRule : IDetectionRule
{
    // Access masks used by common credential-dumping tools (Mimikatz, ProcDump, comsvcs MiniDump).
    private static readonly HashSet<string> DumpAccessMasks = new(StringComparer.OrdinalIgnoreCase)
    {
        "0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1f3fff", "0x40",
    };

    private static readonly HashSet<string> TrustedSources = new(StringComparer.OrdinalIgnoreCase)
    {
        "MsMpEng.exe", "MsSense.exe", "csrss.exe", "wininit.exe", "svchost.exe", "lsm.exe",
    };

    public string RuleId => "WTD-006";

    public IEnumerable<Alert> Analyze(IReadOnlyList<SecurityEvent> events)
    {
        foreach (var e in events.Where(e => e.IsSysmon && e.EventId == 10))
        {
            var target = Path.GetFileName(e.Field("TargetImage").Replace('\\', '/'));
            var source = Path.GetFileName(e.Field("SourceImage").Replace('\\', '/'));
            if (!target.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase) ||
                !DumpAccessMasks.Contains(e.Field("GrantedAccess")) ||
                TrustedSources.Contains(source))
            {
                continue;
            }

            yield return new Alert(
                RuleId,
                "Possible credential dumping: LSASS memory access",
                Severity.Critical,
                ["T1003.001"],
                e.Computer,
                e.Timestamp,
                $"{source} opened lsass.exe with access {e.Field("GrantedAccess")}, which allows reading credentials from memory.",
                new Dictionary<string, string>
                {
                    ["sourceImage"] = e.Field("SourceImage"),
                    ["grantedAccess"] = e.Field("GrantedAccess"),
                    ["user"] = e.Field("SourceUser"),
                });
        }
    }
}
