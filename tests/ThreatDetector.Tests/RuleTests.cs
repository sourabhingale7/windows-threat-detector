using System.Text;
using ThreatDetector.Rules;

namespace ThreatDetector.Tests;

public class RuleTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 7, 9, 0, 0, TimeSpan.Zero);

    private static SecurityEvent Ev(int seconds, int id, string computer = "HOST-1", string provider = SecurityEvent.SecurityAuditing, params (string Key, string Value)[] data) =>
        new(T0.AddSeconds(seconds), id, provider, computer, data.ToDictionary(d => d.Key, d => d.Value, StringComparer.OrdinalIgnoreCase));

    private static List<SecurityEvent> Failures(int count, int spacingSeconds, string ip = "203.0.113.5", string user = "alice") =>
        Enumerable.Range(0, count)
            .Select(i => Ev(i * spacingSeconds, 4625, data: [("TargetUserName", user), ("IpAddress", ip), ("LogonType", "3")]))
            .ToList();

    // ---------- Brute force ----------

    [Fact]
    public void BruteForce_FiresAtThreshold()
    {
        var alerts = new BruteForceRule(threshold: 10).Analyze(Failures(10, 10)).ToList();
        var alert = Assert.Single(alerts);
        Assert.Equal(Severity.High, alert.Severity);
        Assert.Equal("10", alert.Evidence["failedLogons"]);
    }

    [Fact]
    public void BruteForce_IgnoresFailuresBelowThreshold() =>
        Assert.Empty(new BruteForceRule(threshold: 10).Analyze(Failures(9, 10)));

    [Fact]
    public void BruteForce_IgnoresFailuresSpreadBeyondTheWindow() =>
        Assert.Empty(new BruteForceRule(threshold: 10, window: TimeSpan.FromMinutes(10)).Analyze(Failures(10, 120)));

    [Fact]
    public void BruteForce_SeparatesSourcesAndAccounts()
    {
        var events = Failures(6, 5, ip: "198.51.100.1").Concat(Failures(6, 5, ip: "198.51.100.2")).ToList();
        Assert.Empty(new BruteForceRule(threshold: 10).Analyze(events));
    }

    [Fact]
    public void BruteForce_IsCriticalWhenFollowedBySuccess()
    {
        var events = Failures(12, 5);
        events.Add(Ev(120, 4624, data: [("TargetUserName", "ALICE"), ("IpAddress", "203.0.113.5"), ("LogonType", "10")]));
        var alert = Assert.Single(new BruteForceRule().Analyze(events));
        Assert.Equal(Severity.Critical, alert.Severity);
        Assert.Contains("succeeded", alert.Title, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void BruteForce_SuccessFromAnotherIpDoesNotEscalate()
    {
        var events = Failures(12, 5);
        events.Add(Ev(120, 4624, data: [("TargetUserName", "alice"), ("IpAddress", "10.0.0.9")]));
        Assert.Equal(Severity.High, Assert.Single(new BruteForceRule().Analyze(events)).Severity);
    }

    // ---------- Log cleared ----------

    [Fact]
    public void LogCleared_Fires() =>
        Assert.Single(new SecurityLogClearedRule().Analyze([Ev(0, 1102, provider: "Microsoft-Windows-Eventlog", data: [("SubjectUserName", "bob")])]));

    // ---------- Encoded PowerShell ----------

    private static string Encode(string script) => Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

    [Theory]
    [InlineData("-enc")]
    [InlineData("-EncodedCommand")]
    [InlineData("-e")]
    [InlineData("/ec")]
    public void EncodedPowerShell_DecodesTheCommand(string flag)
    {
        var blob = Encode("Write-Output 'hello from attacker'");
        var e = Ev(0, 1, provider: SecurityEvent.Sysmon, data:
        [
            ("Image", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            ("CommandLine", $"powershell.exe -nop {flag} {blob}"),
        ]);
        var alert = Assert.Single(new EncodedPowerShellRule().Analyze([e]));
        Assert.Equal("Write-Output 'hello from attacker'", alert.Evidence["decodedCommand"]);
    }

    [Fact]
    public void EncodedPowerShell_IgnoresNormalScriptsAndOtherBinaries()
    {
        var normal = Ev(0, 4688, data:
        [
            ("NewProcessName", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            ("CommandLine", @"powershell.exe -ExecutionPolicy Bypass -File C:\Scripts\backup.ps1"),
        ]);
        var other = Ev(1, 4688, data: [("NewProcessName", @"C:\tools\app.exe"), ("CommandLine", $"app.exe -enc {Encode("x y z 1 2 3 4 5")}")]);
        Assert.Empty(new EncodedPowerShellRule().Analyze([normal, other]));
    }

    [Fact]
    public void EncodedPowerShell_HandlesInvalidBase64() =>
        Assert.Equal("(could not decode)", EncodedPowerShellRule.TryDecode("!!!!notbase64!!!!"));

    // ---------- Services ----------

    [Theory]
    [InlineData(@"cmd.exe /c C:\Users\Public\a.bat", true)]
    [InlineData(@"C:\Users\bob\AppData\Local\Temp\svc.exe", true)]
    [InlineData(@"powershell -nop -w hidden -c ...", true)]
    [InlineData(@"""C:\Program Files\Contoso\agent.exe""", false)]
    [InlineData(@"C:\Windows\System32\svchost.exe -k netsvcs", false)]
    public void SuspiciousService_ChecksImagePath(string imagePath, bool expected)
    {
        var e = Ev(0, 7045, provider: SecurityEvent.ServiceControlManager, data: [("ServiceName", "svc"), ("ImagePath", imagePath)]);
        Assert.Equal(expected, new SuspiciousServiceInstallRule().Analyze([e]).Any());
    }

    // ---------- Privileged groups ----------

    [Theory]
    [InlineData(4728, "Domain Admins", Severity.Critical)]
    [InlineData(4732, "Administrators", Severity.High)]
    [InlineData(4756, "Enterprise Admins", Severity.Critical)]
    public void PrivilegedGroup_Fires(int eventId, string group, Severity expected)
    {
        var e = Ev(0, eventId, data: [("TargetUserName", group), ("MemberName", "CN=eve"), ("SubjectUserName", "admin")]);
        Assert.Equal(expected, Assert.Single(new PrivilegedGroupChangeRule().Analyze([e])).Severity);
    }

    [Fact]
    public void PrivilegedGroup_IgnoresOrdinaryGroups() =>
        Assert.Empty(new PrivilegedGroupChangeRule().Analyze([Ev(0, 4732, data: [("TargetUserName", "Finance Team")])]));

    // ---------- LSASS ----------

    [Fact]
    public void Lsass_FiresForDumpAccessFromUnknownTool()
    {
        var e = Ev(0, 10, provider: SecurityEvent.Sysmon, data:
        [
            ("SourceImage", @"C:\Users\Public\pd64.exe"),
            ("TargetImage", @"C:\Windows\System32\lsass.exe"),
            ("GrantedAccess", "0x1FFFFF"),
        ]);
        Assert.Equal(Severity.Critical, Assert.Single(new LsassAccessRule().Analyze([e])).Severity);
    }

    [Fact]
    public void Lsass_IgnoresDefenderAndHarmlessAccess()
    {
        var defender = Ev(0, 10, provider: SecurityEvent.Sysmon, data:
            [("SourceImage", @"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe"), ("TargetImage", @"C:\Windows\System32\lsass.exe"), ("GrantedAccess", "0x1410")]);
        var queryOnly = Ev(1, 10, provider: SecurityEvent.Sysmon, data:
            [("SourceImage", @"C:\tools\x.exe"), ("TargetImage", @"C:\Windows\System32\lsass.exe"), ("GrantedAccess", "0x1000")]);
        var notSysmon = Ev(2, 10, data:
            [("SourceImage", @"C:\tools\x.exe"), ("TargetImage", @"C:\Windows\System32\lsass.exe"), ("GrantedAccess", "0x1fffff")]);
        Assert.Empty(new LsassAccessRule().Analyze([defender, queryOnly, notSysmon]));
    }
}
