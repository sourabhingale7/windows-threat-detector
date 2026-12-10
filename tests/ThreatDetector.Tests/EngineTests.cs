namespace ThreatDetector.Tests;

public class EngineTests
{
    private static string SamplePath => Path.Combine(AppContext.BaseDirectory, "samples", "attack-scenario.jsonl");

    [Fact]
    public void Reader_ParsesAndSortsEvents()
    {
        var result = EventReader.Read(
        [
            """{"TimeCreated":"2026-12-07T09:05:00Z","Id":4624,"Provider":"p","Computer":"A","Data":{"TargetUserName":"bob","LogonType":3}}""",
            "",
            """{"TimeCreated":"2026-12-07T09:01:00Z","Id":4625,"Computer":"A","Data":{"TargetUserName":null}}""",
        ]);
        Assert.Empty(result.Errors);
        Assert.Equal(new[] { 4625, 4624 }, result.Events.Select(e => e.EventId));
        Assert.Equal("3", result.Events[1].Field("LogonType"));
        Assert.Equal(string.Empty, result.Events[0].Field("TargetUserName"));
        Assert.Equal(string.Empty, result.Events[0].Field("Missing"));
    }

    [Fact]
    public void Reader_ReportsBadLinesWithoutStopping()
    {
        var result = EventReader.Read(
        [
            "not json",
            """{"Id":1}""",
            """[1,2,3]""",
            """{"TimeCreated":"2026-12-07T09:01:00Z","Id":4625}""",
        ]);
        Assert.Single(result.Events);
        Assert.Equal(3, result.Errors.Count);
        Assert.StartsWith("line 1:", result.Errors[0], StringComparison.Ordinal);
    }

    [Fact]
    public void SampleAttackScenario_ProducesTheExpectedAlerts()
    {
        var (events, errors) = EventReader.ReadFile(SamplePath);
        Assert.Empty(errors);

        var alerts = DetectionEngine.CreateDefault().Analyze(events);
        var byRule = alerts.GroupBy(a => a.RuleId).ToDictionary(g => g.Key, g => g.Count());

        Assert.Equal(1, byRule["WTD-001"]);  // brute force that succeeded
        Assert.Equal(1, byRule["WTD-002"]);  // log cleared
        Assert.Equal(1, byRule["WTD-003"]);  // encoded PowerShell (the backup script is not flagged)
        Assert.Equal(1, byRule["WTD-004"]);  // malicious service only, not the Contoso agent
        Assert.Equal(1, byRule["WTD-005"]);  // Domain Admins change
        Assert.Equal(1, byRule["WTD-006"]);  // LSASS dump, not Defender
        Assert.Equal(6, alerts.Count);

        var decoded = alerts.Single(a => a.RuleId == "WTD-003").Evidence["decodedCommand"];
        Assert.Contains("DownloadString", decoded, StringComparison.Ordinal);
    }

    [Fact]
    public void Engine_OrdersBySeverityThenTime()
    {
        var (events, _) = EventReader.ReadFile(SamplePath);
        var alerts = DetectionEngine.CreateDefault().Analyze(events);
        Assert.Equal(Severity.Critical, alerts[0].Severity);
        Assert.True(alerts.Zip(alerts.Skip(1)).All(p => p.First.Severity >= p.Second.Severity));
    }

    [Fact]
    public void EveryRuleHasAUniqueIdAndMitreMapping()
    {
        var engine = DetectionEngine.CreateDefault();
        Assert.Equal(engine.Rules.Count, engine.Rules.Select(r => r.RuleId).Distinct().Count());

        var (events, _) = EventReader.ReadFile(SamplePath);
        Assert.All(engine.Analyze(events), a => Assert.All(a.MitreTechniques, t => Assert.Matches(@"^T\d{4}(\.\d{3})?$", t)));
    }
}
