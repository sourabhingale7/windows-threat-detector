using ThreatDetector.Rules;

namespace ThreatDetector;

public interface IDetectionRule
{
    string RuleId { get; }

    IEnumerable<Alert> Analyze(IReadOnlyList<SecurityEvent> events);
}

public sealed class DetectionEngine
{
    private readonly IReadOnlyList<IDetectionRule> _rules;

    public DetectionEngine(IEnumerable<IDetectionRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        _rules = rules.ToList();
    }

    /// <summary>The built-in rule set with default thresholds.</summary>
    public static DetectionEngine CreateDefault() => new(
    [
        new BruteForceRule(),
        new SecurityLogClearedRule(),
        new EncodedPowerShellRule(),
        new SuspiciousServiceInstallRule(),
        new PrivilegedGroupChangeRule(),
        new LsassAccessRule(),
    ]);

    public IReadOnlyList<IDetectionRule> Rules => _rules;

    /// <summary>Runs every rule. Most severe and most recent alerts come first.</summary>
    public IReadOnlyList<Alert> Analyze(IReadOnlyList<SecurityEvent> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        return _rules
            .SelectMany(rule => rule.Analyze(events))
            .OrderByDescending(a => a.Severity)
            .ThenByDescending(a => a.Timestamp)
            .ToList();
    }
}
