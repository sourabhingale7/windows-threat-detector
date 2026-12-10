namespace ThreatDetector;

public enum Severity
{
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

/// <summary>One Windows event (Security, System or Sysmon), flattened to name/value pairs.</summary>
public sealed record SecurityEvent(
    DateTimeOffset Timestamp,
    int EventId,
    string Provider,
    string Computer,
    IReadOnlyDictionary<string, string> Data)
{
    public const string SecurityAuditing = "Microsoft-Windows-Security-Auditing";
    public const string Sysmon = "Microsoft-Windows-Sysmon";
    public const string ServiceControlManager = "Service Control Manager";

    /// <summary>Returns the field value, or an empty string when it is missing.</summary>
    public string Field(string name) => Data.TryGetValue(name, out var value) ? value : string.Empty;

    public bool IsSysmon => Provider.Equals(Sysmon, StringComparison.OrdinalIgnoreCase);
}

/// <summary>A detection, with the evidence an analyst needs to start triage.</summary>
public sealed record Alert(
    string RuleId,
    string Title,
    Severity Severity,
    IReadOnlyList<string> MitreTechniques,
    string Computer,
    DateTimeOffset Timestamp,
    string Description,
    IReadOnlyDictionary<string, string> Evidence);
