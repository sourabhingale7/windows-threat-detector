namespace ThreatDetector.Rules;

/// <summary>
/// Many failed logons (4625) for one account from one source within a time window.
/// Raised to Critical when a successful logon (4624) for the same account and source follows.
/// </summary>
public sealed class BruteForceRule(int threshold = 10, TimeSpan? window = null) : IDetectionRule
{
    private readonly TimeSpan _window = window ?? TimeSpan.FromMinutes(10);

    public string RuleId => "WTD-001";

    public IEnumerable<Alert> Analyze(IReadOnlyList<SecurityEvent> events)
    {
        var failures = events
            .Where(e => e.EventId == 4625)
            .GroupBy(e => (Computer: e.Computer, User: e.Field("TargetUserName").ToUpperInvariant(), Source: Source(e)));

        foreach (var group in failures)
        {
            var times = group.Select(e => e.Timestamp).OrderBy(t => t).ToList();
            var burst = FindBurst(times);
            if (burst is null)
            {
                continue;
            }

            var (start, end, count) = burst.Value;
            var account = group.First().Field("TargetUserName");  // original spelling for display
            var success = events.FirstOrDefault(e =>
                e.EventId == 4624 &&
                e.Computer == group.Key.Computer &&
                string.Equals(e.Field("TargetUserName"), group.Key.User, StringComparison.OrdinalIgnoreCase) &&
                Source(e) == group.Key.Source &&
                e.Timestamp >= start &&
                e.Timestamp <= end + _window);

            var compromised = success is not null;
            yield return new Alert(
                RuleId,
                compromised ? "Brute force succeeded: failed logons followed by a successful logon" : "Brute-force logon attempts",
                compromised ? Severity.Critical : Severity.High,
                ["T1110.001"],
                group.Key.Computer,
                compromised ? success!.Timestamp : end,
                $"{count} failed logons for '{account}' from {group.Key.Source} within {_window.TotalMinutes:0} minutes" +
                (compromised ? ", then a successful logon." : "."),
                new Dictionary<string, string>
                {
                    ["account"] = account,
                    ["source"] = group.Key.Source,
                    ["failedLogons"] = count.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["firstFailure"] = start.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                    ["lastFailure"] = end.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                    ["logonType"] = success?.Field("LogonType") ?? group.First().Field("LogonType"),
                });
        }
    }

    private static string Source(SecurityEvent e)
    {
        var ip = e.Field("IpAddress");
        return string.IsNullOrEmpty(ip) || ip == "-" ? e.Field("WorkstationName") : ip;
    }

    /// <summary>Sliding window: the largest run of failures that fits inside the window.</summary>
    private (DateTimeOffset Start, DateTimeOffset End, int Count)? FindBurst(List<DateTimeOffset> times)
    {
        (DateTimeOffset, DateTimeOffset, int)? best = null;
        var left = 0;
        for (var right = 0; right < times.Count; right++)
        {
            while (times[right] - times[left] > _window)
            {
                left++;
            }

            var count = right - left + 1;
            if (count >= threshold && (best is null || count > best.Value.Item3))
            {
                best = (times[left], times[right], count);
            }
        }

        return best;
    }
}
