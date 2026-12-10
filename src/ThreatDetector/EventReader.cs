using System.Globalization;
using System.Text.Json;

namespace ThreatDetector;

/// <summary>
/// Reads events in JSON Lines format: one JSON object per line, as produced by
/// tools/Export-SecurityEvents.ps1. Bad lines are reported, not silently dropped.
/// </summary>
/// <example>
/// {"TimeCreated":"2026-12-07T09:12:01Z","Id":4625,"Provider":"Microsoft-Windows-Security-Auditing",
///  "Computer":"WS-01","Data":{"TargetUserName":"alice","IpAddress":"203.0.113.7","LogonType":"3"}}
/// </example>
public static class EventReader
{
    public sealed record ReadResult(IReadOnlyList<SecurityEvent> Events, IReadOnlyList<string> Errors);

    public static ReadResult ReadFile(string path) => Read(File.ReadLines(path));

    public static ReadResult Read(IEnumerable<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);
        var events = new List<SecurityEvent>();
        var errors = new List<string>();
        var lineNumber = 0;

        foreach (var line in lines)
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                events.Add(ParseLine(line));
            }
            catch (Exception ex) when (ex is JsonException or FormatException or KeyNotFoundException or InvalidOperationException)
            {
                errors.Add($"line {lineNumber}: {ex.Message}");
            }
        }

        events.Sort((a, b) => a.Timestamp.CompareTo(b.Timestamp));
        return new ReadResult(events, errors);
    }

    public static SecurityEvent ParseLine(string line)
    {
        using var doc = JsonDocument.Parse(line);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("each line must be a JSON object");
        }

        var timestamp = DateTimeOffset.Parse(
            root.GetProperty("TimeCreated").GetString() ?? throw new FormatException("TimeCreated is empty"),
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal);
        var id = root.GetProperty("Id").GetInt32();
        var provider = root.TryGetProperty("Provider", out var p) ? p.GetString() ?? string.Empty : string.Empty;
        var computer = root.TryGetProperty("Computer", out var c) ? c.GetString() ?? string.Empty : string.Empty;

        var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("Data", out var dataElement) && dataElement.ValueKind == JsonValueKind.Object)
        {
            foreach (var field in dataElement.EnumerateObject())
            {
                data[field.Name] = field.Value.ValueKind switch
                {
                    JsonValueKind.String => field.Value.GetString() ?? string.Empty,
                    JsonValueKind.Null => string.Empty,
                    _ => field.Value.GetRawText(),
                };
            }
        }

        return new SecurityEvent(timestamp, id, provider, computer, data);
    }
}
