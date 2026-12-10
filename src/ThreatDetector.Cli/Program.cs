using System.Text.Json;
using System.Text.Json.Serialization;
using ThreatDetector;

// threat-detector <events.jsonl> [--json] [--min-severity Low|Medium|High|Critical]
// Exit codes: 0 no alerts at/above the threshold, 1 usage or input error, 2 alerts found.

if (args.Length == 0 || args.Contains("--help") || args.Contains("-h"))
{
    Console.Error.WriteLine("usage: threat-detector <events.jsonl> [--json] [--min-severity Low|Medium|High|Critical]");
    return 1;
}

var path = args[0];
var asJson = args.Contains("--json");
var minSeverity = Severity.Low;
var sevIndex = Array.IndexOf(args, "--min-severity");
if (sevIndex >= 0 && (sevIndex + 1 >= args.Length || !Enum.TryParse(args[sevIndex + 1], ignoreCase: true, out minSeverity)))
{
    Console.Error.WriteLine("--min-severity must be Low, Medium, High or Critical");
    return 1;
}

if (!File.Exists(path))
{
    Console.Error.WriteLine($"file not found: {path}");
    return 1;
}

var (events, errors) = EventReader.ReadFile(path);
foreach (var error in errors)
{
    Console.Error.WriteLine($"warning: skipped {error}");
}

var engine = DetectionEngine.CreateDefault();
var alerts = engine.Analyze(events).Where(a => a.Severity >= minSeverity).ToList();

if (asJson)
{
    var options = new JsonSerializerOptions
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };
    Console.WriteLine(JsonSerializer.Serialize(new { eventsAnalysed = events.Count, alerts }, options));
}
else
{
    Console.WriteLine($"Analysed {events.Count} events with {engine.Rules.Count} rules: {alerts.Count} alert(s)");
    Console.WriteLine(new string('=', 78));
    foreach (var alert in alerts)
    {
        Console.WriteLine($"[{alert.Severity.ToString().ToUpperInvariant()}] {alert.RuleId} {alert.Title}");
        Console.WriteLine($"  host: {alert.Computer}   time: {alert.Timestamp:u}   MITRE: {string.Join(", ", alert.MitreTechniques)}");
        Console.WriteLine($"  {alert.Description}");
        foreach (var (key, value) in alert.Evidence.Where(kv => !string.IsNullOrEmpty(kv.Value)))
        {
            Console.WriteLine($"    {key,-15} {value}");
        }

        Console.WriteLine();
    }
}

return alerts.Count > 0 ? 2 : 0;
