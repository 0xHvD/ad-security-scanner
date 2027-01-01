using ADSecurityScanner.Core.Execution;
using System.Globalization;
using System.Text.Json;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Scoring;

namespace ADSecurityScanner.Core.History;

/// <summary>One check in a run: what the timeline needs from it.</summary>
public sealed record SnapshotFinding(string Id, string Category, CheckSeverity Severity, CheckOutcome Outcome, decimal Weight)
{
    /// <summary>The check failed or warned: there is something to fix.</summary>
    public bool IsOpen => Outcome is CheckOutcome.Fail or CheckOutcome.Warning;

    /// <summary>The check was assessed in this run (a pass, a warning, a failure or an accepted risk).</summary>
    public bool WasAssessed => Outcome is CheckOutcome.Pass or CheckOutcome.Warning or CheckOutcome.Fail or CheckOutcome.Accepted;
}

/// <summary>
/// One run on the timeline: the current assessment, or an earlier one read back from its findings file (<c>*.json</c>).
/// Only what the comparison needs is kept: when it ran, which domain, and the outcome and weight of every check.
/// <c>Source</c> is the file name of the findings file (empty for the current run), <c>At</c> when the run completed (UTC),
/// <c>Simulation</c> is <c>true</c> for a simulated run, <c>false</c> for a live one and <c>null</c> when an older file does not say.
/// </summary>
public sealed record RunSnapshot(string Source, DateTimeOffset At, string Domain, bool? Simulation, int? RecordedIndex, int? ScoringModel, IReadOnlyList<SnapshotFinding> Findings, string? Language = null)
{
    /// <summary>The index of this run under the current scoring model (re-scored from the outcomes and weights, not the stored figure).</summary>
    public int Index => PostureScoring.Score(Findings.Select(f => (f.Weight, f.Outcome))).Index;

    public static RunSnapshot FromReport(AssessmentReport report) => new(
        string.Empty,
        report.CompletedAt == default ? report.Context.StartedAt : report.CompletedAt,
        report.DisplayDomain,
        report.Context.UseSimulation,
        report.Posture().Grade == "N/A" ? null : report.Posture().Index,
        PostureScoring.ModelVersion,
        report.Results.Select(r => new SnapshotFinding(r.Definition.Id, r.Definition.Category, r.Definition.Severity, r.Outcome, PostureScoring.Weight(r.Definition))).ToList());

    /// <summary>The newest run of a document (see <see cref="RunFile.Read"/>).</summary>
    /// <exception cref="InvalidDataException">The file is not a document of the ad-security-scanner.</exception>
    public static RunSnapshot FromFile(string path) => RunFile.Read(path)[^1];

    /// <summary>
    /// The runs of a document: an index document has several; a findings file of format 4.0 (<c>items[]</c>) or of a layout before it (3.x and older,
    /// <c>findings[]</c>) and the data of a dashboard have one.
    /// </summary>
    internal static IReadOnlyList<RunSnapshot> FromDocument(string path, JsonElement root)
    {
        var metadata = Child(root, "metadata");
        return Text(metadata, "documentKind") == RunFile.IndexKind ? FromIndex(path, root, metadata)
            : Child(root, "meta").ValueKind == JsonValueKind.Object ? new[] { FromDashboard(path, root, Child(root, "meta")) }
            : new[] { FromFindings(path, root, metadata) };
    }

    /// <summary>An index document: every run has its findings in the layout of <see cref="Finding"/>.</summary>
    private static IReadOnlyList<RunSnapshot> FromIndex(string path, JsonElement root, JsonElement metadata)
    {
        var runs = new List<RunSnapshot>();
        foreach (var run in List(root, "runs"))
        {
            if (Date(run, "at") is { } at)
            {
                runs.Add(new RunSnapshot(
                    Text(run, "source") is { Length: > 0 } source ? source : Path.GetFileName(path),
                    at,
                    Text(metadata, "domain") ?? string.Empty,
                    Flag(metadata, "simulation"),
                    Number(run, "recordedIndex"),
                    Number(run, "scoringModel"),
                    List(run, "findings").Select(f => Finding(f, f, Text(f, "outcome"))).OfType<SnapshotFinding>().ToList()));
            }
        }

        return Text(Child(metadata, "tool"), "name") == Reporting.ToolInfo.AdName && runs.Count > 0
            ? runs.OrderBy(r => r.At).ToList()
            : throw new InvalidDataException($"'{Path.GetFileName(path)}' is not an index document of the ad-security-scanner.");
    }

    /// <summary>The data of a dashboard page.</summary>
    private static RunSnapshot FromDashboard(string path, JsonElement root, JsonElement meta)
    {
        if (Text(meta, "tool") != Reporting.ToolInfo.AdName)
        {
            throw new InvalidDataException($"'{Path.GetFileName(path)}' is not a dashboard of the ad-security-scanner.");
        }

        // the time of the run is not guessed: a wrong one would move the run on the timeline
        var at = Date(meta, "completedAt")
            ?? throw new InvalidDataException($"'{Path.GetFileName(path)}' is a dashboard of an earlier version without the data for the index; use its JSON file.");
        return new RunSnapshot(
            Path.GetFileName(path),
            at,
            Text(meta, "domain") ?? string.Empty,
            Flag(meta, "simulated"),
            Number(Child(root, "posture"), "index"),
            null,
            List(root, "items").Select(i => Finding(i, i, Text(i, "raw"))).OfType<SnapshotFinding>().DistinctBy(f => f.Id).ToList(),
            Text(meta, "language"));
    }

    private static JsonElement Child(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) ? value : default;

    private static IEnumerable<JsonElement> List(JsonElement element, string name) =>
        Child(element, name) is { ValueKind: JsonValueKind.Array } list ? list.EnumerateArray() : Enumerable.Empty<JsonElement>();

    private static RunSnapshot FromFindings(string path, JsonElement root, JsonElement metadata)
    {
        if (IsFormat4(metadata))
        {
            return FromFormat4(path, root, metadata);
        }

        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("findings", out var findings) || findings.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException($"'{Path.GetFileName(path)}' is not an ad-security-scanner findings file (no \"findings\" list).");
        }

        var list = new List<SnapshotFinding>();
        foreach (var item in findings.EnumerateArray())
        {
            if (Finding(item, item, Text(item, "outcome")) is { } finding)
            {
                list.Add(finding);
            }
        }

        var posture = root.TryGetProperty("posture", out var p) && p.ValueKind == JsonValueKind.Object ? p : default;
        return new RunSnapshot(
            Path.GetFileName(path),
            CompletedAt(path, metadata),
            Text(metadata, "domain") ?? string.Empty,
            Flag(metadata, "simulation"),
            Number(posture, "index"),
            Number(posture, "scoringModel"),
            list,
            Text(metadata, "language"));
    }

    /// <summary>True for a file of format 4.0 or a later major layout: <c>metadata.schemaVersion</c> 4.x and later.</summary>
    private static bool IsFormat4(JsonElement metadata) =>
        Text(metadata, "schemaVersion") is { } version
        && int.TryParse(version.Split('.')[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major)
        && major >= 4;

    /// <summary>
    /// A findings file of format 4.0: a findings document of the ad-security-scanner. The checks are <c>items[]</c> (outcome in <c>status</c>,
    /// category and weight in <c>check</c>), the domain is <c>metadata.target.name</c>, the index <c>rating.score</c>, the scoring model
    /// <c>scannerData.posture.scoringModel</c>.
    /// </summary>
    private static RunSnapshot FromFormat4(string path, JsonElement root, JsonElement metadata)
    {
        var tool = metadata.TryGetProperty("tool", out var t) ? t : default;
        if (Text(metadata, "documentKind") != "findings" || Text(tool, "name") is not (Reporting.ToolInfo.AdName or Reporting.ToolInfo.FormerAdName)
            || !root.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException($"'{Path.GetFileName(path)}' is not an ad-security-scanner findings file (format 4.0 of another scanner or without \"items\").");
        }

        var list = new List<SnapshotFinding>();
        foreach (var item in items.EnumerateArray())
        {
            var check = item.ValueKind == JsonValueKind.Object && item.TryGetProperty("check", out var c) && c.ValueKind == JsonValueKind.Object ? c : default;
            if (Finding(item, check, Text(item, "status")) is { } finding)
            {
                list.Add(finding);
            }
        }

        var target = metadata.TryGetProperty("target", out var tg) ? tg : default;
        var rating = root.TryGetProperty("rating", out var r) ? r : default;
        var scannerData = root.TryGetProperty("scannerData", out var sd) ? sd : default;
        var posture = scannerData.ValueKind == JsonValueKind.Object && scannerData.TryGetProperty("posture", out var p) ? p : default;
        return new RunSnapshot(
            Path.GetFileName(path),
            CompletedAt(path, metadata),
            Text(target, "name") ?? string.Empty,
            Flag(metadata, "simulation"),
            Number(rating, "score"),
            Number(posture, "scoringModel"),
            list,
            Text(metadata, "language"));
    }

    /// <summary>One check: id and severity of the entry, category and weight from <paramref name="details"/> (the entry itself up to 3.x, <c>check</c> in 4.0).</summary>
    private static SnapshotFinding? Finding(JsonElement item, JsonElement details, string? outcome)
    {
        var id = Text(item, "id");
        if (string.IsNullOrWhiteSpace(id))
        {
            return null;
        }

        // a dashboard has one entry per attack path (AD-1301.2); the timeline compares checks
        return new SnapshotFinding(
            FormerCheckIds.Current(id.Split('.')[0]),
            Text(details, "category") ?? string.Empty,
            Enum.TryParse<CheckSeverity>(Text(item, "severity"), true, out var severity) ? severity : CheckSeverity.Medium,
            Enum.TryParse<CheckOutcome>(outcome, true, out var parsed) ? parsed : CheckOutcome.Error,
            details.ValueKind == JsonValueKind.Object && details.TryGetProperty("postureWeight", out var w) && w.ValueKind == JsonValueKind.Number && w.TryGetDecimal(out var weight)
                ? weight
                : Fallback(severity: Text(item, "severity")));
    }

    private static DateTimeOffset CompletedAt(string path, JsonElement metadata) =>
        Date(metadata, "completedAt") ?? Date(metadata, "startedAt") ?? new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero);

    private static bool? Flag(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && (value.ValueKind is JsonValueKind.True or JsonValueKind.False) ? value.GetBoolean() : null;

    private static int? Number(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) ? number : null;

    private static decimal Fallback(string? severity) => Enum.TryParse<CheckSeverity>(severity, true, out var s)
        ? s switch { CheckSeverity.Critical => 9.0m, CheckSeverity.High => 7.5m, CheckSeverity.Medium => 5.0m, _ => 2.5m }
        : 5.0m;

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static DateTimeOffset? Date(JsonElement element, string name) =>
        Text(element, name) is { } text && DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date) ? date.ToUniversalTime() : null;
}
