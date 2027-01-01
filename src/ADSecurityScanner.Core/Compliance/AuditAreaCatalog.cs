using System.Text.Json;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Scoring;

namespace ADSecurityScanner.Core.Compliance;

/// <summary>A text in German and English.</summary>
public sealed record AuditText(string De, string En);

/// <summary>
/// One audit area (Prüfgebiet) as defined in <c>Resources/audit-areas.json</c>.
/// <see cref="Checks"/> are the checks whose primary area this is; <see cref="RelatedChecks"/> are checks with their primary area
/// elsewhere that also provide evidence for this area.
/// </summary>
public sealed record AuditArea(
    string Id,
    int Order,
    AuditText Title,
    AuditText Summary,
    IReadOnlyList<string> Checks,
    IReadOnlyList<string> RelatedChecks,
    IReadOnlyList<AuditText> ManualReview)
{
    /// <summary>Short title for charts and page heads ("Kennwortrichtlinien"); the title when the catalog has none.</summary>
    public AuditText Short { get; init; } = Title;

    /// <summary>Primary and related checks.</summary>
    public IEnumerable<string> AllChecks => Checks.Concat(RelatedChecks);
}

/// <summary>
/// The result of one audit area in a run: the number of its checks by display status (<see cref="DisplayStatus"/>) and of its manual review
/// items, the index of the area (same model as the posture index, from the outcomes) and a status that a report generator can show without
/// knowing the checks: <c>fail</c>, <c>pass</c> or <c>notAssessed</c>.
/// </summary>
public sealed record AuditAreaResult(
    AuditArea Area,
    string Status,
    int? Index,
    int Assessed,
    DisplayCounts Counts,
    IReadOnlyList<string> CheckIds,
    IReadOnlyList<string> OpenFindingIds)
{
    /// <summary>The number of checks of the area in the run.</summary>
    public int Checks => Counts.Total;
}

/// <summary>
/// Catalog of the audit areas: to which area each finding belongs.
/// </summary>
public static class AuditAreaCatalog
{
    public const string ResourceName = "audit-areas.json";

    /// <summary>Version of the area catalog, written into the findings JSON.</summary>
    public static int Version => Loaded.Value.Version;

    private static readonly Lazy<(int Version, IReadOnlyList<AuditArea> Areas)> Loaded = new(Load);

    /// <summary>All audit areas in their fixed order (PG01 to PG13).</summary>
    public static IReadOnlyList<AuditArea> Areas => Loaded.Value.Areas;

    /// <summary>The area under which a finding is shown, the one that lists the check under <c>checks</c>; <c>null</c> for a check that no area lists.</summary>
    public static AuditArea? AreaOf(string checkId) =>
        Areas.FirstOrDefault(a => a.Checks.Contains(checkId, StringComparer.OrdinalIgnoreCase));

    /// <summary>All areas (primary first, then related) a check provides evidence for.</summary>
    public static IReadOnlyList<AuditArea> AllAreasOf(string checkId) =>
        Areas.Where(a => a.Checks.Contains(checkId, StringComparer.OrdinalIgnoreCase))
            .Concat(Areas.Where(a => a.RelatedChecks.Contains(checkId, StringComparer.OrdinalIgnoreCase)))
            .ToList();

    /// <summary>
    /// The result of every area. A check counts in each area that lists it, so a related
    /// check shows up in both areas. The counts follow the display status of each check (a warning and a partly assessed failure are not
    /// met). Status: <c>fail</c> when a check of the area is not met, <c>pass</c> when a check is met or accepted and none is not met,
    /// <c>notAssessed</c> when no check of the area could be rated. The open findings are the checks not met, failures before warnings,
    /// then by severity.
    /// </summary>
    public static IReadOnlyList<AuditAreaResult> Evaluate(IReadOnlyCollection<CheckResult> results)
    {
        var list = new List<AuditAreaResult>();
        foreach (var area in Areas)
        {
            // in the order of the catalog, which the report keeps for the certificate services
            var ids = area.AllChecks.ToList();
            var inArea = results
                .Select(r => (Result: r, Position: ids.FindIndex(id => id.Equals(r.Definition.Id, StringComparison.OrdinalIgnoreCase))))
                .Where(x => x.Position >= 0)
                .OrderBy(x => x.Position)
                .Select(x => x.Result)
                .ToList();
            var score = PostureScoring.Score(inArea.Select(r => (PostureScoring.Weight(r.Definition), r.Outcome)));
            var counts = DisplayCounts.Of(inArea.Select(DisplayStatus.Of), area.ManualReview.Count);
            var status = counts.Fail > 0 ? "fail"
                : counts.Pass + counts.Accepted > 0 ? "pass"
                : "notAssessed";
            list.Add(new AuditAreaResult(
                area,
                status,
                score.Assessed == 0 ? null : score.Index,
                score.Assessed,
                counts,
                inArea.Select(r => r.Definition.Id).ToList(),
                inArea.Where(r => DisplayStatus.Of(r) == DisplayStatus.Fail)
                    .OrderBy(r => r.Outcome == CheckOutcome.Fail ? 0 : 1)
                    .ThenByDescending(r => r.Definition.Severity)
                    .ThenBy(r => r.Definition.Id, StringComparer.OrdinalIgnoreCase)
                    .Select(r => r.Definition.Id)
                    .ToList()));
        }

        return list;
    }

    private static (int, IReadOnlyList<AuditArea>) Load()
    {
        using var stream = typeof(AuditAreaCatalog).Assembly.GetManifestResourceStream(ResourceName)
                           ?? throw new InvalidOperationException($"The audit area catalog ({ResourceName}) is not embedded.");
        using var document = JsonDocument.Parse(stream);
        var root = document.RootElement;
        var areas = new List<AuditArea>();
        var order = 0;
        foreach (var element in root.GetProperty("areas").EnumerateArray())
        {
            areas.Add(new AuditArea(
                element.GetProperty("id").GetString()!,
                ++order,
                Text(element.GetProperty("title")),
                Text(element.GetProperty("summary")),
                Strings(element, "checks"),
                Strings(element, "relatedChecks"),
                element.TryGetProperty("manualReview", out var manual) ? manual.EnumerateArray().Select(Text).ToList() : Array.Empty<AuditText>())
            {
                Short = element.TryGetProperty("short", out var shortTitle) ? Text(shortTitle) : Text(element.GetProperty("title"))
            });
        }

        return (root.GetProperty("version").GetInt32(), areas);

        static AuditText Text(JsonElement element) => new(element.GetProperty("de").GetString() ?? string.Empty, element.GetProperty("en").GetString() ?? string.Empty);

        static IReadOnlyList<string> Strings(JsonElement element, string name) =>
            element.TryGetProperty(name, out var array) ? array.EnumerateArray().Select(e => e.GetString()!).ToList() : Array.Empty<string>();
    }
}
