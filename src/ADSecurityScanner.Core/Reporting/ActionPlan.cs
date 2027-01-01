using System.Text.Json;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Scoring;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>A text in both report languages (English is the source language).</summary>
internal sealed record Bilingual(string En, string De)
{
    public string Current => Loc.IsGerman && De.Length > 0 ? De : En;
}

/// <summary>
/// A work package of the action plan as it is defined in <c>Resources/action-plan.json</c>. <c>Area</c> is the id of the risk area
/// (<see cref="PlanAreaDefinition"/>) the package belongs to; <c>Tier</c> is the administrative tier it mainly concerns (0, 1 or 2),
/// -1 when it is not known.
/// </summary>
internal sealed record PlanPackageDefinition(string Id, int Phase, string Effort, Bilingual Owner, Bilingual Title, Bilingual Goal, IReadOnlyList<string> Checks, string Area = "policies", int Tier = -1);

/// <summary>One of the risk areas of the report header: a group of work packages that an administrator reads as one topic.</summary>
internal sealed record PlanAreaDefinition(string Id, Bilingual Title, Bilingual Text);

/// <summary>A work package of one assessment: the open findings that belong to it and what fixing it does to the posture index.</summary>
internal sealed record PlanPackage(
    PlanPackageDefinition Definition,
    IReadOnlyList<CheckResult> Findings,
    int IndexBefore,
    int IndexAfter)
{
    public int Failed => Findings.Count(f => f.Outcome == CheckOutcome.Fail);

    public int Warnings => Findings.Count(f => f.Outcome == CheckOutcome.Warning);

    public int Objects => Findings.Sum(f => f.DisplayedAffectedCount);

    public int Gain => IndexAfter - IndexBefore;

    /// <summary>The highest severity among the open findings of the package.</summary>
    public CheckSeverity Severity => Findings.Max(f => f.Definition.Severity);
}

internal sealed record PlanPhase(int Number, Bilingual Title, Bilingual When, IReadOnlyList<PlanPackage> Packages, int IndexAfter);

/// <summary>
/// The action plan: the findings of a run grouped into work packages with one root cause, in the order in which they should be worked off
/// (phase 1: paths to domain takeover, phase 2: attack surface, phase 3: hardening and operations). Each package names the team that owns
/// it, the effort and the posture index that the packages up to and including it would reach.
/// </summary>
internal sealed class ActionPlan
{
    private sealed record Loaded(
        IReadOnlyList<PlanPackageDefinition> Packages,
        IReadOnlyList<(int Phase, Bilingual Title, Bilingual When)> Phases,
        IReadOnlyList<PlanAreaDefinition> Areas,
        IReadOnlyDictionary<string, string> CategoryAreas);

    private static readonly Lazy<Loaded> Definitions = new(Load);

    public required IReadOnlyList<PlanPhase> Phases { get; init; }

    public required int IndexNow { get; init; }

    public IEnumerable<PlanPackage> Packages => Phases.SelectMany(p => p.Packages);

    public int OpenFindings => Packages.Sum(p => p.Findings.Count);

    /// <summary>All packages of the catalog, in the order of the plan.</summary>
    public static IReadOnlyList<PlanPackageDefinition> Catalog => Definitions.Value.Packages;

    /// <summary>The risk areas of the report header, in their fixed order.</summary>
    public static IReadOnlyList<PlanAreaDefinition> Areas => Definitions.Value.Areas;

    /// <summary>
    /// The risk area of a check: the area of its work package, else the area of its category (a new check that no package lists yet).
    /// </summary>
    public static string AreaOf(CheckDefinition definition) => AreaOf(definition.Id, definition.Category);

    /// <summary>The risk area of a check given by id and category (what a findings file of an earlier run stores).</summary>
    public static string AreaOf(string checkId, string category) =>
        PackageOf(checkId)?.Area
        ?? (Definitions.Value.CategoryAreas.TryGetValue(category, out var area) ? area : Areas[^1].Id);

    /// <summary>The id of the package a check is shown in: its work package, else the package that collects the unlisted checks of its category.</summary>
    public static string PackageIdOf(CheckDefinition definition) => PackageOf(definition.Id)?.Id ?? OtherPackageId(definition.Category);

    /// <summary>Id of the package that collects the checks of a category that no work package lists.</summary>
    public static string OtherPackageId(string category) => "other-" + new string(category.ToLowerInvariant().Select(c => char.IsAsciiLetterOrDigit(c) ? c : '-').ToArray());

    /// <summary>The tier a check mainly concerns (0, 1, 2), or -1 when its package does not say.</summary>
    public static int TierOf(CheckDefinition definition) => PackageOf(definition.Id)?.Tier ?? -1;

    /// <summary>The package a check belongs to, or <c>null</c> for a check the catalog does not list.</summary>
    public static PlanPackageDefinition? PackageOf(string checkId) =>
        Definitions.Value.Packages.FirstOrDefault(p => p.Checks.Contains(checkId, StringComparer.OrdinalIgnoreCase));

    /// <summary>
    /// Builds the plan from the results. A package appears when at least one of its checks is not met (display status <c>fail</c>: a failure
    /// or a warning that could be assessed, also partly); a check not met that no package lists is put into a package of its category in
    /// phase 3, so no finding is lost.
    /// </summary>
    public static ActionPlan Build(IReadOnlyCollection<CheckResult> results)
    {
        static bool IsOpen(CheckResult r) => DisplayStatus.Of(r) == DisplayStatus.Fail;

        var open = results.Where(IsOpen).ToList();
        var listed = Catalog.SelectMany(p => p.Checks).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var definitions = Catalog.ToList();
        foreach (var category in open.Where(r => !listed.Contains(r.Definition.Id)).Select(r => r.Definition.Category).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(c => c, StringComparer.OrdinalIgnoreCase))
        {
            definitions.Add(new PlanPackageDefinition(
                OtherPackageId(category),
                3, "medium",
                new Bilingual("Active Directory team", "Team Active Directory"),
                new Bilingual("Other findings: " + category, "Weitere Befunde: " + category),
                new Bilingual("These checks are not part of a work package yet. Work through them one by one.", "Diese Prüfungen gehören noch zu keinem Maßnahmenpaket. Einzeln abarbeiten."),
                open.Where(r => !listed.Contains(r.Definition.Id) && r.Definition.Category.Equals(category, StringComparison.OrdinalIgnoreCase)).Select(r => r.Definition.Id).ToList(),
                Definitions.Value.CategoryAreas.TryGetValue(category, out var fallbackArea) ? fallbackArea : Areas[^1].Id));
        }

        var now = PostureScoring.Compute(results).Index;
        var fixedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var current = now;
        var phases = new List<PlanPhase>();
        foreach (var (number, title, when) in Definitions.Value.Phases)
        {
            var packages = new List<PlanPackage>();
            foreach (var definition in definitions.Where(d => d.Phase == number))
            {
                var findings = open
                    .Where(r => definition.Checks.Contains(r.Definition.Id, StringComparer.OrdinalIgnoreCase))
                    .OrderBy(r => r.Outcome == CheckOutcome.Fail ? 0 : 1)
                    .ThenByDescending(r => PostureScoring.Weight(r.Definition))
                    .ThenBy(r => r.Definition.Id, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (findings.Count == 0)
                {
                    continue;
                }

                foreach (var finding in findings)
                {
                    fixedIds.Add(finding.Definition.Id);
                }

                var after = IndexWith(results, fixedIds);
                packages.Add(new PlanPackage(definition, findings, current, after));
                current = after;
            }

            phases.Add(new PlanPhase(number, title, when, packages, current));
        }

        return new ActionPlan { Phases = phases, IndexNow = now };
    }

    /// <summary>The index if the given checks passed (the other results as they are, including the critical gate).</summary>
    private static int IndexWith(IReadOnlyCollection<CheckResult> results, HashSet<string> passed) =>
        PostureScoring.Compute(results.Select(r => passed.Contains(r.Definition.Id) ? new CheckResult(r.Definition) { Outcome = CheckOutcome.Pass } : r).ToList()).Index;

    private static Loaded Load()
    {
        using var stream = typeof(ActionPlan).Assembly.GetManifestResourceStream("action-plan.json")
                           ?? throw new InvalidOperationException("The action plan (action-plan.json) is not embedded.");
        using var document = JsonDocument.Parse(stream);
        var root = document.RootElement;

        static Bilingual Texts(JsonElement element) =>
            new(element.GetProperty("en").GetString() ?? string.Empty, element.GetProperty("de").GetString() ?? string.Empty);

        var phases = root.GetProperty("phases").EnumerateArray()
            .Select(p => (p.GetProperty("phase").GetInt32(), Texts(p.GetProperty("title")), Texts(p.GetProperty("when"))))
            .ToList();
        var packages = root.GetProperty("packages").EnumerateArray()
            .Select(p => new PlanPackageDefinition(
                p.GetProperty("id").GetString()!,
                p.GetProperty("phase").GetInt32(),
                p.GetProperty("effort").GetString()!,
                Texts(p.GetProperty("owner")),
                Texts(p.GetProperty("title")),
                Texts(p.GetProperty("goal")),
                p.GetProperty("checks").EnumerateArray().Select(c => c.GetString()!).ToList(),
                p.GetProperty("area").GetString()!,
                p.GetProperty("tier").GetInt32()))
            .ToList();
        var areas = root.GetProperty("areas").EnumerateArray()
            .Select(a => new PlanAreaDefinition(a.GetProperty("id").GetString()!, Texts(a.GetProperty("title")), Texts(a.GetProperty("text"))))
            .ToList();
        var categoryAreas = root.GetProperty("categoryAreas").EnumerateObject()
            .ToDictionary(c => c.Name, c => c.Value.GetString()!, StringComparer.OrdinalIgnoreCase);
        return new Loaded(packages, phases, areas, categoryAreas);
    }
}
