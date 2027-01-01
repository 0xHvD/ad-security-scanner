using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Scoring;

/// <summary>
/// Posture of a single check category.
/// </summary>
public sealed record CategoryPosture(string Category, int? Index, int Assessed, int Failed, int Warnings);

/// <summary>
/// The posture score of an assessment.
/// </summary>
/// <param name="Index">Posture index 0-100 (higher is better) after the critical gate.</param>
/// <param name="RawIndex">Weighted index before the critical gate.</param>
/// <param name="Grade">Letter grade A-F derived from <paramref name="Index"/>; "N/A" when fewer than <see cref="PostureScoring.MinimumCoverageForGrade"/> percent of the checks could be assessed.</param>
/// <param name="CriticalFailures">Number of failed checks with a weight of at least <see cref="PostureScoring.CriticalWeight"/>.</param>
/// <param name="CeilingApplied">Maximum index imposed by the critical gate, or <c>null</c> when it did not apply.</param>
/// <param name="Coverage">Share (0-100) of checks that could be assessed (not applicable / error results are excluded).</param>
/// <param name="Categories">Posture per check category, weakest first; categories without an assessed check come last and have no index.</param>
public sealed record PostureScore(
    int Index,
    int RawIndex,
    string Grade,
    int CriticalFailures,
    int? CeilingApplied,
    int Coverage,
    IReadOnlyList<CategoryPosture> Categories);

/// <summary>
/// The scanner's own scoring model.
/// <list type="bullet">
/// <item>Every assessed check carries a weight: its CVSS v3.1 base score (a severity default when no CVSS score exists).</item>
/// <item>Credit per outcome: Pass = 1, Warning = 0.5, Fail = 0. Not applicable and error results are not assessed.</item>
/// <item>Posture index = 100 × Σ(weight × credit) / Σ(weight).</item>
/// <item>Critical gate: failed checks with weight ≥ 9.0 cap the index at 69 (one or two) or 49 (three or more),
/// so that a good average cannot hide a Tier 0 compromise path.</item>
/// <item>Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F.</item>
/// </list>
/// </summary>
public static class PostureScoring
{
    /// <summary>
    /// Version of the scoring model (weights, credits, critical gate, grades), written to the findings JSON. A change to the model
    /// raises it; the timeline (docs/TIMELINE.md) re-scores earlier runs with the current model, so the number only documents
    /// which model produced the figure stored in an old file.
    /// </summary>
    public const int ModelVersion = 1;

    /// <summary>Weight from which a failed check counts as a critical failure.</summary>
    public const decimal CriticalWeight = 9.0m;

    /// <summary>
    /// Share of checks (percent) that must have been assessed for a grade: an index over a few checks (the rest could not read
    /// their data) would look like a result.
    /// </summary>
    public const int MinimumCoverageForGrade = 50;

    private const double WarningCredit = 0.5;
    private const int CeilingOneOrTwoCritical = 69;
    private const int CeilingThreeOrMoreCritical = 49;

    /// <summary>
    /// The index of a set of results given only their weight and outcome, with the same formula and critical gate as
    /// <see cref="Compute"/>. The history of earlier runs is scored with this (a findings file stores both), so that every
    /// run on the timeline is rated by the current model and the series is comparable.
    /// </summary>
    public static (int Index, int RawIndex, int CriticalFailures, int? CeilingApplied, int Assessed) Score(IEnumerable<(decimal Weight, CheckOutcome Outcome)> items)
    {
        var assessed = items.Where(i => i.Outcome is CheckOutcome.Pass or CheckOutcome.Warning or CheckOutcome.Fail).ToList();
        var raw = Index(assessed.Select(i => ((double)i.Weight, i.Outcome)));
        var criticalFailures = assessed.Count(i => i.Outcome == CheckOutcome.Fail && i.Weight >= CriticalWeight);
        int? ceiling = criticalFailures >= 3 ? CeilingThreeOrMoreCritical
            : criticalFailures >= 1 ? CeilingOneOrTwoCritical
            : null;
        return (ceiling.HasValue ? Math.Min(raw, ceiling.Value) : raw, raw, criticalFailures, ceiling, assessed.Count);
    }

    public static PostureScore Compute(IReadOnlyCollection<CheckResult> results)
    {
        var assessed = results.Where(IsAssessed).ToList();
        var (index, raw, criticalFailures, ceiling, _) = Score(results.Select(r => (Weight(r.Definition), r.Outcome)));

        var categories = results
            .GroupBy(r => r.Definition.Category)
            .Select(g =>
            {
                var items = g.Where(IsAssessed).ToList();
                return new CategoryPosture(
                    g.Key,
                    items.Count == 0 ? null : Index(items.Select(r => ((double)Weight(r.Definition), r.Outcome))),
                    items.Count,
                    items.Count(r => r.Outcome == CheckOutcome.Fail),
                    items.Count(r => r.Outcome == CheckOutcome.Warning));
            })
            .OrderBy(c => c.Index is null)   // not assessed: last, not "weakest"
            .ThenBy(c => c.Index)
            .ThenBy(c => c.Category, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // an accepted risk was assessed (it is covered) but is not part of the index: the organisation has decided to live with it
        var covered = assessed.Count + results.Count(r => r.Outcome == CheckOutcome.Accepted);
        var coverage = results.Count == 0 ? 0 : (int)Math.Round(100.0 * covered / results.Count, MidpointRounding.AwayFromZero);
        return new PostureScore(
            index,
            raw,
            assessed.Count == 0 || coverage < MinimumCoverageForGrade ? "N/A" : Grade(index),
            criticalFailures,
            ceiling,
            coverage,
            categories);
    }

    /// <summary>
    /// Weight of a check: CVSS base score, or a default derived from the severity.
    /// </summary>
    public static decimal Weight(CheckDefinition definition) =>
        definition.CvssScore > 0
            ? definition.CvssScore
            : definition.Severity switch
            {
                CheckSeverity.Critical => 9.0m,
                CheckSeverity.High => 7.5m,
                CheckSeverity.Medium => 5.0m,
                _ => 2.5m
            };

    public static string Grade(int index) => index switch
    {
        >= 90 => "A",
        >= 80 => "B",
        >= 70 => "C",
        >= 50 => "D",
        _ => "F"
    };

    private static bool IsAssessed(CheckResult result) =>
        result.Outcome is CheckOutcome.Pass or CheckOutcome.Warning or CheckOutcome.Fail;

    private static int Index(IEnumerable<(double Weight, CheckOutcome Outcome)> assessed)
    {
        double total = 0;
        double earned = 0;
        foreach (var (weight, outcome) in assessed)
        {
            total += weight;
            earned += weight * outcome switch
            {
                CheckOutcome.Pass => 1.0,
                CheckOutcome.Warning => WarningCredit,
                _ => 0.0
            };
        }

        return total <= 0 ? 0 : (int)Math.Round(100.0 * earned / total, MidpointRounding.AwayFromZero);
    }
}
