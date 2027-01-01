using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Scoring;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The posture of one risk area (<see cref="PlanAreaDefinition"/>): the index over its checks with the same model and critical gate as the
/// overall index, the number of open findings, the work packages that are left and the finding that hurts most.
/// </summary>
internal sealed record RiskAreaScore(
    PlanAreaDefinition Area,
    int? Index,
    int Assessed,
    int Failed,
    int Warnings,
    int Packages,
    CheckResult? Worst)
{
    public string Grade => Index is { } index ? PostureScoring.Grade(index) : "–";
}

internal static class RiskAreaScores
{
    /// <summary>The areas in their fixed order; an area without any check of the run is left out.</summary>
    public static IReadOnlyList<RiskAreaScore> Compute(IReadOnlyCollection<CheckResult> results, ActionPlan plan)
    {
        var list = new List<RiskAreaScore>();
        foreach (var area in ActionPlan.Areas)
        {
            var inArea = results.Where(r => ActionPlan.AreaOf(r.Definition) == area.Id).ToList();
            if (inArea.Count == 0)
            {
                continue;
            }

            var score = PostureScoring.Score(inArea.Select(r => (PostureScoring.Weight(r.Definition), r.Outcome)));
            var worst = inArea
                .Where(r => r.Outcome is CheckOutcome.Fail or CheckOutcome.Warning)
                .OrderBy(r => r.Outcome == CheckOutcome.Fail ? 0 : 1)
                .ThenByDescending(r => PostureScoring.Weight(r.Definition))
                .ThenByDescending(r => r.DisplayedAffectedCount)
                .ThenBy(r => r.Definition.Id, StringComparer.OrdinalIgnoreCase)
                .FirstOrDefault();
            list.Add(new RiskAreaScore(
                area,
                score.Assessed == 0 ? null : score.Index,
                score.Assessed,
                inArea.Count(r => r.Outcome == CheckOutcome.Fail),
                inArea.Count(r => r.Outcome == CheckOutcome.Warning),
                plan.Packages.Count(p => p.Findings.Any(f => ActionPlan.AreaOf(f.Definition) == area.Id)),
                worst));
        }

        return list;
    }
}
