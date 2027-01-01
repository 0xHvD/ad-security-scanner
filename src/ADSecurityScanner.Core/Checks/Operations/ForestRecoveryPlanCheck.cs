using System.Globalization;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Evidence;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-1202 – a documented, exercised forest recovery plan. The directory cannot show a plan, so the check reads the evidence the
/// assessor supplies with <c>--evidence</c> and reports "not applicable" without it.
/// </summary>
public sealed class ForestRecoveryPlanCheck : IHealthCheck
{
    /// <summary>A plan that was not reviewed within this period is considered stale.</summary>
    public static readonly TimeSpan MaximumReviewAge = TimeSpan.FromDays(365);

    /// <summary>A tabletop exercise counts for this long.</summary>
    public static readonly TimeSpan MaximumTabletopAge = TimeSpan.FromDays(365);

    /// <summary>A technical recovery drill counts for this long.</summary>
    public static readonly TimeSpan MaximumDrillAge = TimeSpan.FromDays(730);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1202",
        Title: "No Documented and Exercised AD Forest Recovery Plan",
        Category: "Operations",
        Description: "Evaluates the evidence for a written forest recovery plan that covers the DC rebuild sequence, credential rotation, GPO/SYSVOL validation and hybrid dependencies, has an owner and was exercised.",
        Severity: CheckSeverity.Medium);

    public Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Write an AD forest recovery runbook (clean-room rebuild, authoritative restore, krbtgt and credential rotation, GPO/SYSVOL and AdminSDHolder re-baselining, hybrid components), assign an owner for Tier 0 recovery and exercise the plan with a tabletop and a technical drill at regular intervals.",
            TechnicalBackground = "A recovery plan is a process, not a directory setting. The finding rests on the evidence file passed to the scan; the plan itself is not read or judged, only whether it exists, is current, is exercised and covers the listed topics.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery-guide"
        };

        if (string.IsNullOrWhiteSpace(context.EvidencePath))
        {
            return Task.FromResult(NotAssessed(result, "No evidence of the forest recovery plan was provided."));
        }

        var plan = EvidenceFile.Load(context.EvidencePath).ForestRecovery;
        if (plan is null)
        {
            return Task.FromResult(NotAssessed(result, "The evidence file has no forestRecovery section."));
        }

        var today = DateOnly.FromDateTime(context.StartedAt.UtcDateTime);
        if (!plan.PlanDocumented)
        {
            result.AddFindingDetail("No written forest recovery plan exists: backups alone do not tell the team how to rebuild and secure the forest.");
            result.Outcome = CheckOutcome.Fail;
            result.RiskScore = CheckHelpers.CvssRisk(Definition, 50);
            result.Summary = "There is no documented forest recovery plan.";
            return Task.FromResult(result);
        }

        var issues = new List<string>();
        if (plan.PlanReviewedOn is not { } reviewed)
        {
            issues.Add("The plan has no review date; it cannot be shown to be current.");
        }
        else if (Age(reviewed, today) > MaximumReviewAge)
        {
            issues.Add($"The plan was last reviewed on {Iso(reviewed)}, more than {MaximumReviewAge.TotalDays:0} days ago.");
        }

        var tabletopCurrent = plan.LastTabletopExercise is { } tabletop && Age(tabletop, today) <= MaximumTabletopAge;
        var drillCurrent = plan.LastTechnicalDrill is { } drill && Age(drill, today) <= MaximumDrillAge;
        if (plan.LastTabletopExercise is null && plan.LastTechnicalDrill is null)
        {
            issues.Add("The plan has never been exercised (no tabletop exercise and no technical drill).");
        }
        else if (!tabletopCurrent && !drillCurrent)
        {
            issues.Add($"The plan was not exercised recently (last tabletop {Describe(plan.LastTabletopExercise)}, last technical drill {Describe(plan.LastTechnicalDrill)}); expected a tabletop within {MaximumTabletopAge.TotalDays:0} days or a drill within {MaximumDrillAge.TotalDays:0} days.");
        }

        if (plan.LastTechnicalDrill is null)
        {
            issues.Add("No technical recovery drill is on record; a tabletop exercise does not show that the restore works.");
        }

        if (!plan.CoversDcRebuildSequence)
        {
            issues.Add("The plan does not cover the rebuild sequence of the domain controllers.");
        }

        if (!plan.CoversCredentialRotation)
        {
            issues.Add("The plan does not sequence the krbtgt reset and the rotation of other credentials.");
        }

        if (!plan.CoversGpoSysvolIntegrity)
        {
            issues.Add("The plan does not validate GPO and SYSVOL integrity after recovery.");
        }

        if (plan.CoversHybridDependencies == false)
        {
            issues.Add("The plan does not cover the hybrid dependencies (Entra ID Connect, AD FS).");
        }

        if (!plan.OwnerAssigned)
        {
            issues.Add("No accountable owner for Tier 0 recovery is assigned.");
        }

        if (issues.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "A current forest recovery plan with an owner exists, covers the required topics and was exercised.";
            return Task.FromResult(result);
        }

        result.AddDetails(issues);
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 40;
        result.Summary = issues.Count == 1 ? "The forest recovery plan has 1 gap." : $"The forest recovery plan has {issues.Count} gaps.";
        return Task.FromResult(result);
    }

    private static CheckResult NotAssessed(CheckResult result, string reason)
    {
        result.Outcome = CheckOutcome.NotApplicable;
        result.Summary = $"{reason} As a process finding it cannot be assessed from the directory.";
        return result;
    }

    private static TimeSpan Age(DateOnly date, DateOnly today) => TimeSpan.FromDays(Math.Max(0, today.DayNumber - date.DayNumber));

    private static string Describe(DateOnly? date) => date is { } value ? Iso(value) : "never";

    private static string Iso(DateOnly date) => date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
}
