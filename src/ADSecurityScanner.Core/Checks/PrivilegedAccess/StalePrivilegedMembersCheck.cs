using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0306 – disabled or abandoned accounts that still belong to privileged groups.
/// </summary>
public sealed class StalePrivilegedMembersCheck : IHealthCheck
{
    private const int WarnAfterInactiveDays = 90;
    private const int FailAfterInactiveDays = 180;

    private const int NewAccountGraceDays = 30;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0306",
        Title: "Stale or Disabled Accounts in Privileged Groups",
        Category: "Privileged Access",
        Description: "Detects disabled accounts and accounts without a recent logon among the effective members of privileged groups.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var groups = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove disabled and abandoned accounts from privileged groups, run a recurring access review, and disable privileged accounts that were not used for 90 days.",
            TechnicalBackground = "Forgotten privileged accounts are rarely monitored and often keep old passwords. If one of them is re-enabled or its credentials are guessed, the attacker obtains Tier 0 access that nobody expects.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
        };

        if (groups.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No privileged group data was returned by the adapter.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var failures = new List<string>();
        var warnings = new List<string>();
        var disabled = 0;
        var inactive = 0;
        foreach (var group in groups.Where(g => !g.IsInformational).OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var member in group.EffectiveUsers.OrderBy(m => m.SamAccountName, StringComparer.OrdinalIgnoreCase))
            {
                if (member.LastLogon is null && member.WhenCreated is { } created && (now - created).TotalDays <= NewAccountGraceDays)
                {
                    continue;   // created recently: it has not had the chance to log on
                }

                var inactiveDays = member.LastLogon is null ? int.MaxValue : (int)(now - member.LastLogon.Value).TotalDays;
                var inactivity = member.LastLogon is null ? "never logged on" : $"last logon {inactiveDays} days ago";
                if (!member.Enabled)
                {
                    disabled++;
                    failures.Add($"{group.Name}: {member.SamAccountName} is disabled ({inactivity})");
                }
                else if (inactiveDays > FailAfterInactiveDays)
                {
                    inactive++;
                    failures.Add($"{group.Name}: {member.SamAccountName} is inactive ({inactivity})");
                }
                else if (inactiveDays > WarnAfterInactiveDays)
                {
                    warnings.Add($"{group.Name}: {member.SamAccountName} is rarely used ({inactivity})");
                }
            }
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "All effective members of privileged groups are enabled and recently active.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 87) : 55;
        var affected = disabled + inactive + warnings.Count;
        result.Summary = affected == 1
            ? $"1 privileged membership is affected ({disabled} disabled, {inactive} inactive, {warnings.Count} rarely used)."
            : $"{affected} privileged memberships are affected ({disabled} disabled, {inactive} inactive, {warnings.Count} rarely used).";
        return result;
    }
}
