using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0303 – Backup Operators can read every file on a domain controller, including NTDS.dit and the registry hives,
/// through the backup privilege.
/// </summary>
public sealed class BackupOperatorsMembershipCheck : IHealthCheck
{
    /// <summary>More members than this cannot be a tightly controlled backup function.</summary>
    private const int MaxExpectedMembers = 3;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0303",
        Title: "Backup Operators Membership Not Minimized",
        Category: "Privileged Access",
        Description: "Detects members of Backup Operators; human accounts and large memberships are reported as failures.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var group = (await adapter.GetPrivilegedGroupsAsync(cancellationToken)).Find("Backup Operators");
        var result = new CheckResult(Definition)
        {
            Remediation = "Restrict Backup Operators to the dedicated backup service identities, protect their credentials like Tier 0 secrets, prefer agent-based backup software that does not need the group, secure and monitor access to backup repositories and VSS snapshots.",
            TechnicalBackground = "The backup privilege bypasses file ACLs. A member can copy NTDS.dit and the SYSTEM hive from a domain controller and extract every credential offline, which makes the group equivalent to Domain Admins.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory"
        };

        if (group is null)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Backup Operators could not be read.";
            return result;
        }

        if (group.EffectiveUsers.Count == 0 && group.DirectMembers.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Backup Operators is empty.";
            return result;
        }

        var details = group.EffectiveUsers
            .Select(u => $"{u.SamAccountName} ({(u.IsServiceAccount ? "service account" : "user account")})")
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToList();
        details.AddRange(CheckHelpers.OtherMembers(group).Select(m => $"{m} (computer or other principal)"));
        result.AddDetails(details);

        var humans = group.EffectiveUsers.Count(u => !u.IsServiceAccount);
        var fail = humans > 0 || group.EffectiveUsers.Count > MaxExpectedMembers;
        result.Outcome = fail ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = fail ? CheckHelpers.CvssRisk(Definition, 91) : 60;
        result.Summary = $"Members of Backup Operators: {group.EffectiveUsers.Count}; interactive user accounts among them: {humans}.";
        return result;
    }
}
