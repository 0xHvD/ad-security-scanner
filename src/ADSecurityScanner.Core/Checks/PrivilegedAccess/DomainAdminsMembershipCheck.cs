using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0301 - audit Domain Admins membership.
/// </summary>
public sealed class DomainAdminsMembershipCheck : IHealthCheck
{
    private const string DomainAdminsGroup = "Domain Admins";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0301",
        Title: "Domain Admins Membership",
        Category: "Privileged Access",
        Description: "Identifies non-service accounts with Domain Admin rights.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Limit Domain Admin membership to designated break-glass accounts. Delegate tasks using groups with least privilege.",
            TechnicalBackground = "Broad Domain Admin membership undermines tiered administration models and increases ransomware blast radius.",
            BestPracticeReference = "https://aka.ms/aadjp-tiering"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No account data returned by the adapter.";
            return result;
        }

        var privilegedAccounts = users
            .Where(user => user.GroupMembership.Any(group => string.Equals(CheckHelpers.GroupName(group), DomainAdminsGroup, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        if (privilegedAccounts.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "Domain Admins group has no direct user members.";
            return result;
        }

        foreach (var account in privilegedAccounts)
        {
            var descriptor = account.IsServiceAccount ? "service account" : "user account";
            result.AddFindingDetail($"{account.SamAccountName} ({descriptor})");
        }

        var hasNonServiceAccounts = privilegedAccounts.Any(account => !account.IsServiceAccount);

        result.Outcome = hasNonServiceAccounts ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = hasNonServiceAccounts ? 95 : 60;
        var userCount = privilegedAccounts.Count(account => !account.IsServiceAccount);
        result.Summary = (hasNonServiceAccounts, hasNonServiceAccounts ? userCount : privilegedAccounts.Count) switch
        {
            (true, 1) => "The group Domain Admins contains 1 user account (target: only the break-glass administrators and the Tier 0 group).",
            (true, var n) => $"The group Domain Admins contains {n} user accounts (target: only the break-glass administrators and the Tier 0 group).",
            (false, 1) => "The group Domain Admins contains 1 service account (target: only the break-glass administrators and the Tier 0 group).",
            (false, var n) => $"The group Domain Admins contains {n} service accounts (target: only the break-glass administrators and the Tier 0 group)."
        };

        return result;
    }
}
