using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0318 – drift between protected group membership and the adminCount marker that SDProp maintains. An account with adminCount=1
/// that is no longer a member of a protected group keeps the locked-down ACL (inheritance stays off) and often leftover privilege;
/// a member of a protected group without adminCount has not been processed by SDProp, which points at a disrupted SDProp or a very
/// recent change. krbtgt is protected by design and is not reported.
/// </summary>
public sealed class AdminSdHolderDriftCheck : IHealthCheck
{
    private static readonly string[] ProtectedGroups =
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
        "Account Operators", "Server Operators", "Print Operators", "Backup Operators"
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0318",
        Title: "AdminSDHolder Drift",
        Category: "Privileged Access",
        Description: "Compares the adminCount marker with the effective membership of the protected groups: accounts that kept adminCount=1 after leaving a protected group and members that SDProp has not processed.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var groups = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "For every orphaned account clear adminCount, re-enable ACL inheritance on the object and check whether it still holds rights that came with the old group membership. If members of protected groups lack adminCount, check that SDProp runs on the PDC emulator (it runs hourly) and that the AdminSDHolder ACL is intact.",
            TechnicalBackground = "SDProp stamps the AdminSDHolder ACL on every member of the protected groups every hour and sets adminCount=1; it never removes the marker when a member leaves. The collection covers the privileged groups of the assessment, nested membership included; members of protected groups that are not collected (for example Replicator) would appear as orphans, so verify an orphan before acting on it.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/adminsdholder-protected-groups-and-security-descriptor"
        };

        if (groups.Count == 0 || users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group membership or user accounts could not be collected.";
            return result;
        }

        // only the groups that SDProp protects: DnsAdmins, Group Policy Creator Owners or Key Admins members have no adminCount
        var members = groups
            .Where(g => ProtectedGroups.Contains(g.Name, StringComparer.OrdinalIgnoreCase))
            .SelectMany(g => g.EffectiveUsers.Select(u => (Group: g.Name, User: u.SamAccountName)))
            .ToList();
        var memberNames = members.Select(m => m.User).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var groupsOf = members.GroupBy(m => m.User, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => string.Join(", ", g.Select(m => m.Group).Distinct()), StringComparer.OrdinalIgnoreCase);

        var orphans = users
            .Where(u => u.IsAdminCount && !IsKrbtgt(u.SamAccountName) && !memberNames.Contains(u.SamAccountName))
            .OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .Select(u => $"{u.SamAccountName}: adminCount=1 but not a member of any collected protected group{(u.Enabled ? string.Empty : " (disabled)")}; SDProp no longer maintains the object, its ACL inheritance stays disabled")
            .ToList();

        var unprocessed = users
            .Where(u => !u.IsAdminCount && memberNames.Contains(u.SamAccountName))
            .OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .Select(u => $"{u.SamAccountName}: member of {groupsOf[u.SamAccountName]} but adminCount is not set; SDProp has not processed the account")
            .ToList();

        var findings = orphans.Concat(unprocessed).ToList();
        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "The adminCount marker matches the membership of the protected groups.";
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 55;
        result.Summary = $"Accounts that kept adminCount after leaving the protected groups: {orphans.Count}; protected members not processed by SDProp: {unprocessed.Count}.";
        return result;
    }

    private static bool IsKrbtgt(string name) =>
        name.Equals("krbtgt", StringComparison.OrdinalIgnoreCase) || name.StartsWith("krbtgt_", StringComparison.OrdinalIgnoreCase);
}
