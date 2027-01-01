using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0304 – DnsAdmins members can make the DNS service on a domain controller load an arbitrary DLL, which is code
/// execution as SYSTEM on a Tier 0 host.
/// </summary>
public sealed class DnsAdminsMembershipCheck : IHealthCheck
{
    private const int MaxExpectedMembers = 3;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0304",
        Title: "DnsAdmins Membership Not Tightly Controlled",
        Category: "Privileged Access",
        Description: "Detects members of DnsAdmins; nested groups and large memberships are reported as failures.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var group = (await adapter.GetPrivilegedGroupsAsync(cancellationToken)).Find("DnsAdmins");
        var result = new CheckResult(Definition)
        {
            Remediation = "Treat DnsAdmins as a Tier 0 group: keep it empty or limited to named Tier 0 DNS administrators, remove nested groups, and monitor the ServerLevelPluginDll setting and membership changes.",
            TechnicalBackground = "Members may set the ServerLevelPluginDll registry value of the DNS server. The service then loads the DLL on the next start with SYSTEM rights, and DNS usually runs on domain controllers.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory"
        };

        if (group is null)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The DnsAdmins group does not exist or could not be read (DNS Server role not installed).";
            return result;
        }

        if (group.EffectiveUsers.Count == 0 && group.DirectMembers.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "DnsAdmins is empty.";
            return result;
        }

        var details = new List<string>();
        details.AddRange(group.NestedGroups.Select(n => $"Nested group: {n}"));
        details.AddRange(group.EffectiveUsers.Select(u => $"{u.SamAccountName} ({(u.IsServiceAccount ? "service account" : "user account")})"));
        details.AddRange(CheckHelpers.OtherMembers(group).Select(m => $"{m} (computer or other principal)"));
        result.AddDetails(details.OrderBy(d => d, StringComparer.OrdinalIgnoreCase).ToList());

        var fail = group.NestedGroups.Count > 0 || group.EffectiveUsers.Count > MaxExpectedMembers;
        result.Outcome = fail ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = fail ? CheckHelpers.CvssRisk(Definition, 91) : 60;
        result.Summary = $"Effective members of DnsAdmins: {group.EffectiveUsers.Count}; nested groups: {group.NestedGroups.Count}.";
        return result;
    }
}
