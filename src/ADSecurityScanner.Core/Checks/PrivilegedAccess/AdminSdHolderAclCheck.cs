using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0803 – the ACL of CN=AdminSDHolder. SDProp copies it onto every protected account and group every hour, so a
/// principal that can edit it gains control over all of them.
/// </summary>
public sealed class AdminSdHolderAclCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0803",
        Title: "AdminSDHolder ACL Grants Control to Unexpected Principals",
        Category: "Privileged Access",
        Description: "Detects non-Tier-0 principals with write, ownership or permission-change rights on the AdminSDHolder object.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var known = AclAnalysis.KnownDomains(await adapter.GetDomainInfoAsync(cancellationToken));
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the unexpected entries and owner from AdminSDHolder (dsacls \"CN=AdminSDHolder,CN=System,<domain>\" /R <principal>), then run SDProp (RunProtectAdminGroupsTask) so that the protected objects are reset, and investigate how the entry was added.",
            TechnicalBackground = "The SDProp process stamps the AdminSDHolder ACL on all objects with adminCount=1 about every 60 minutes. An attacker who adds a principal to that ACL gets a persistent, self-healing backdoor on Domain Admins and every other protected account.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/adminsdholder-protected-groups-and-security-descriptor"
        };

        var acl = acls.FirstOrDefault(a => a.Kind == DirectoryAclKind.AdminSdHolder);
        if (acl is null)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The ACL of AdminSDHolder could not be read.";
            return result;
        }

        var findings = AclAnalysis.FindExcessiveControl(acl, knownDomains: known).ToList();
        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Only Tier 0 principals can modify AdminSDHolder.";
            return result;
        }

        result.AddDetails(findings.Select(AclAnalysis.Format).ToList());
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 99);
        result.Summary = findings.Count == 1 ? "1 unexpected control entry on AdminSDHolder." : $"{findings.Count} unexpected control entries on AdminSDHolder.";
        return result;
    }
}
