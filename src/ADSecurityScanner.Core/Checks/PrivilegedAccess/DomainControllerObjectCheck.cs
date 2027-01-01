using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0805 – who owns and who controls the computer objects of the domain controllers. A non-administrator owner (typically the
/// person who joined the machine) or an explicit delegation can reset the account, set resource-based delegation or change its
/// attributes, which leads to control of the domain controller.
/// </summary>
public sealed class DomainControllerObjectCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0805",
        Title: "Domain Controller Objects Owned or Controlled by Non-Administrators",
        Category: "Privileged Access",
        Description: "Detects domain controller computer objects whose owner is not a Tier 0 principal or that carry explicit control rights for other principals.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.8m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "The owner of an object can always rewrite its permissions, and a principal with write rights on a computer object can reset its password, add its own account to the delegation attributes or set a key credential. For a domain controller object any of these ends in control of the domain controller. An owner other than the administrators usually means that a user or help desk account joined or promoted the machine, and nobody removed the ownership afterwards.",
        MitigationGuidance = "1. Take ownership of the listed objects with a Tier 0 group (for example Domain Admins) and remove the explicit entries of other principals.\n2. Promote domain controllers with a Tier 0 account so that the owner is an administrator group.\n3. Review the permissions of the Domain Controllers OU for inherited delegations (AD-0804)."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var acls = (await adapter.GetDirectoryAclsAsync(cancellationToken)).Where(a => a.Kind == DirectoryAclKind.DomainControllerObject).ToList();
        var known = AclAnalysis.KnownDomains(await adapter.GetDomainInfoAsync(cancellationToken));
        var result = new CheckResult(Definition)
        {
            Remediation = "Make Domain Admins the owner of every domain controller object and remove explicit rights of non-Tier-0 principals.",
            TechnicalBackground = "Only explicit entries and the owner are evaluated; rights inherited from the Domain Controllers OU belong to the OU delegation check. Self rights and read access are ignored.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
        };

        if (acls.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The permissions of the domain controller objects could not be read.";
            return result;
        }

        var findings = acls.OrderBy(a => a.DistinguishedName, StringComparer.OrdinalIgnoreCase)
            .SelectMany(a => AclAnalysis.FindExcessiveControl(a, includeChildManagement: false, knownDomains: known).Where(f => !f.Inherited))
            .Select(AclAnalysis.Format)
            .ToList();

        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = acls.Count == 1
                ? "The only domain controller object is owned and controlled by Tier 0 principals only."
                : $"The {acls.Count} domain controller objects are owned and controlled by Tier 0 principals only.";
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 88);
        result.Summary = $"{findings.Count} owner or control entries give non-administrators control over domain controller objects.";
        return result;
    }
}
