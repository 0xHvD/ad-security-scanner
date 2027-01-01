using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0804 – delegated rights on organizational units that allow privilege escalation: control over OUs that contain protected
/// (Tier 0) objects, and write access for broad groups anywhere.
/// </summary>
public sealed class OuDelegationCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0804",
        Title: "Excessive Rights Delegated on Organizational Units",
        Category: "Privileged Access",
        Description: "Detects full-control, ownership and permission-change delegations on OUs and write access of broad groups.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var acls = (await adapter.GetDirectoryAclsAsync(cancellationToken))
            .Where(a => a.Kind is DirectoryAclKind.OrganizationalUnit)
            .ToList();
        var known = AclAnalysis.KnownDomains(await adapter.GetDomainInfoAsync(cancellationToken));
        var result = new CheckResult(Definition)
        {
            Remediation = "Replace full-control delegations by task-specific rights (for example reset password or create computer objects), never delegate to Domain Users or Authenticated Users, and keep Tier 0 objects out of delegated OUs. Review every WriteDacl/WriteOwner delegation.",
            TechnicalBackground = "Control over an OU is inherited by every object below it. When such an OU holds an administrator, a privileged group or a server that manages Tier 0, the delegate can take over that object (reset its password, change its groups or ACL) and climb to Domain Admin.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/delegating-administration-of-account-ous-and-resource-ous"
        };

        if (acls.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No organizational unit ACLs could be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var ou in acls.OrderBy(a => a.DistinguishedName, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var finding in AclAnalysis.FindExcessiveControl(ou, knownDomains: known).Where(f => !f.Inherited))
            {
                var line = AclAnalysis.Format(finding);
                if (finding.Class == PrincipalClass.Broad)
                {
                    failures.Add(line);
                }
                else if (ou.ContainsProtectedObjects)
                {
                    failures.Add($"{line} (OU contains protected Tier 0 objects)");
                }
                else if (!finding.Reason.StartsWith("create or delete", StringComparison.Ordinal))
                {
                    warnings.Add(line);
                }
            }
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"No excessive delegations on the {acls.Count} inspected organizational units.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 99) : 60;
        result.Summary = $"OU delegations: {failures.Count} critical, {warnings.Count} to review.";
        return result;
    }
}
