using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0802 – control over Tier 0 objects (domain root, Domain Controllers OU, privileged groups, Policies container) by principals
/// that do not belong to Tier 0. Replication rights are reported by AD-0801 and AdminSDHolder by AD-0803.
/// </summary>
public sealed class SensitiveObjectAclCheck : IHealthCheck
{
    private static readonly DirectoryAclKind[] Tier0Kinds =
    {
        DirectoryAclKind.DomainRoot,
        DirectoryAclKind.DomainControllersOu,
        DirectoryAclKind.PrivilegedGroup,
        DirectoryAclKind.GroupPolicyContainer
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0802",
        Title: "Sensitive AD Object ACL Exposure",
        Category: "Privileged Access",
        Description: "Detects non-Tier-0 principals with write, full-control, ownership or permission-change rights on the domain root, the Domain Controllers OU, privileged groups and the Policies container.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var acls = (await adapter.GetDirectoryAclsAsync(cancellationToken)).Where(a => Tier0Kinds.Contains(a.Kind)).ToList();
        var known = AclAnalysis.KnownDomains(await adapter.GetDomainInfoAsync(cancellationToken));
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the listed entries and owners (or move the principal into a Tier 0 group), re-run the check, and review the Directory Service Changes audit log (event 5136) for who added them. Document legitimate delegations such as Exchange or provisioning tools and restrict them to the minimum rights and scope.",
            TechnicalBackground = "WriteDacl, WriteOwner, GenericAll and GenericWrite on a Tier 0 object let the holder give themselves any other right, add members to privileged groups, link GPOs to domain controllers or reset passwords. Such an ACL entry is an attack path to Domain Admin even if the principal itself looks harmless.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
        };

        if (acls.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No ACLs of Tier 0 objects could be read.";
            return result;
        }

        var findings = acls
            .SelectMany(a => AclAnalysis.FindExcessiveControl(a, knownDomains: known))
            .OrderBy(f => f.Class == PrincipalClass.Broad ? 0 : 1)
            .ThenBy(f => f.ObjectName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => f.Principal, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"Only Tier 0 principals control the {acls.Count} inspected sensitive objects.";
            return result;
        }

        // the Microsoft Entra Connect account needs most of these rights for its work: its entries are listed after those of other
        // principals and marked as expected; they are restricted, not removed
        static bool IsEntraConnect(AclFinding f) => EntraObjects.IsEntraConnectAccount(f.Principal.Split('\\').Last());
        var others = findings.Where(f => !IsEntraConnect(f)).ToList();
        var entra = findings.Where(IsEntraConnect).ToList();
        result.AddDetails(others.Select(AclAnalysis.Format).Concat(entra.Select(f => AclAnalysis.Format(f) + " (Microsoft Entra Connect account, expected)")).ToList());
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 99);
        var broad = findings.Count(f => f.Class == PrincipalClass.Broad);
        var entraNames = entra.Select(f => f.Principal.Split('\\').Last()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (entraNames.Count > 0)
        {
            result.TextValues["entraConnect"] = string.Join(", ", entraNames);
        }

        var entries = findings.Count == 1 ? "1 entry grants" : $"{findings.Count} entries grant";
        result.Summary = (entra.Count, others.Count) switch
        {
            (0, _) when broad > 0 => $"{entries} control over Tier 0 objects to non-Tier-0 principals, {broad} of them to broad groups.",
            (0, _) => $"{entries} control over Tier 0 objects to non-Tier-0 principals.",
            (_, 0) => $"{entries} control over Tier 0 objects to non-Tier-0 principals; all of them belong to the Microsoft Entra Connect account {string.Join(", ", entraNames)} (expected).",
            _ => $"{entries} control over Tier 0 objects to non-Tier-0 principals; {entra.Count} of them belong to the Microsoft Entra Connect account (expected), {others.Count} to other principals."
        };
        return result;
    }
}
