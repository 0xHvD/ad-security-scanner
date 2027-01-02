using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0806 – the permissions that Exchange gives itself in the directory. The groups Exchange Windows Permissions and Exchange Trusted
/// Subsystem hold WriteDacl and write rights on the domain root (and on AdminSDHolder after a schema or setup change); a member of these
/// groups, in practice any Exchange server or mailbox administrator, can grant itself the replication right and perform a DCSync (PrivExchange).
/// </summary>
public sealed class ExchangePermissionsCheck : IHealthCheck
{
    private static readonly string[] ExchangeGroups =
    {
        "Exchange Windows Permissions", "Exchange Trusted Subsystem", "Exchange Servers", "Exchange Enterprise Servers", "Organization Management"
    };

    private static readonly DirectoryAclKind[] SensitiveKinds =
        { DirectoryAclKind.DomainRoot, DirectoryAclKind.AdminSdHolder, DirectoryAclKind.DomainControllersOu };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0806",
        Title: "Exchange Groups Hold Control Over the Domain Root",
        Category: "Privileged Access",
        Description: "Finds access control entries of the Exchange groups on the domain root, AdminSDHolder and the Domain Controllers OU, and Exchange groups that are members of privileged groups.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.8m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "Exchange setup in the shared permissions model grants the group Exchange Windows Permissions write access to the domain object and the right to change its ACL, and makes Exchange Trusted Subsystem a member of it. Every Exchange server is a member of Exchange Trusted Subsystem and every mailbox administrator can reach it, so Exchange is a path to Domain Admin: change the ACL of the domain root, grant the replication rights, run DCSync. The risk stays after Exchange has been removed when the entries and the group memberships are left behind.",
        MitigationGuidance = "1. Apply Exchange's split permissions or the Active Directory split permissions model so that Exchange no longer holds WriteDacl on the domain root (Exchange cumulative update with the /PrepareAD switch, or Setup /PrepareAD /ActiveDirectorySplitPermissions:true).\n2. Remove the entries of Exchange Windows Permissions from the domain root, AdminSDHolder and the Domain Controllers OU after Exchange has been decommissioned.\n3. Take the Exchange groups out of privileged groups.\n4. Treat Exchange servers as Tier 0 for as long as they hold these rights.",
        ValidationSteps = "(Get-Acl \"AD:DC=corp,DC=local\").Access | Where-Object { $_.IdentityReference -match 'Exchange' } and Get-ADGroupMember 'Exchange Windows Permissions' -Recursive.",
        TierImpact = "Tier 0",
        MitreAttackTechniques = new[] { "T1098", "T1003.006" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions" }
    };

    private static bool IsExchange(string principal) =>
        ExchangeGroups.Any(g => principal.EndsWith(g, StringComparison.OrdinalIgnoreCase));

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var groups = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Switch to split permissions, remove the Exchange entries from the domain root and AdminSDHolder once Exchange is gone, and keep the Exchange groups out of privileged groups.",
            TechnicalBackground = "The entries are found by the name of the principal (the groups are created by Exchange setup and have no fixed SID). An entry on the domain root with WriteDacl, write access to all properties or all extended rights lets its holder give itself any right on the domain, replication included.",
            BestPracticeReference = "https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions"
        };

        if (acls.Count == 0 && groups.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Neither the directory ACLs nor the privileged groups could be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var acl in acls.Where(a => SensitiveKinds.Contains(a.Kind)).OrderBy(a => a.DistinguishedName, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var entry in acl.Entries.Where(e => e.IsAllow && !e.IsInherited && IsExchange(e.Principal)))
            {
                var reason = AclAnalysis.DescribeControl(entry, includeChildManagement: false);
                if (reason is not null)
                {
                    failures.Add($"{CheckHelpers.ShortDn(acl.DistinguishedName)}: {entry.Principal} holds {reason}{AclAnalysis.DescribeScope(entry)}");
                }
            }
        }

        foreach (var group in groups.Where(g => !g.IsInformational).OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var member in group.DirectMembers.Where(IsExchange))
            {
                warnings.Add($"{member} is a member of {group.Name}");
            }
        }

        return result.Conclude(failures, warnings,
            "The Exchange groups hold no control over the domain root, AdminSDHolder or the Domain Controllers OU and are not members of privileged groups.",
            (f, w) => $"Exchange rights on Tier 0 directory objects: {f}; Exchange group memberships in privileged groups: {w}.", warningRisk: 55)
            .NoPassWithout("group membership or ACL data", acls.Count, groups.Count);
    }
}
