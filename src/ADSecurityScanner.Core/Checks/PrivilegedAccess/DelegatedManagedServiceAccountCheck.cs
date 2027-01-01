using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0809 – BadSuccessor. Windows Server 2025 introduces delegated managed service accounts (dMSA) that take over a legacy account: the
/// domain controller gives the dMSA the permissions of the account named in msDS-ManagedAccountPrecededByLink. Whoever may create a dMSA in
/// any OU can name any account, a Domain Admin included, as its predecessor and receive that account's keys, without touching the account.
/// </summary>
public sealed class DelegatedManagedServiceAccountCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0809",
        Title: "Delegated Managed Service Accounts Allow Taking Over Any Account (BadSuccessor)",
        Category: "Privileged Access",
        Description: "On a forest with the Windows Server 2025 schema, finds principals outside Tier 0 that may create delegated managed service accounts in an OU or at the domain root, and delegated accounts that already name a privileged account as predecessor.",
        Severity: CheckSeverity.Critical)
    {
        CvssScore = 8.8m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "The delegated managed service account was built to migrate a service account to a managed one: the new account inherits the permissions of the old one when msDS-ManagedAccountPrecededByLink and msDS-DelegatedMSAState are set. The domain controller does not check who set the link. An attacker with the right to create child objects of this class in any OU (often granted as 'create all child objects' to an OU administrator) creates a dMSA, points its predecessor link at a Domain Admin and requests a Kerberos ticket as the dMSA, which carries the privileges and keys of the Domain Admin. The attack needs at least one Windows Server 2025 domain controller; the schema extension alone makes the class available.",
        MitigationGuidance = "1. Remove the right to create msDS-DelegatedManagedServiceAccount objects (or 'all child objects') from every principal outside Tier 0, on the domain root and on all OUs.\n2. Delegate creation of computer, user and group objects by object type instead of 'all child objects'.\n3. Review the existing dMSAs and clear any predecessor link that was not set during a planned migration.\n4. Apply the Microsoft update for the Windows Server 2025 domain controllers that addresses the issue.\n5. Audit changes of msDS-ManagedAccountPrecededByLink and msDS-DelegatedMSAState.",
        ValidationSteps = "Get-ADServiceAccount -Filter 'objectClass -eq \"msDS-DelegatedManagedServiceAccount\"' -Properties msDS-ManagedAccountPrecededByLink, msDS-DelegatedMSAState. For the right to create: (Get-Acl \"AD:<OU DN>\").Access | Where-Object { $_.ActiveDirectoryRights -match 'CreateChild' }.",
        TierImpact = "Tier 0",
        MitreAttackTechniques = new[] { "T1098", "T1078.002" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/delegated-managed-service-accounts-overview" }
    };

    private static readonly DirectoryAclKind[] ContainerKinds =
        { DirectoryAclKind.DomainRoot, DirectoryAclKind.OrganizationalUnit, DirectoryAclKind.DomainControllersOu };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the create-child right for delegated managed service accounts (and 'all child objects') from principals outside Tier 0 and clear predecessor links that were not set by a planned migration.",
            TechnicalBackground = "The class msDS-DelegatedManagedServiceAccount exists only in the Windows Server 2025 schema. An access control entry that allows creating child objects either names the schema GUID of the class or leaves the object type empty (all classes). Either form lets the holder create a dMSA below the container.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/delegated-managed-service-accounts-overview"
        };

        if (!domain.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Domain information could not be collected.";
            return result;
        }

        if (!domain.SchemaGuids.TryGetValue(SchemaObjects.DelegatedManagedServiceAccount, out var classGuid))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Assessment = CheckAssessment.NotPresent;
            result.Summary = "The schema has no delegated managed service account class (no Windows Server 2025 schema), so the technique cannot be used.";
            return result;
        }

        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var managed = await adapter.GetManagedServiceAccountsAsync(cancellationToken);
        var known = AclAnalysis.KnownDomains(domain);
        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var acl in acls.Where(a => ContainerKinds.Contains(a.Kind)).OrderBy(a => a.DistinguishedName, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var entry in acl.Entries.Where(e => e.IsAllow && !e.IsInherited))
            {
                var classification = AclAnalysis.Classify(entry.PrincipalSid, acl.Kind, known);
                var canCreate = AclAnalysis.HasFullControl(entry.Rights)
                                || (entry.Rights.HasFlag(DirectoryAccessRights.CreateChild) && (entry.ObjectType is null || entry.ObjectType == classGuid));
                if (classification == PrincipalClass.Expected || !canCreate)
                {
                    continue;
                }

                var name = string.IsNullOrWhiteSpace(entry.Principal) ? entry.PrincipalSid : entry.Principal;
                failures.Add($"{CheckHelpers.ShortDn(acl.DistinguishedName)}: {name}{(classification == PrincipalClass.Broad ? " (broad group)" : string.Empty)} can create delegated managed service accounts{(entry.ObjectType is null ? " (as part of creating child objects of any class)" : string.Empty)}{AclAnalysis.DescribeScope(entry)}");
            }
        }

        if (managed.HasData)
        {
            foreach (var account in managed.Accounts.Where(a => a.Kind == ManagedServiceAccountKind.Delegated).OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase))
            {
                if (account.PredecessorPrivilegedGroups.Count > 0)
                {
                    failures.Add($"{account.Name}: names a privileged account as predecessor ({string.Join(", ", account.PredecessorPrivilegedGroups)}) and receives its permissions; confirm that this migration was planned");
                }
                else if (account.PrecededByDn is not null)
                {
                    warnings.Add($"{account.Name}: takes over {CheckHelpers.GroupName(account.PrecededByDn)}");
                }
            }
        }

        result.Conclude(failures, warnings,
            "Nobody outside Tier 0 can create delegated managed service accounts, and no existing one takes over a privileged account."
            + (managed.HasData ? string.Empty : " Not assessed: the existing delegated managed service accounts could not be read."),
            (f, w) => $"Ways to take over an account through delegated managed service accounts: {f}; migrations to review: {w}.", warningRisk: 40);
        if (!managed.HasData && result.Outcome != CheckOutcome.Pass)
        {
            result.AddFindingDetail("Not assessed: the existing delegated managed service accounts could not be read");
        }

        return result;
    }
}
