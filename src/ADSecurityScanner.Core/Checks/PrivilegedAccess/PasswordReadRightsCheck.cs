using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0808 – who can retrieve the passwords that Active Directory keeps for others: the local administrator password of LAPS (an
/// access control entry that grants read of ms-Mcs-AdmPwd or msLAPS-Password) and the password of a group managed service account that sits
/// in a privileged group (msDS-GroupMSAMembership names the principals that may compute it).
/// </summary>
public sealed class PasswordReadRightsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0808",
        Title: "LAPS and gMSA Passwords Readable by Unexpected Principals",
        Category: "Privileged Access",
        Description: "Finds access control entries that grant reading the LAPS password attributes to principals outside Tier 0, and privileged group managed service accounts whose password can be retrieved by broad or delegated groups.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.1m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "LAPS stores the local administrator password of every computer in a confidential attribute; whoever may read it is local administrator on that computer. A group managed service account has no password anybody knows, but every principal listed in msDS-GroupMSAMembership can have a domain controller compute it. When the account is a member of a privileged group, each host and each person that may retrieve the password is therefore as powerful as that group. Delegating the LAPS read right to a help desk is normal; delegating it to a broad group, to the root of the domain, or letting any server group read a Domain Admins gMSA moves Tier 0 control into Tier 1 or Tier 2.",
        MitigationGuidance = "1. Grant the LAPS read right per OU to a small, named group of administrators who work at the tier of that OU (Set-LapsADReadPasswordPermission or Set-AdmPwdReadPasswordPermission), never to Authenticated Users, Domain Users or Domain Computers.\n2. Remove the entries that are set on the domain root or on a Tier 0 OU.\n3. Keep gMSAs out of privileged groups; where one must be in, limit msDS-GroupMSAMembership to the Tier 0 hosts that run the service (Set-ADServiceAccount -PrincipalsAllowedToRetrieveManagedPassword).\n4. Re-run the check after every change of the delegation.",
        ValidationSteps = "For LAPS: (Get-Acl \"AD:<OU DN>\").Access | Where-Object { $_.ObjectType -eq '<schemaIDGUID of ms-Mcs-AdmPwd or msLAPS-Password>' }. For gMSAs: Get-ADServiceAccount <name> -Properties PrincipalsAllowedToRetrieveManagedPassword, MemberOf.",
        TierImpact = "Tier 0 / Tier 1",
        MitreAttackTechniques = new[] { "T1555", "T1078.002" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/windows-server/identity/laps/laps-concepts-overview", "https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var managed = await adapter.GetManagedServiceAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Limit the LAPS read right to named administrators of the same tier, remove it from the domain root and from broad groups, and restrict the password readers of every privileged gMSA to the Tier 0 hosts that run it.",
            TechnicalBackground = "The LAPS attributes are confidential: reading them needs the extended right CONTROL_ACCESS together with read access to the attribute. Delegations therefore appear as entries whose object type is the schema GUID of the attribute (or as all extended rights). The readers of a gMSA password are the access control list of msDS-GroupMSAMembership.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/laps/laps-concepts-overview"
        };

        var lapsGuids = domain.HasData
            ? SchemaObjects.LapsAttributes.Where(domain.SchemaGuids.ContainsKey).ToDictionary(n => domain.SchemaGuids[n], n => n)
            : new Dictionary<Guid, string>();
        var lapsAssessed = lapsGuids.Count > 0 && acls.Count > 0;
        var gmsaAssessed = managed.HasData;
        if (!lapsAssessed && !gmsaAssessed)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData && lapsGuids.Count == 0
                ? "The LAPS schema extension is not installed and the managed service accounts could not be read, so there is nothing to assess."
                : "Neither the directory ACLs nor the managed service accounts could be read.";
            return result;
        }

        var known = AclAnalysis.KnownDomains(domain);
        var failures = new List<string>();
        var warnings = new List<string>();

        if (lapsAssessed)
        {
            foreach (var acl in acls.OrderBy(a => a.DistinguishedName, StringComparer.OrdinalIgnoreCase))
            {
                // an inherited entry is reported where it is set, not on every OU below
                foreach (var entry in acl.Entries.Where(e => e.IsAllow && !e.IsInherited))
                {
                    var classification = AclAnalysis.Classify(entry.PrincipalSid, acl.Kind, known);
                    if (classification == PrincipalClass.Expected)
                    {
                        continue;
                    }

                    string? how = null;
                    if (entry.ObjectType is { } objectType && lapsGuids.TryGetValue(objectType, out var attribute)
                        && (AclAnalysis.HasFullControl(entry.Rights) || entry.Rights.HasFlag(DirectoryAccessRights.ReadProperty) || entry.Rights.HasFlag(DirectoryAccessRights.ExtendedRight)))
                    {
                        how = $"can read the local administrator password ({attribute})";
                    }
                    else if (entry.ObjectType is null && entry.Rights.HasFlag(DirectoryAccessRights.ExtendedRight) && !AclAnalysis.HasFullControl(entry.Rights))
                    {
                        how = "holds all extended rights, which include reading the LAPS passwords";
                    }

                    if (how is null)
                    {
                        continue;
                    }

                    var name = string.IsNullOrWhiteSpace(entry.Principal) ? entry.PrincipalSid : entry.Principal;
                    var line = $"{CheckHelpers.ShortDn(acl.DistinguishedName)}: {name}{(classification == PrincipalClass.Broad ? " (broad group)" : string.Empty)} {how}{AclAnalysis.DescribeScope(entry)}";
                    (classification == PrincipalClass.Broad || acl.Kind == DirectoryAclKind.DomainRoot ? failures : warnings).Add(line);
                }
            }
        }

        var notAssessed = new List<string>();
        if (gmsaAssessed)
        {
            foreach (var account in managed.Accounts.Where(a => a.Kind == ManagedServiceAccountKind.Group && a.PrivilegedGroups.Count > 0).OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase))
            {
                if (!account.PasswordReadersCollected)
                {
                    notAssessed.Add($"{account.Name}: the principals that may retrieve the password could not be read");
                    continue;
                }

                var readers = account.PasswordReaders
                    .Select(r => (r.Name, Class: AclAnalysis.Classify(r.Sid, null, known)))
                    .Where(r => r.Class != PrincipalClass.Expected)
                    .ToList();
                if (readers.Count == 0)
                {
                    continue;
                }

                var line = $"{account.Name}: member of {string.Join(", ", account.PrivilegedGroups)}; its password can be retrieved by {string.Join(", ", readers.Select(r => r.Class == PrincipalClass.Broad ? $"{r.Name} (broad group)" : r.Name))}";
                (readers.Any(r => r.Class == PrincipalClass.Broad) ? failures : warnings).Add(line);
            }
        }

        var skipped = new List<string>(notAssessed);
        if (!lapsAssessed)
        {
            skipped.Add(domain.HasData && lapsGuids.Count == 0 ? "the LAPS schema extension is not installed, so no LAPS read rights were looked for" : "the directory ACLs could not be read");
        }

        if (!gmsaAssessed)
        {
            skipped.Add("the managed service accounts could not be read");
        }

        var passSummary = "No unexpected principal can read the LAPS passwords or retrieve the password of a privileged managed service account."
                          + (skipped.Count > 0 ? $" Not assessed: {string.Join("; ", skipped)}." : string.Empty);
        result.Conclude(failures, warnings, passSummary, (f, w) => $"Rights to read LAPS or gMSA passwords: {f} critical, {w} to review.", warningRisk: 55);
        if (result.Outcome != CheckOutcome.Pass)
        {
            foreach (var note in skipped)
            {
                result.AddFindingDetail($"Not assessed: {note}");
            }
        }

        return result;
    }
}
