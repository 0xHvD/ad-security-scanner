using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0801 – principals other than domain controllers that may replicate directory data (DCSync). Holding both
/// "Replicating Directory Changes" and "Replicating Directory Changes All" on the domain root is enough to pull every
/// password hash from a domain controller.
/// </summary>
public sealed class ReplicationRightsCheck : IHealthCheck
{
    /// <summary>Prefix match on the account name without its domain: "LAB\\SQL_AAD_ADMIN" is not a synchronisation account.</summary>
    internal static bool IsSynchronisationAccount(string principal)
    {
        var name = principal[(principal.LastIndexOf('\\') + 1)..];
        return EntraConnectAccountCheck.IsSyncAccount(name) || name.StartsWith("AZUREADSSOACC", StringComparison.OrdinalIgnoreCase);
    }

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0801",
        Title: "Non-DC Principals with Directory Replication Rights (DCSync)",
        Category: "Privileged Access",
        Description: "Detects principals other than domain controllers and Tier 0 administrators that hold the replication extended rights on the domain root.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the replication rights from every principal that is not a domain controller or a documented directory-synchronisation account. For synchronisation accounts such as the Entra Connect connector, keep the account in Tier 0, restrict where it can log on and monitor its use.",
            TechnicalBackground = "The extended rights DS-Replication-Get-Changes and DS-Replication-Get-Changes-All let a principal request password data through the replication protocol. An attacker who controls such a principal can extract all credentials, including krbtgt, without touching a domain controller.",
            BestPracticeReference = "https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-get-changes-all"
        };

        var root = acls.FirstOrDefault(a => a.Kind == DirectoryAclKind.DomainRoot);
        if (root is null)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The ACL of the domain root could not be read.";
            return result;
        }

        var known = AclAnalysis.KnownDomains(await adapter.GetDomainInfoAsync(cancellationToken));
        var holders = root.Entries
            .Where(AclAnalysis.GrantsReplication)
            .Where(e => AclAnalysis.Classify(e.PrincipalSid, root.Kind, known) != PrincipalClass.Expected)
            .GroupBy(e => e.PrincipalSid, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var rights = g.ToList();
                var full = rights.Any(r => AclAnalysis.HasFullControl(r.Rights) || (r.ObjectType is null && r.Rights.HasFlag(DirectoryAccessRights.ExtendedRight)));
                var changes = full || rights.Any(r => r.ObjectType == AclAnalysis.ReplicationGetChanges);
                var changesAll = full || rights.Any(r => r.ObjectType == AclAnalysis.ReplicationGetChangesAll);
                var name = string.IsNullOrWhiteSpace(rights[0].Principal) ? g.Key : rights[0].Principal;
                return (Name: name, Sid: g.Key, DcSync: changes && changesAll, Partial: changes ^ changesAll,
                    Sync: IsSynchronisationAccount(name),
                    Broad: AclAnalysis.Classify(g.Key, root.Kind, known) == PrincipalClass.Broad);
            })
            .OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (holders.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Only domain controllers and Tier 0 administrators hold directory replication rights.";
            return result;
        }

        result.AddDetails(holders.Select(h =>
            $"{h.Name}: {(h.DcSync ? "can perform DCSync" : h.Partial ? "holds one of the two replication rights" : "holds only the filtered-set replication right")}"
            + (h.Sync ? " (directory synchronisation account - verify it is required and protected)" : string.Empty)
            + (h.Broad ? " (broad group)" : string.Empty)).ToList());

        var critical = holders.Any(h => (h.DcSync && !h.Sync) || h.Broad);
        result.Outcome = critical ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = critical ? CheckHelpers.CvssRisk(Definition, 91) : 60;
        var dcSync = holders.Count(h => h.DcSync);
        string Short(string name) => name.Split('\\').Last();
        result.Summary = (holders.Count, dcSync) switch
        {
            (1, 1) => $"1 principal besides domain controllers ({Short(holders[0].Name)}) holds replication rights and can perform DCSync.",
            (1, _) => $"1 principal besides domain controllers ({Short(holders[0].Name)}) holds replication rights but cannot perform DCSync.",
            (_, 1) => $"{holders.Count} principals besides domain controllers hold replication rights; 1 of them can perform DCSync.",
            _ => $"{holders.Count} principals besides domain controllers hold replication rights; {dcSync} of them can perform DCSync."
        };
        var syncAccounts = holders.Where(h => EntraObjects.IsEntraConnectAccount(Short(h.Name))).Select(h => Short(h.Name)).ToList();
        if (syncAccounts.Count > 0)
        {
            result.TextValues["entraConnect"] = string.Join(", ", syncAccounts);
        }
        return result;
    }
}
