using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-1105 – password replication policy of read-only domain controllers. An RODC that may cache the credentials of
/// privileged or broad groups turns a compromised branch server into a source of Tier 0 credentials.
/// </summary>
public sealed class RodcPasswordReplicationCheck : IHealthCheck
{
    /// <summary>Denied RODC Password Replication Group: a domain-local group of the domain (S-1-5-21-...-572), not a built-in one.</summary>
    private const int DeniedRodcPasswordReplicationGroupRid = 572;

    /// <summary>Built-in groups: Administrators and the Account, Server, Print and Backup operators.</summary>
    private static readonly HashSet<string> PrivilegedBuiltinSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"
    };

    /// <summary>Domain RIDs of the Administrator account and of Domain, Schema and Enterprise Admins.</summary>
    private static readonly HashSet<int> PrivilegedRids = new() { 500, 512, 518, 519 };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1105",
        Title: "Risky RODC Password Replication Policy (Privileged Credential Caching)",
        Category: "Privileged Access",
        Description: "Checks that read-only domain controllers deny caching of privileged identities, do not allow broad groups and have not cached privileged accounts.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var rodcs = await adapter.GetRodcPoliciesAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Keep Tier 0 groups on the denied list of every RODC (the default Denied RODC Password Replication Group covers them), limit the allowed list to the branch's own users and computers, never allow Domain Users or Authenticated Users, and reset the passwords of privileged accounts that an RODC has cached (and of the RODC account itself after a compromise).",
            TechnicalBackground = "An RODC caches the secrets of every account on its allowed list. A branch server is easier to compromise than a writable domain controller, so any privileged credential cached there is exposed to the same attacker. Accounts listed in msDS-RevealedUsers have already been replicated to the RODC.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/rodc/rodc-guidance"
        };

        if (rodcs.Count == 0 && adapter.CollectionWarnings.Any(w => w.StartsWith(ADSecurityScanner.Core.Adapters.CollectionMessages.RodcsUnreadable, StringComparison.Ordinal)))
        {
            return result.NoData("read-only domain controllers");
        }

        if (rodcs.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The domain has no read-only domain controllers.";
            return result;
        }

        var privilegedUsers = (await adapter.GetPrivilegedGroupsAsync(cancellationToken))
            .SelectMany(g => g.EffectiveUsers)
            .Select(u => u.SamAccountName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var failures = new List<string>();
        var warnings = new List<string>();
        var broadAllowed = new List<(string Rodc, string Principal)>();

        foreach (var rodc in rodcs.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var account in rodc.RevealedAccounts.Where(privilegedUsers.Contains).OrderBy(a => a, StringComparer.OrdinalIgnoreCase))
            {
                failures.Add($"{rodc.Name}: the credentials of the privileged account {account} are cached on the RODC");
            }

            foreach (var principal in rodc.Allowed)
            {
                if (AclAnalysis.Classify(principal.Sid) == PrincipalClass.Broad)
                {
                    failures.Add(EntraObjects.IsEntraKerberos(rodc.Name)
                        ? $"{rodc.Name}: the allowed list contains {principal.Name} (broad group), so the RODC may cache almost every credential (Microsoft Entra Kerberos object, set by Microsoft Entra Kerberos)"
                        : $"{rodc.Name}: the allowed list contains {principal.Name} (broad group), so the RODC may cache almost every credential");
                    broadAllowed.Add((rodc.Name, principal.Name));
                }
                else if (IsPrivileged(principal.Sid))
                {
                    failures.Add($"{rodc.Name}: the allowed list contains the privileged principal {principal.Name}");
                }
            }

            if (!DeniesPrivilegedGroups(rodc))
            {
                warnings.Add($"{rodc.Name}: neither the Denied RODC Password Replication Group nor all of Administrators, Domain Admins, Enterprise Admins and Schema Admins are on the denied list");
            }
        }

        var findings = failures.Concat(warnings).ToList();
        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = rodcs.Count == 1
                ? "The RODC denies privileged identities, allows no broad group and caches no privileged account."
                : $"All {rodcs.Count} RODCs deny privileged identities, allow no broad group and cache no privileged account.";
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 87) : 55;
        result.Summary = (failures.Count, warnings.Count, broadAllowed.Count) switch
        {
            (1, _, 1) => $"The allowed list for RODC password replication of {broadAllowed[0].Rodc} contains \"{broadAllowed[0].Principal}\" (broad group). The RODC may therefore cache almost every credential.",
            (1, _, _) => "1 RODC password replication issue exposes privileged or broad credential caching.",
            (> 1, _, _) => $"{failures.Count} RODC password replication issues expose privileged or broad credential caching.",
            (_, 1, _) => "1 RODC does not explicitly deny privileged groups.",
            _ => $"{warnings.Count} RODCs do not explicitly deny privileged groups."
        };

        var entra = broadAllowed.Where(b => EntraObjects.IsEntraKerberos(b.Rodc)).Select(b => b.Rodc).Distinct().ToList();
        if (entra.Count > 0)
        {
            if (failures.Count == entra.Count && warnings.Count == 0)
            {
                // the allowed list of the Entra Kerberos object is set by Microsoft Entra Kerberos; removing the group would break Cloud Kerberos Trust
                result.Remediation = "The allowed list of the Microsoft Entra Kerberos object is set by Microsoft Entra Kerberos and is expected: do not change it. Make sure that the privileged groups stay on its denied list and rotate the Entra Kerberos key regularly (Set-AzureADKerberosServer with the parameter -RotateServerKey, following the current Microsoft documentation).";
            }
            else
            {
                result.TextValues["entraKerberos"] = string.Join(", ", entra);
            }
        }
        return result;
    }

    private static bool IsPrivileged(string sid) =>
        PrivilegedBuiltinSids.Contains(sid) || (AclAnalysis.TryGetDomainRid(sid, out var rid) && PrivilegedRids.Contains(rid));

    private static bool DeniesPrivilegedGroups(RodcPolicyInfo rodc)
    {
        if (rodc.Denied.Any(p => AclAnalysis.TryGetDomainRid(p.Sid, out var rid) && rid == DeniedRodcPasswordReplicationGroupRid))
        {
            return true;
        }

        var administrators = rodc.Denied.Any(p => p.Sid.Equals("S-1-5-32-544", StringComparison.OrdinalIgnoreCase));
        bool Has(int rid) => rodc.Denied.Any(p => AclAnalysis.TryGetDomainRid(p.Sid, out var r) && r == rid);
        return administrators && Has(512) && Has(519) && Has(518);
    }
}
