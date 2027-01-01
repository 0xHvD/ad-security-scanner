using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0307 – computer accounts as direct members of privileged groups. A computer account is controlled by the people who administer
/// the machine and by anybody who can compromise it, so the machine becomes as privileged as the group. Domain controllers in their own
/// groups and the CA hosts in Cert Publishers are expected and are not listed.
/// </summary>
public sealed class ComputersInPrivilegedGroupsCheck : IHealthCheck
{
    private static readonly string[] TierZeroGroups = { "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0307",
        Title: "Computer Accounts in Privileged Groups",
        Category: "Privileged Access",
        Description: "Lists the computer accounts that are direct members of privileged and operator groups.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.8m,
        CvssVector = "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "A computer account is a security principal whose secret lives on the machine. Whoever is local administrator of that machine, or compromises it, can use the machine account: coerce the computer to authenticate to a host of the attacker, relay the authentication, or extract the machine key and request tickets. A computer in Domain Admins therefore turns the local administrators of that machine into Domain Admins. Computers get into privileged groups through installers of server software (Exchange, SQL Server, backup agents) and through administrators who add a server for a task and never remove it.",
        MitigationGuidance = "1. Remove the computer accounts from the group and grant the rights the software needs on the objects it uses instead.\n2. Where the group is needed, use a group managed service account that only the Tier 0 hosts may retrieve.\n3. Treat the machine as Tier 0 for as long as it stays in the group.",
        ValidationSteps = "Get-ADGroupMember <group> | Where-Object { $_.objectClass -eq 'computer' }.",
        TierImpact = "Tier 0",
        MitreAttackTechniques = new[] { "T1078.002", "T1098" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var groups = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
        var managed = await adapter.GetManagedServiceAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the computer accounts from the privileged groups, or replace them by managed service accounts that only Tier 0 hosts may use.",
            TechnicalBackground = "The scanner lists the direct members of each privileged group that are computer accounts. Group managed service accounts are objects of a computer class, too; they are left out here because AD-0808 assesses who may retrieve their password.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory"
        };

        if (groups.Count == 0)
        {
            return result.NoData("privileged groups");
        }

        var managedNames = managed.HasData
            ? managed.Accounts.Select(a => a.Name).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var group in groups.Where(g => !g.IsInformational).OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var computer in group.ComputerMembers.Where(c => !managedNames.Contains(c)).OrderBy(c => c, StringComparer.OrdinalIgnoreCase))
            {
                var tierZero = TierZeroGroups.Contains(group.Name, StringComparer.OrdinalIgnoreCase);
                (tierZero ? failures : warnings).Add($"{computer} is a member of {group.Name}");
            }
        }

        return result.Conclude(failures, warnings,
            "No computer account is a direct member of a privileged group.",
            (f, w) => $"Computer accounts in privileged groups: {f} in Tier 0 groups, {w} in other privileged groups.", warningRisk: 55);
    }
}
