using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0310 – foreign security principals in privileged groups: accounts of another domain or forest that are members of a Tier 0
/// group here. Their security depends on a domain that is outside the assessed one.
/// </summary>
public sealed class ForeignPrincipalsInPrivilegedGroupsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0310",
        Title: "Foreign Principals in Privileged Groups",
        Category: "Privileged Access",
        Description: "Lists privileged groups that contain members from other domains or forests (foreign security principals).",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.5m,
        MitreAttackTechniques = new[] { "T1078.002", "T1199" },
        ExtendedDescription = "A foreign security principal in a privileged group gives an account from another domain the rights of this group. Whoever controls that account, or the domain it belongs to, controls this domain as well, so the trust boundary is only as strong as the weakest domain involved. Such memberships are often forgotten after migrations, mergers or partner projects.",
        MitigationGuidance = "Review every foreign member: remove those that are no longer needed, replace direct memberships by dedicated administrative accounts in this domain, and make sure the other domain is protected to the same standard (SID filtering, selective authentication, Tier 0 separation)."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove foreign members from privileged groups or move the administration to accounts of this domain.",
            TechnicalBackground = "Foreign security principals are the objects in CN=ForeignSecurityPrincipals that represent accounts of other domains. The count per group is taken from the membership of the privileged groups; the names of the foreign accounts are not resolvable without access to their domain.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
        };

        var groups = (await adapter.GetPrivilegedGroupsAsync(cancellationToken)).Where(g => !g.IsInformational).ToList();
        if (groups.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The privileged groups could not be read.";
            return result;
        }

        var tierZero = new[] { "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators" };
        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var group in groups.Where(g => g.ExternalMemberCount > 0).OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
            var line = group.ExternalMemberCount == 1
                ? $"{group.Name}: 1 foreign principal from another domain or forest"
                : $"{group.Name}: {group.ExternalMemberCount} foreign principals from other domains or forests";
            (tierZero.Contains(group.Name, StringComparer.OrdinalIgnoreCase) ? failures : warnings).Add(line);
        }

        var affected = groups.Where(g => g.ExternalMemberCount > 0).ToList();
        return result.Conclude(failures, warnings,
            "No privileged group has members from other domains or forests.",
            (f, w) => (affected.Count, f) switch
            {
                (1, 1) when affected[0].ExternalMemberCount == 1 => $"The Tier 0 group {affected[0].Name} contains 1 foreign principal from another domain or forest.",
                (1, 1) => $"The Tier 0 group {affected[0].Name} contains {affected[0].ExternalMemberCount} foreign principals from other domains or forests.",
                (1, 0) when affected[0].ExternalMemberCount == 1 => $"The privileged group {affected[0].Name} contains 1 foreign principal from another domain or forest.",
                (1, 0) => $"The privileged group {affected[0].Name} contains {affected[0].ExternalMemberCount} foreign principals from other domains or forests.",
                _ => $"Privileged groups with foreign principals: {f} Tier 0 groups, {w} other privileged groups."
            }, warningRisk: 55);
    }
}
