using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-1206 – replication topology. Sites that no site link connects cannot replicate.
/// </summary>
public sealed class SiteLinkTopologyCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-1206",
        Title: "Sites Without a Site Link",
        Category: "Operations",
        Description: "Compares the AD sites with the site links and finds sites without a link.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.1m,
        MitreAttackTechniques = new[] { "T1562" },
        ExtendedDescription = "Changes to accounts, passwords and group memberships reach other sites through site links. A site that is not part of any link does not replicate, so its domain controllers keep outdated data.",
        MitigationGuidance = "Add every site to a site link and review the replication topology with repadmin /showrepl."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Connect every site through a site link.",
            TechnicalBackground = "Site links are read from the Inter-Site Transports container. The comparison uses the site names of the site topology; sites that are not listed there cannot be assessed.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/designing-the-site-topology"
        };

        var extended = await adapter.GetExtendedDirectoryInfoAsync(cancellationToken);
        var sites = await adapter.GetActiveDirectorySitesAsync(cancellationToken);
        if (!extended.HasData || extended.Unreadable.Contains("Site links", StringComparer.OrdinalIgnoreCase) || sites.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The site links could not be collected.";
            return result;
        }

        var linked = extended.SiteLinks.SelectMany(l => l.Sites).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var warnings = new List<string>();
        if (sites.Count > 1)
        {
            warnings.AddRange(sites
                .Where(s => !linked.Contains(s.Name))
                .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
                .Select(s => $"Site {s.Name}: not part of any site link, replication with other sites is not possible"));
        }

        return result.Conclude(Array.Empty<string>(), warnings,
            sites.Count == 1 ? "There is only one site, it needs no site link." : $"All {sites.Count} sites are connected by site links.",
            (_, w) => $"Sites without a site link: {w}.", warningRisk: 30);
    }
}
