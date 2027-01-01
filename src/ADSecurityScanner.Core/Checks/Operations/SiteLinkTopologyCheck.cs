using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-1206 – replication topology. Sites that no site link connects cannot replicate, and very long intervals delay the spread of
/// password resets, disabled accounts and revoked privileges to remote domain controllers.
/// </summary>
public sealed class SiteLinkTopologyCheck : IHealthCheck
{
    private const int MaxIntervalMinutes = 180;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1206",
        Title: "Site Links Leave Sites Disconnected or Replicate Slowly",
        Category: "Operations",
        Description: "Compares the AD sites with the site links: sites without a link and links with a replication interval above three hours.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.1m,
        MitreAttackTechniques = new[] { "T1562" },
        ExtendedDescription = "Changes to accounts, passwords and group memberships reach other sites through site links. A site that is not part of any link does not replicate, so its domain controllers keep outdated data. A long replication interval means that a disabled account or a revoked privilege stays valid on remote domain controllers for hours or longer, which weakens incident response.",
        MitigationGuidance = "Add every site to a site link, keep the default interval of 180 minutes or less for sites that host domain controllers, enable change notification on links between well-connected sites and review the replication topology with repadmin /showrepl."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Connect every site through a site link and reduce replication intervals above 180 minutes.",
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

        warnings.AddRange(extended.SiteLinks
            .Where(l => l.IntervalMinutes > MaxIntervalMinutes)
            .Select(l => $"Site link {l.Name}: replication interval is {l.IntervalMinutes} minutes (more than {MaxIntervalMinutes})"));

        return result.Conclude(Array.Empty<string>(), warnings,
            sites.Count == 1
                ? $"The only site is connected and no site link replicates less often than every {MaxIntervalMinutes} minutes."
                : $"All {sites.Count} sites are connected and no site link replicates less often than every {MaxIntervalMinutes} minutes.",
            (_, w) => w == 1 ? "1 issue in the replication topology." : $"{w} issues in the replication topology.", warningRisk: 30);
    }
}
