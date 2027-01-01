using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>AD-1209 – site links with a long replication interval. They delay disabled accounts and revoked privileges on remote domain controllers.</summary>
public sealed class SiteLinkIntervalCheck : IHealthCheck
{
    private const int MaxIntervalMinutes = 180;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1209",
        Title: "Site Links Replicate Slowly",
        Category: "Operations",
        Description: "Finds site links with a replication interval above three hours.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.1m,
        MitreAttackTechniques = new[] { "T1562" },
        ExtendedDescription = "Changes to accounts, passwords and group memberships reach other sites at the interval of the site link. A long interval means that a disabled account or a revoked privilege stays valid on remote domain controllers for hours or longer, which weakens incident response.",
        MitigationGuidance = "Keep the default interval of 180 minutes or less for sites that host domain controllers and enable change notification on links between well-connected sites."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var extended = await adapter.GetExtendedDirectoryInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Reduce replication intervals above 180 minutes.",
            TechnicalBackground = "The interval is the attribute replInterval of the site links in the Inter-Site Transports container.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/designing-the-site-topology"
        };

        if (!extended.HasData || extended.Unreadable.Contains("Site links", StringComparer.OrdinalIgnoreCase) || extended.SiteLinks.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The site links could not be collected.";
            return result;
        }

        var warnings = extended.SiteLinks
            .Where(l => l.IntervalMinutes > MaxIntervalMinutes)
            .Select(l => $"Site link {l.Name}: replication interval is {l.IntervalMinutes} minutes (more than {MaxIntervalMinutes})")
            .ToList();
        return result.Conclude(Array.Empty<string>(), warnings, $"No site link replicates less often than every {MaxIntervalMinutes} minutes.",
            (_, w) => $"Site links with a long replication interval: {w}.", warningRisk: 30);
    }
}
