using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>AD-1208 – redundancy of the writable domain controllers and coverage of the critical sites.</summary>
public sealed class DomainControllerRedundancyCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-1208",
        Title: "Domain Controller Redundancy and Site Coverage",
        Category: "Operations",
        Description: "Verifies that the domain has at least two writable domain controllers and that critical sites have a writable one.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        ExtendedDescription = "A domain with a single writable domain controller stops when this controller fails. A critical site without a writable domain controller depends on the network connection for password changes and other write access.",
        MitigationGuidance = "Run at least two writable domain controllers per domain on separate hardware. Place a writable domain controller in every critical site, or document why a read-only one is enough there."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var controllers = await adapter.GetDomainControllerBackupsAsync(cancellationToken);
        var sites = await adapter.GetActiveDirectorySitesAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Maintain at least two writable DCs per domain, and provide writable DC coverage for critical sites or document the read-only design.",
            TechnicalBackground = "Without redundancy and proper site coverage, continuity is at risk; isolated sites without writable DCs delay policy and security updates.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/planning-domain-controller-placement"
        };

        if (controllers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No domain controllers were returned by the adapter.";
            return result;
        }

        var failures = new List<string>();
        var writableCount = controllers.Count(dc => dc.IsWritable);
        if (writableCount < 2)
        {
            failures.Add(writableCount == controllers.Count
                ? "Fewer than two domain controllers detected; no redundancy if a DC is lost."
                : $"Fewer than two writable domain controllers detected ({writableCount} writable, {controllers.Count - writableCount} read-only); no write redundancy if the writable DC is lost.");
        }

        failures.AddRange(sites
            .Where(site => site.IsCritical && site.WritableDomainControllerCount == 0)
            .Select(site => $"Critical site '{site.Name}' has no writable domain controller (RODCs: {site.ReadOnlyDomainControllerCount})."));

        if (sites.Count == 0)
        {
            result.AddFindingDetail("Site topology data unavailable; unable to validate AD Sites & Services coverage.");
            result.Assessment = CheckAssessment.Partial;
        }

        return result.Conclude(failures, Array.Empty<string>(),
            sites.Count == 0
                ? "There are at least two writable domain controllers; the site topology could not be read, so site coverage was not assessed."
                : "There are at least two writable domain controllers, and critical sites have writable coverage.",
            (f, _) => $"Gaps in redundancy or site coverage: {f}.");
    }
}
