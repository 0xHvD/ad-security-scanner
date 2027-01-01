using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-1201 — evaluates DC backup coverage and site redundancy.
/// </summary>
public sealed class DomainControllerRedundancyCheck : IHealthCheck
{
    private static readonly TimeSpan MaxBackupAge = TimeSpan.FromDays(7);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1201",
        Title: "Domain Controller Backups & Site Coverage",
        Category: "Operations",
        Description: "Verifies recent system state backups exist for DCs and critical sites have writable coverage per AD Sites & Services.",
        Severity: CheckSeverity.Medium); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var backups = await adapter.GetDomainControllerBackupsAsync(cancellationToken);
        var sites = await adapter.GetActiveDirectorySitesAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Ensure every writable DC has a recent system state backup stored off-host, maintain ≥2 DCs per domain, and provide writable DC coverage for critical sites or document read-only design.",
            TechnicalBackground = "Without fresh system state backups and proper site coverage, AD recovery and continuity are at risk; isolated sites without writable DCs delay policy and security updates.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery"
        };

        if (backups.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No domain controllers were returned by the adapter.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var issues = new List<string>();

        // read-only controllers cannot take writes or hold the FSMO roles: they are no redundancy for the writable ones
        var writableCount = backups.Count(dc => dc.IsWritable);
        if (writableCount < 2)
        {
            issues.Add(writableCount == backups.Count
                ? "Fewer than two domain controllers detected; no redundancy if a DC is lost."
                : $"Fewer than two writable domain controllers detected ({writableCount} writable, {backups.Count - writableCount} read-only); no write redundancy if the writable DC is lost.");
        }

        var known = backups.Where(dc => dc.IsKnown).ToList();
        var staleBackups = known
            .Where(dc => !dc.HasRecentSystemStateBackup || (dc.LastBackupTime.HasValue && now - dc.LastBackupTime > MaxBackupAge))
            .ToList();

        foreach (var dc in staleBackups.Take(10))
        {
            var age = dc.LastBackupTime.HasValue ? $"{(now - dc.LastBackupTime.Value).TotalDays:0} days old" : "never backed up";
            result.AddFindingDetail($"{dc.Name}: {age} (site: {dc.SiteName ?? "unknown"})");
        }

        if (staleBackups.Count > 10)
        {
            result.AddFindingDetail($"... {staleBackups.Count - 10} additional DCs lacking backups");
        }

        var underServedSites = sites
            .Where(site => site.IsCritical && site.WritableDomainControllerCount == 0)
            .ToList();

        foreach (var site in underServedSites)
        {
            issues.Add($"Critical site '{site.Name}' has no writable domain controller (RODCs: {site.ReadOnlyDomainControllerCount}).");
        }

        if (sites.Count == 0)
        {
            result.AddFindingDetail("Site topology data unavailable; unable to validate AD Sites & Services coverage.");
        }

        if (known.Count == 0)
        {
            result.AddFindingDetail("The backup state of the domain controllers cannot be read from the directory; it is not assessed.");
        }

        if (issues.Count == 0 && staleBackups.Count == 0 && underServedSites.Count == 0 && known.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The backup status of the domain controllers cannot be read from the directory and was not assessed. Redundancy and site coverage are in order.";
            return result;
        }

        if (issues.Count == 0 && staleBackups.Count == 0 && underServedSites.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = sites.Count == 0
                ? "DC backups are current; the site topology could not be read, so site coverage was not assessed."
                : "DC backups are current and critical sites have writable coverage.";
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        var critical = writableCount < 2 || staleBackups.Any(dc => dc.IsWritable) || underServedSites.Any();
        result.Outcome = critical ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = critical ? 75 : 55;
        result.Summary = critical
            ? "Backup or site-coverage gaps jeopardize AD recovery."
            : "Backup/site redundancy deviations detected.";

        return result;
    }
}

