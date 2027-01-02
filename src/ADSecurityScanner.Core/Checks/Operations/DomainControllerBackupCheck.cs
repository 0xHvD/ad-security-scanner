using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>AD-1201 – recent system state backups of the domain controllers.</summary>
public sealed class DomainControllerBackupCheck : IHealthCheck
{

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1201",
        Title: "Domain Controller Backups Missing or Outdated",
        Category: "Operations",
        Description: "Verifies that every domain controller has a recent system state backup.",
        Severity: CheckSeverity.Medium)
    {
        DetectionGuidance = "The date of the last backup comes from the replication metadata of the directory partitions. Run wbadmin get versions on a domain controller to see its local backup catalog.",
        RiskAndImpact = "After ransomware, a compromise or a deletion by mistake, the domain can be restored only from a usable backup. Without one, a long outage and a complete rebuild of the directory are to be expected."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var backups = await adapter.GetDomainControllerBackupsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Ensure every writable DC has a recent system state backup stored off-host and test the restore regularly.",
            TechnicalBackground = "Without fresh system state backups the directory cannot be restored reliably. A backup counts as outdated after 7 days.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery"
        };

        var known = backups.Where(dc => dc.IsKnown).ToList();
        if (known.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = backups.Count == 0
                ? "No domain controllers were returned by the adapter."
                : "The backup status of the domain controllers cannot be read from the directory and was not assessed.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var stale = known.Where(dc => !dc.HasRecentSystemStateBackup || (dc.LastBackupTime.HasValue && now - dc.LastBackupTime > DomainControllerBackupStatus.MaxAge)).ToList();
        if (stale.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "DC backups are current.";
            if (known.Count < backups.Count)
            {
                result.Assessment = CheckAssessment.Partial;
                result.AddFindingDetail($"Last backup of the domain: {known[0].Name}, {known[0].LastBackupTime:yyyy-MM-dd}");
                result.Summary = "The domain has a current backup. The directory does not show which other domain controllers are backed up.";
            }

            return result;
        }

        foreach (var dc in stale.Take(10))
        {
            var age = dc.LastBackupTime.HasValue ? $"{(dc.IsDomainWide ? "at least " : string.Empty)}{(now - dc.LastBackupTime.Value).TotalDays:0} days old" : "never backed up";
            result.AddFindingDetail($"{dc.Name}: {age} (site: {dc.SiteName ?? "unknown"})");
        }

        if (stale.Count > 10)
        {
            result.AddFindingDetail($"... {stale.Count - 10} additional DCs lacking backups");
        }

        var critical = stale.Any(dc => dc.IsWritable);
        result.Outcome = critical ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = critical ? 75 : 55;
        result.Summary = $"Domain controllers without a current backup: {stale.Count}.";
        return result;
    }
}
