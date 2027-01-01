using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-1204 – tombstone lifetime. Backups older than the tombstone lifetime cannot be restored and a domain controller that was offline
/// longer than that must not replicate again (lingering objects). Forests created before Windows Server 2003 SP1 still use 60 days.
/// </summary>
public sealed class TombstoneLifetimeCheck : IHealthCheck
{
    private const int Recommended = 180;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1204",
        Title: "Tombstone Lifetime Shorter Than 180 Days",
        Category: "Domain Configuration",
        Description: "Reads the tombstone lifetime of the forest and flags values below 180 days, which shorten the usable life of backups and offline domain controllers.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.7m,
        MitreAttackTechniques = new[] { "T1490" },
        ExtendedDescription = "Deleted objects stay as tombstones for the tombstone lifetime. A backup of the directory is only usable for restores while it is younger than this period, and a domain controller that was disconnected for longer must be rebuilt because it would reintroduce deleted objects (lingering objects). With the legacy value of 60 days, a short outage or a late discovery of malicious deletions leaves no time to recover from backup.",
        MitigationGuidance = "Raise tombstoneLifetime on CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration to 180 days (Set-ADObject ... -Replace @{tombstoneLifetime=180}) and make sure the backup schedule keeps at least one backup inside the period."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set tombstoneLifetime to 180 days or more and verify the backup age against it.",
            TechnicalBackground = "The value is read from the Directory Service object in the configuration partition. When the attribute is not set, Active Directory uses 60 days (forests created before Windows Server 2003 SP1); newer forests are created with 180 days.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-machine-account-password"
        };

        if (!domain.HasData || domain.TombstoneLifetimeDays <= 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The tombstone lifetime could not be read.";
            return result;
        }

        if (domain.TombstoneLifetimeDays >= Recommended)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"The tombstone lifetime is {domain.TombstoneLifetimeDays} days.";
            return result;
        }

        result.AddFindingDetail($"tombstoneLifetime is {domain.TombstoneLifetimeDays} days (recommended: {Recommended} or more)");
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 30;
        result.Summary = $"The tombstone lifetime of {domain.TombstoneLifetimeDays} days is shorter than the recommended {Recommended} days.";
        return result;
    }
}
