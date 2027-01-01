using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>AD-0629 – SYSVOL replicates with DFSR and no longer with the File Replication Service (FRS).</summary>
public sealed class SysvolReplicationModeCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0629",
        Title: "SYSVOL Replication Still Uses FRS",
        Category: "Infrastructure Security",
        Description: "Checks that the migration of the SYSVOL replication from FRS to DFSR is complete.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.3m,
        ExtendedDescription = "SYSVOL holds the Group Policies and logon scripts of the domain. The File Replication Service (FRS) that replicated it in old domains is deprecated, and current Windows Server versions no longer support it.",
        MitigationGuidance = "Check the replication, then migrate with dfsrmig step by step through the states Prepared, Redirected and Eliminated. Wait in each state until all domain controllers have reached it. After Eliminated there is no way back."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var sysvol = await adapter.GetSysvolReplicationStatusAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Migrate SYSVOL to DFSR (dfsrmig state Eliminated).",
            TechnicalBackground = "FRS-based SYSVOL replication is deprecated and fragile.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr"
        };

        if (!sysvol.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The SYSVOL replication mode could not be determined.";
            return result;
        }

        if (!string.IsNullOrWhiteSpace(sysvol.Detail))
        {
            result.AddFindingDetail(sysvol.Detail);
        }

        if (sysvol.UsesDfsr)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "SYSVOL replicates via DFSR.";
            return result;
        }

        result.AddFindingDetail("SYSVOL still uses FRS; migrate to DFSR.");
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = 60;
        result.Summary = "The migration of SYSVOL to DFSR is not complete.";
        return result;
    }
}
