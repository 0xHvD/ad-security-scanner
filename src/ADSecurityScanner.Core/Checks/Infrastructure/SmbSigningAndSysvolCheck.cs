using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0607 — validates SMB signing enforcement and DFSR migration of SYSVOL.
/// </summary>
public sealed class SmbSigningAndSysvolCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0607",
        Title: "SMB Signing & SYSVOL DFSR",
        Category: "Infrastructure Security",
        Description: "Ensures SMB signing is required for clients/servers and SYSVOL replication has completed DFSR migration.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var smb = await adapter.GetSmbSigningStatusAsync(cancellationToken);
        var sysvol = await adapter.GetSysvolReplicationStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Set 'Microsoft network server/client: Digitally sign communications (always)' and migrate SYSVOL to DFSR (dfsrmig state Eliminated).",
            TechnicalBackground = "Unsigned SMB enables relay attacks and tampering; FRS-based SYSVOL replication is deprecated and fragile.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/storage/file-server/smb-signing-overview"
        };

        if (!smb.HasData && !sysvol.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Neither the SMB signing posture nor the SYSVOL replication mode could be determined.";
            return result;
        }

        var issues = new List<string>();
        var notAssessed = new List<string>();

        if (!smb.HasData)
        {
            notAssessed.Add("SMB signing posture");
        }
        else
        {
            if (!smb.ServerSigningRequired)
            {
                issues.Add("SMB server signing is not required on DCs.");
            }

            if (!smb.ClientSigningRequired)
            {
                issues.Add("SMB client signing is not required for domain members.");
            }

            if (!string.IsNullOrWhiteSpace(smb.Detail))
            {
                result.AddFindingDetail(smb.Detail);
            }
        }

        if (!sysvol.HasData)
        {
            notAssessed.Add("SYSVOL replication mode");
        }
        else
        {
            if (!sysvol.UsesDfsr)
            {
                issues.Add("SYSVOL still uses FRS; migrate to DFSR.");
            }

            if (!string.IsNullOrWhiteSpace(sysvol.Detail))
            {
                result.AddFindingDetail(sysvol.Detail);
            }
        }

        if (notAssessed.Count > 0)
        {
            result.AddFindingDetail($"Not assessed: {string.Join(" and ", notAssessed)}.");
        }

        if (issues.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = notAssessed.Count == 0
                ? "SMB signing enforced and SYSVOL replicates via DFSR."
                : $"No weakness found; the {string.Join(" and the ", notAssessed)} could not be assessed.";
            if (notAssessed.Count > 0)
            {
                result.Assessment = CheckAssessment.Partial;
            }
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = 90;
        result.Summary = "SMB signing enforcement or SYSVOL DFSR migration incomplete.";

        return result;
    }
}

