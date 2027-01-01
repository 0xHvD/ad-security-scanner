using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0619 — ensures Tier 0 audit/logging baselines are enforced.
/// </summary>
public sealed class AuditLoggingBaselineCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0619",
        Title: "Tier 0 Audit & Logging Baseline",
        Category: "Logging",
        Description: "Validates that Domain Controllers enforce advanced audit policy, PowerShell logging, and Tier 0 SACL coverage.",
        Severity: CheckSeverity.High); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetAuditPolicyStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Enable advanced audit policy subcategories for Tier 0, deploy SACLs on privileged objects, and turn on PowerShell/script logging per Microsoft AD hardening guidance.",
            TechnicalBackground = "Without Directory Service Changes auditing, PowerShell logging, and process command-line capture on DCs, stealthy ACL/GPO tampering and privileged operations go undetected.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Audit policy baseline data was not collected from the adapter.";
            if (!string.IsNullOrWhiteSpace(policy.Detail))
            {
                result.AddFindingDetail(policy.Detail);
            }

            return result;
        }

        var issues = new List<string>();

        if (!policy.ForceAdvancedAuditPolicy)
        {
            issues.Add("Tier 0 systems do not enforce advanced audit policy subcategories (SCENoApplyLegacyAuditPolicy).");
        }

        if (!policy.DirectoryServiceChangesEnabled)
        {
            issues.Add("Directory Service Changes auditing is disabled, preventing detection of AD object/ACL changes.");
        }

        if (!policy.SecurityGroupManagementEnabled)
        {
            issues.Add("Security Group Management auditing is disabled; privileged group membership changes may be missed.");
        }

        if (!policy.ProcessCreationEnabled || !policy.CommandLineLoggingEnabled)
        {
            issues.Add("Process creation logging with command-line capture is incomplete on Tier 0 hosts.");
        }

        var missingPowerShell = new List<string>();
        if (!policy.ScriptBlockLoggingEnabled)
        {
            missingPowerShell.Add("script block logging");
        }

        if (!policy.ModuleLoggingEnabled)
        {
            missingPowerShell.Add("module logging");
        }

        if (!policy.TranscriptionEnabled)
        {
            missingPowerShell.Add("transcription");
        }

        if (missingPowerShell.Count > 0)
        {
            issues.Add($"PowerShell logging gaps: {string.Join(", ", missingPowerShell)}.");
        }

        if (policy.SaclReadable && !policy.TierZeroSaclCoverage)
        {
            issues.Add("Tier 0 objects lack SACL coverage for write events (AdminSDHolder/domain root/privileged groups).");
        }

        if (issues.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = policy.SaclReadable
                ? "Tier 0 audit and logging baselines align with recommended controls."
                : "Tier 0 audit and logging baselines align with recommended controls; the SACLs of the Tier 0 objects could not be read and were not assessed.";
            if (!policy.SaclReadable && !string.IsNullOrWhiteSpace(policy.Detail))
            {
                result.AddFindingDetail(policy.Detail);
            }

            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        if (!string.IsNullOrWhiteSpace(policy.Detail))
        {
            result.AddFindingDetail(policy.Detail);
        }

        var criticalGaps = !policy.DirectoryServiceChangesEnabled || (policy.SaclReadable && !policy.TierZeroSaclCoverage);
        result.Outcome = criticalGaps ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = criticalGaps ? 80 : 60;
        var deviations = issues.Count == 1 ? "1 deviation" : $"{issues.Count} deviations";
        result.Summary = (criticalGaps, policy.SaclReadable) switch
        {
            (true, true) => $"Critical Tier 0 audit/logging gaps detected ({deviations}).",
            (true, false) => $"Critical Tier 0 audit/logging gaps detected ({deviations}). The SACLs of the Tier 0 objects could not be read.",
            (false, true) => $"The Tier 0 audit/logging baseline has {deviations}.",
            _ => $"The Tier 0 audit/logging baseline has {deviations}. The SACLs of the Tier 0 objects could not be read."
        };

        return result;
    }
}

