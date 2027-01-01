using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0916 — evaluates script engine internet egress and logging posture.
/// </summary>
public sealed class ScriptEngineInternetExposureCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0916",
        Title: "Script Engine Internet Exposure",
        Category: "Operations",
        Description: "Flags environments where PowerShell/WSH/MSHTA have unrestricted internet egress or lack application control/logging.",
        Severity: CheckSeverity.High); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetScriptEnginePolicyStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Block outbound internet access for Tier 0/1 script engines via firewall/proxy, enforce WDAC/AppLocker for scripts, and enable PowerShell logging with Protected Event Logging.",
            TechnicalBackground = "Attackers abuse built-in script engines to download payloads and move laterally; unrestricted egress and missing logging greatly increase compromise speed.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Script engine policy data was not collected.";
            if (!string.IsNullOrWhiteSpace(policy.Detail))
            {
                result.AddFindingDetail(policy.Detail);
            }

            return result;
        }

        var issues = new List<string>();

        var notAssessed = new List<string>();
        if (policy.TierZeroInternetBlocked is null || policy.TierOneInternetBlocked is null)
        {
            notAssessed.Add("outbound internet access of script engines (firewall and proxy rules are not part of the Group Policy evaluation)");
        }

        if (policy.AppControlEnforced is null)
        {
            notAssessed.Add("application control (WDAC/AppLocker)");
        }

        if (policy.TierZeroInternetBlocked == false)
        {
            issues.Add("Tier 0 systems allow script engines to reach the internet directly.");
        }

        if (policy.TierOneInternetBlocked == false)
        {
            issues.Add("Tier 1 servers or admin workstations allow script engines outbound internet access.");
        }

        if (policy.AppControlEnforced == false)
        {
            issues.Add("Script/application control (WDAC/AppLocker) is not enforced for administrative tiers.");
        }

        if (!policy.PowerShellLoggingEnabled)
        {
            issues.Add("PowerShell script block logging is disabled.");
        }

        if (!policy.ProtectedEventLoggingEnabled)
        {
            issues.Add("Protected Event Logging or equivalent safeguards are not enabled for PowerShell logs.");
        }

        if (policy.Exceptions.Count > 0)
        {
            foreach (var exception in policy.Exceptions.Take(10))
            {
                result.AddFindingDetail($"Exception: {exception}");
            }

            if (policy.Exceptions.Count > 10)
            {
                result.AddFindingDetail($"... {policy.Exceptions.Count - 10} additional exceptions recorded");
            }
        }

        if (!string.IsNullOrWhiteSpace(policy.Detail))
        {
            result.AddFindingDetail(policy.Detail);
        }

        if (notAssessed.Count > 0)
        {
            result.AddFindingDetail($"Not assessed: {string.Join("; ", notAssessed)}.");
        }

        if (issues.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = notAssessed.Count == 0
                ? "Script engines are restricted and fully logged."
                : "PowerShell logging is in place; egress and application control are not visible in Group Policy.";
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        var critical = policy.TierZeroInternetBlocked == false || policy.AppControlEnforced == false;
        result.Outcome = critical ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = critical ? 80 : 60;
        var parts = new List<string>();
        if (policy.AppControlEnforced is null)
        {
            parts.Add("no AppLocker or WDAC policy was found in the linked GPOs");
        }
        else if (policy.AppControlEnforced == false)
        {
            parts.Add("application control (WDAC/AppLocker) is not enforced for the administrative tiers");
        }

        if (!policy.PowerShellLoggingEnabled)
        {
            parts.Add("PowerShell script block logging is disabled");
        }

        if (!policy.ProtectedEventLoggingEnabled)
        {
            parts.Add("Protected Event Logging is not enabled for PowerShell");
        }

        var internetUnknown = policy.TierZeroInternetBlocked is null || policy.TierOneInternetBlocked is null;
        result.Summary = critical && (policy.TierZeroInternetBlocked == false || policy.TierOneInternetBlocked == false)
            ? "Script engines can freely reach the internet on Tier 0/1 assets."
            : parts.Count == 0
                ? "Script engine restrictions or logging are incomplete."
                : internetUnknown
                    ? $"{string.Join("; ", parts)}. The outbound internet access of the script engines was not assessed."
                    : $"Restriction and logging of the script engines: {string.Join("; ", parts)}.";

        return result;
    }
}

