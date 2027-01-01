using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0614 — disables LLMNR/NBNS/WPAD exposure.
/// </summary>
public sealed class LlmnrNbnsHardeningCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0614",
        Title: "LLMNR / NBNS Hardened",
        Category: "Infrastructure Security",
        Description: "Verifies multicast/broadcast name resolution and WPAD are disabled per Microsoft guidance.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var status = await adapter.GetNameResolutionPolicyStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Enable the 'Turn off multicast name resolution' policy, disable NetBIOS over TCP/IP, and harden WPAD usage across all tiers—especially Tier 0/1 admin hosts.",
            TechnicalBackground = "LLMNR/NBNS allow attackers to intercept authentication attempts and relay NTLM credentials; disabling them removes a common foothold.",
            BestPracticeReference = "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-dnsclient"
        };

        if (!status.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Name resolution policy data was not provided by the adapter.";
            if (!string.IsNullOrWhiteSpace(status.Detail))
            {
                result.AddFindingDetail(status.Detail);
            }

            return result;
        }

        var issues = new List<string>();

        if (!status.LlmnrDisabled)
        {
            issues.Add("LLMNR remains enabled on managed systems.");
        }

        if (status.NetbiosDisabled == false)
        {
            issues.Add("NetBIOS over TCP/IP is still enabled on network adapters.");
        }

        if (status.WpadHardened == false)
        {
            issues.Add("WPAD is not hardened or blocked, enabling proxy auto-discovery abuse.");
        }

        if (status.NonCompliantScopes.Count > 0)
        {
            foreach (var scope in status.NonCompliantScopes.Take(10))
            {
                result.AddFindingDetail($"Non-compliant scope: {scope}");
            }

            if (status.NonCompliantScopes.Count > 10)
            {
                result.AddFindingDetail($"... {status.NonCompliantScopes.Count - 10} additional scopes truncated");
            }
        }

        if (!string.IsNullOrWhiteSpace(status.Detail))
        {
            result.AddFindingDetail(status.Detail);
        }

        if (status.NetbiosDisabled is null || status.WpadHardened is null)
        {
            var open = string.Join(" and ", new[] { status.NetbiosDisabled is null ? "NetBIOS over TCP/IP" : null, status.WpadHardened is null ? "WPAD" : null }.Where(x => x is not null));
            result.AddFindingDetail($"Still to be checked: {open} on every single computer (a setting per network adapter or user that Group Policy does not show).");
            result.Assessment = CheckAssessment.Partial;
            result.TextValues["unassessed"] = open;
        }

        if (issues.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = status.NetbiosDisabled is null || status.WpadHardened is null
                ? "LLMNR is disabled by Group Policy; NetBIOS and WPAD could not be assessed."
                : "LLMNR, NetBIOS, and WPAD exposures are mitigated.";
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = 85;
        result.Summary = "Legacy name-resolution protocols remain enabled.";

        return result;
    }
}

