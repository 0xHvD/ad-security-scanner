using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0909 – transport and exposure settings of WinRM / PowerShell remoting that Group Policy enforces.
/// </summary>
public sealed class WinRmPolicyCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0909",
        Title: "WinRM / PowerShell Remoting Without Strong Constraints",
        Category: "Group Policy",
        Description: "Detects policies that allow unencrypted or Basic-authenticated WinRM, listeners open to all addresses and wildcard TrustedHosts.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Disable 'Allow unencrypted traffic' and 'Allow Basic authentication' for WinRM service and client, restrict the listener filters to management networks, avoid wildcard TrustedHosts, use HTTPS listeners where Kerberos is not available, limit access with firewall rules and Just Enough Administration and enable PowerShell script block and module logging.",
            TechnicalBackground = "WinRM gives remote command execution. Unencrypted or Basic authentication exposes credentials and commands on the network, and listeners that accept every source address let any compromised host in the network use the channel for lateral movement.",
            BestPracticeReference = "https://learn.microsoft.com/powershell/scripting/learn/remoting/winrmsecurity"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        void Flag(string key, string name, string label)
        {
            foreach (var value in policy.FindAnywhere(PolicyHive.Machine, key, name).Where(v => v.Value.Number == 1))
            {
                failures.Add($"{label} via {PolicyValues.Source(value)}");
            }
        }

        Flag(PolicyKeys.WinRmService, "AllowUnencryptedTraffic", "WinRM service allows unencrypted traffic");
        Flag(PolicyKeys.WinRmService, "AllowBasic", "WinRM service allows Basic authentication");
        Flag(PolicyKeys.WinRmClient, "AllowUnencryptedTraffic", "WinRM client allows unencrypted traffic");
        Flag(PolicyKeys.WinRmClient, "AllowBasic", "WinRM client allows Basic authentication");

        foreach (var listener in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.WinRmService, "AllowAutoConfig").Where(v => v.Value.Number == 1))
        {
            var filters = policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.WinRmService, "IPv4Filter");
            var open = filters.Count == 0 || filters.Any(f => f.Value.Text?.Trim() == "*");   // a blank filter means: listen on no address
            if (open)
            {
                warnings.Add($"WinRM listeners are enabled for all IPv4 addresses via {PolicyValues.Source(listener)} (restrict the IPv4Filter to management networks)");
            }
        }

        foreach (var trusted in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.WinRmClient, "TrustedHostsList").Where(v => v.Value.Text?.Trim() == "*"))
        {
            warnings.Add($"TrustedHosts is a wildcard via {PolicyValues.Source(trusted)} (the client authenticates to any host without verifying it)");
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            var configured = policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.WinRmService, "AllowAutoConfig").Count
                             + policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.WinRmService, "AllowUnencryptedTraffic").Count;
            result.Outcome = configured > 0 ? CheckOutcome.Pass : CheckOutcome.Warning;
            result.RiskScore = configured > 0 ? 0 : 35;
            result.Summary = configured > 0
                ? "WinRM policies enforce encrypted transport and restricted listeners."
                : "No Group Policy governs WinRM; the defaults apply (listeners on servers are reachable from every address that the firewall allows).";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 85) : 55;
        result.Summary = $"WinRM settings: {failures.Count} insecure, {warnings.Count} loosely constrained.";
        return result;
    }
}
