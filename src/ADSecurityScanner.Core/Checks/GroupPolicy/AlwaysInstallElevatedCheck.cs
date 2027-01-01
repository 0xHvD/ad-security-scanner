using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0907 – "Always install with elevated privileges" for the machine and the user. The escalation works when both are 1.
/// </summary>
public sealed class AlwaysInstallElevatedCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0907",
        Title: "Windows Installer AlwaysInstallElevated Enabled",
        Category: "Group Policy",
        Description: "Detects Group Policy that enables 'Always install with elevated privileges' in the computer and user configuration.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set 'Always install with elevated privileges' to Disabled (or Not configured) in both the Computer and the User configuration of every GPO and remove the settings from legacy GPOs.",
            TechnicalBackground = "When both the machine and the user policy are 1, Windows Installer runs every MSI package as SYSTEM, even if a standard user started it. A crafted MSI then adds an administrator or runs arbitrary code with full privileges.",
            BestPracticeReference = "https://learn.microsoft.com/windows/win32/msi/alwaysinstallelevated"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var machine = policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.Installer, "AlwaysInstallElevated").Where(v => v.Value.Number == 1).ToList();
        var user = policy.FindAnywhere(PolicyHive.User, PolicyKeys.Installer, "AlwaysInstallElevated").Where(v => v.Value.Number == 1).ToList();

        if (machine.Count == 0 && user.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "AlwaysInstallElevated is not enabled by Group Policy.";
            return result;
        }

        result.AddDetails(machine.Select(v => $"Computer configuration enables it via {PolicyValues.Source(v)}")
            .Concat(user.Select(v => $"User configuration enables it via {PolicyValues.Source(v)}")).ToList());

        var both = machine.Count > 0 && user.Count > 0;
        result.Outcome = both ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = both ? CheckHelpers.CvssRisk(Definition, 78) : 50;
        result.Summary = both
            ? "AlwaysInstallElevated is enabled for computers and users: on every computer that receives both settings (the GPO scopes are not intersected here), a standard user can escalate to SYSTEM through an MSI package."
            : "AlwaysInstallElevated is enabled for only one of computer/user scope; the escalation needs both, but the setting should be removed.";
        return result;
    }
}
