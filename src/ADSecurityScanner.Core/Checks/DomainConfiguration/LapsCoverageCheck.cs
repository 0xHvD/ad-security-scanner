using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-1106 – deployment and coverage of (Windows) LAPS for unique local administrator passwords.
/// </summary>
public sealed class LapsCoverageCheck : IHealthCheck
{
    private const int ActiveWithinDays = 90;
    private const int FailBelowCoveragePercent = 50;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1106",
        Title: "LAPS / Windows LAPS Coverage",
        Category: "Domain Configuration",
        Description: "Verifies that (Windows) LAPS is deployed so that local administrator passwords are unique and rotated on every computer.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Extend the schema for Windows LAPS, deploy the LAPS policy to all member computers and restrict who may read the passwords to the responsible tier.",
            TechnicalBackground = "When all computers share one local administrator password, compromising a single workstation yields administrative access to every machine that uses the same secret.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/laps/laps-overview"
        };

        if (!domain.IsReadable(DomainInfoParts.Schema))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData ? "The schema could not be read." : "Domain information could not be collected.";
            return result;
        }

        if (!domain.LapsSchemaInstalled)
        {
            result.AddFindingDetail("Neither the legacy LAPS (ms-Mcs-AdmPwd) nor the Windows LAPS (msLAPS-Password) attributes exist in the schema.");
            result.Outcome = CheckOutcome.Fail;
            result.RiskScore = CheckHelpers.CvssRisk(Definition, 96);
            result.Summary = "LAPS is not installed.";
            return result;
        }

        if (computers.Count == 0)
        {
            return result.NoData("computer accounts");
        }

        var cutoff = DateTimeOffset.UtcNow.AddDays(-ActiveWithinDays);
        var members = computers
            .Where(c => c.Enabled && !c.IsDomainController && !IsServiceObject(c) && c.LastLogon is { } lastLogon && lastLogon >= cutoff)
            .ToList();
        var unmanaged = members.Where(c => !c.HasLapsPassword).Select(c => c.Name).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();

        if (members.Count == 0 || unmanaged.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = members.Count == 0
                ? "LAPS is installed (no active member computers were returned)."
                : members.Count == 1 ? "The only active member computer is managed by LAPS." : $"All {members.Count} active member computers are managed by LAPS.";
            return result;
        }

        var coverage = 100 * (members.Count - unmanaged.Count) / members.Count;
        result.AddDetails(unmanaged.Select(n => $"{n}: no LAPS password expiration time set").ToList());
        var unmanagedComputers = members.Where(c => !c.HasLapsPassword).OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();
        result.Table = new DetailTable(
            new[] { "Computer", "Operating system", "LAPS expiration time", "Status" },
            unmanagedComputers.Select(c => (IReadOnlyList<string>)new[] { c.Name, c.OperatingSystem ?? string.Empty, string.Empty, "Not managed by LAPS" }).ToList())
        {
            TranslatedColumns = new HashSet<int> { 3 }
        };
        result.Outcome = coverage < FailBelowCoveragePercent ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = result.Outcome == CheckOutcome.Fail ? CheckHelpers.CvssRisk(Definition, 96) : 60;
        result.Summary = members.Count == 1
            ? $"LAPS manages {coverage}% of 1 active member computer (signed in within the last {ActiveWithinDays} days, domain controllers excluded)."
            : $"LAPS manages {coverage}% of {members.Count} active member computers (signed in within the last {ActiveWithinDays} days, domain controllers excluded).";
        return result;
    }

    /// <summary>
    /// Computer objects that are not real machines (the Entra Seamless SSO account has no local administrator).
    /// </summary>
    internal static bool IsServiceObject(ComputerAccountInfo computer) =>
        computer.Name.TrimEnd('$').Equals("AZUREADSSOACC", StringComparison.OrdinalIgnoreCase);
}
