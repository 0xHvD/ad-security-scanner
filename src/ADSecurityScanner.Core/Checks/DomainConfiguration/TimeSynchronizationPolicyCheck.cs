using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0617 – Windows Time (W32Time) policy: phase-correction limits, redundant NTP sources and the domain time hierarchy.
/// </summary>
public sealed class TimeSynchronizationPolicyCheck : IHealthCheck
{
    /// <summary>Default of MaxPosPhaseCorrection / MaxNegPhaseCorrection in seconds (15 hours).</summary>
    private const long DefaultPhaseCorrectionSeconds = 54000;

    /// <summary>The registry value 0xFFFFFFFF disables the limit.</summary>
    private const long Unlimited = 0xFFFFFFFF;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0617",
        Title: "Time Synchronization Not Hardened",
        Category: "Domain Configuration",
        Description: "Evaluates the Windows Time policy: unlimited phase correction, single NTP source and members that bypass the domain hierarchy.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Configure the PDC emulator of the forest root domain with at least two reliable NTP sources, let all other domain controllers and members use the domain hierarchy (Type = NT5DS), and limit MaxPosPhaseCorrection/MaxNegPhaseCorrection (for example 3600 seconds) so that a faulty source cannot move the clock by hours.",
            TechnicalBackground = "Kerberos tolerates only five minutes of clock skew. An attacker who can influence the time source can break authentication or replay tickets, and a very large allowed phase correction lets a single wrong time reply shift the whole domain. Windows Time must follow the domain hierarchy so that every system agrees with the PDC emulator.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var name in new[] { "MaxPosPhaseCorrection", "MaxNegPhaseCorrection" })
        {
            foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.W32TimeConfig, name))
            {
                if (value.Value.Number is >= Unlimited)
                {
                    failures.Add($"{name} is unlimited (0xFFFFFFFF) via {PolicyValues.Source(value)}: any time reply is accepted");
                }
                else if (value.Value.Number is > DefaultPhaseCorrectionSeconds)
                {
                    warnings.Add($"{name} = {value.Value.Number} seconds via {PolicyValues.Source(value)} (more than the 15 hour default)");
                }
            }
        }

        var dcType = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.W32TimeParameters, "Type");
        var dcServers = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.W32TimeParameters, "NtpServer");
        if (string.Equals(dcType?.Value.Text, "NTP", StringComparison.OrdinalIgnoreCase))
        {
            var count = (dcServers?.Value.Text ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;
            if (count == 0)
            {
                warnings.Add($"Domain controllers use Type = NTP via {PolicyValues.Source(dcType!)} without any NtpServer configured");
            }
            else if (count == 1)
            {
                warnings.Add($"Domain controllers use a single NTP source ({dcServers!.Value.Text}) via {PolicyValues.Source(dcServers!)}; configure at least two");
            }
        }

        var domainType = policy.ForDomain(PolicyHive.Machine, PolicyKeys.W32TimeParameters, "Type");
        if (string.Equals(domainType?.Value.Text, "NTP", StringComparison.OrdinalIgnoreCase))
        {
            warnings.Add($"Domain members use Type = NTP via {PolicyValues.Source(domainType!)}: they bypass the domain time hierarchy (use NT5DS)");
        }

        var configured = policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.W32TimeParameters, "Type").Count
                         + policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.W32TimeParameters, "NtpServer").Count
                         + policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.W32TimeConfig, "MaxPosPhaseCorrection").Count
                         + policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.W32TimeConfig, "MaxNegPhaseCorrection").Count;
        var limitsCorrection = policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.W32TimeConfig, "MaxPosPhaseCorrection").Count > 0
                               && policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.W32TimeConfig, "MaxNegPhaseCorrection").Count > 0;

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = configured > 0 ? CheckOutcome.Pass : CheckOutcome.Warning;
            result.RiskScore = configured > 0 ? 0 : 35;
            result.Summary = configured > 0
                ? (limitsCorrection
                    ? "The Windows Time policy follows the domain hierarchy and limits phase correction."
                    : "The Windows Time policy follows the domain hierarchy; no complete phase-correction limit (MaxPosPhaseCorrection and MaxNegPhaseCorrection) is set.")
                : "No Group Policy governs Windows Time; the PDC emulator has to be configured locally (verify its source with w32tm /query /source).";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 59) : 45;
        result.Summary = $"Windows Time settings: {failures.Count} unsafe, {warnings.Count} questionable.";
        return result;
    }
}
