using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0601 – unsupported domain controller operating systems.
/// </summary>
public sealed class ObsoleteDomainControllerCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0601",
        Title: "Obsolete Domain Controller Operating Systems",
        Category: "Operations",
        Description: "Detects domain controllers on unsupported Windows Server versions.",
        Severity: CheckSeverity.High)
    {
        ExtendedDescription = "When the support of a Windows Server version ends, Microsoft publishes no more security updates for it. Vulnerabilities that are found later stay open on this domain controller for good.",
        MitigationGuidance = "Set up a new domain controller on a supported version instead of an in-place upgrade. Move the FSMO roles, check replication and DNS, then demote the old controller and remove it.",
        DetectionGuidance = "The operating system is read from the attribute operatingSystem of the computer objects of the domain controllers.",
        ValidationSteps = "Run Get-ADDomainController -Filter * and check that every controller has a supported operating system.",
        RiskAndImpact = "Attackers can use known vulnerabilities reliably, because no update closes them. A compromised domain controller means the compromise of the whole domain."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Build new domain controllers on a supported Windows Server version, move the FSMO roles and demote the old controllers.",
            TechnicalBackground = "Domain controllers on unsupported systems receive no security fixes.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/get-started/windows-server-release-info"
        };

        var failures = new List<string>();
        var warnings = new List<string>();
        var assessed = false;
        var now = DateTime.UtcNow;

        var controllers = computers.Where(c => c.IsDomainController).ToList();
        if (controllers.Count > 0)
        {
            assessed = true;
            foreach (var dc in controllers.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
            {
                var entry = OperatingSystemLifecycle.Find(dc.OperatingSystem, dc.OperatingSystemVersion);
                if (entry is null)
                {
                    continue;
                }

                switch (OperatingSystemLifecycle.StateAt(entry, now))
                {
                    case SupportState.Unsupported:
                        failures.Add($"{dc.Name}: {entry.Family} (support ended {entry.EndOfSupport:yyyy-MM-dd})");
                        break;
                    case SupportState.EndingSoon:
                        warnings.Add($"{dc.Name}: {entry.Family} (support ends {entry.EndOfSupport:yyyy-MM-dd})");
                        break;
                }
            }
        }

        if (!assessed)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No domain controller data could be collected.";
            return result;
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Domain controllers run supported operating systems.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 90) : 55;
        result.Summary = $"Domain controller operating systems: {failures.Count} unsupported, {warnings.Count} with support ending soon.";
        return result;
    }
}
