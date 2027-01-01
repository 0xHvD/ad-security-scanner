using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0108 – ms-DS-MachineAccountQuota should be 0 so that standard users cannot join arbitrary computers to the domain.
/// </summary>
public sealed class MachineAccountQuotaCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0108",
        Title: "MachineAccountQuota Not Reduced",
        Category: "Domain Configuration",
        Description: "Detects domains where authenticated users may create computer accounts (ms-DS-MachineAccountQuota greater than 0).",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set ms-DS-MachineAccountQuota to 0 on the domain object and delegate the 'Create Computer objects' right only to the dedicated join operators or provisioning tooling.",
            TechnicalBackground = "By default every authenticated user may join up to 10 computers to the domain. Attackers use these attacker-controlled computer accounts as a foothold for delegation, relay and resource-based constrained delegation attacks.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/identity/default-workstation-numbers-join-domain"
        };

        if (!domain.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Domain information could not be collected.";
            return result;
        }

        if (domain.MachineAccountQuota <= 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "MachineAccountQuota is 0; standard users cannot create computer accounts.";
            return result;
        }

        result.AddFindingDetail($"ms-DS-MachineAccountQuota = {domain.MachineAccountQuota}");
        result.AffectedCount = 1;
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 85);
        result.Summary = $"Authenticated users can join up to {domain.MachineAccountQuota} computers to the domain.";
        return result;
    }
}
