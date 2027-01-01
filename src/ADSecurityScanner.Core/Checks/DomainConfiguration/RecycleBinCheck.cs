using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-1203 – the Active Directory Recycle Bin should be enabled so that deleted objects can be restored with all attributes.
/// </summary>
public sealed class RecycleBinCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-1203",
        Title: "AD Recycle Bin Not Enabled",
        Category: "Domain Configuration",
        Description: "Ensures that the Active Directory Recycle Bin optional feature is enabled in the forest.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Raise the forest functional level to at least Windows Server 2008 R2 and enable the feature: Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target <forest>. The change cannot be reverted.",
            TechnicalBackground = "Without the Recycle Bin a deleted object loses most of its attributes (including group memberships) once it becomes a tombstone, which turns accidental or malicious deletions into long recovery projects.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-"
        };

        if (!domain.IsReadable(DomainInfoParts.RecycleBin))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData ? "The optional features (Recycle Bin) could not be read." : "Domain information could not be collected.";
            return result;
        }

        if (domain.RecycleBinEnabled)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The Active Directory Recycle Bin is enabled.";
            return result;
        }

        result.AddFindingDetail(domain.ForestFunctionalLevel >= DomainInfo.FunctionalLevels.Windows2008R2
            ? "The forest functional level supports the Recycle Bin but the feature is not enabled."
            : $"The Recycle Bin needs a forest functional level of Windows 2008 R2 or higher (current: {DomainInfo.FunctionalLevels.Describe(domain.ForestFunctionalLevel)}).");
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 65);
        result.Summary = "The Active Directory Recycle Bin is not enabled.";
        return result;
    }
}
