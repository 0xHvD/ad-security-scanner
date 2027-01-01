using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0405 – the built-in Guest account (RID 501) has to stay disabled.
/// </summary>
public sealed class GuestAccountCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0405",
        Title: "Built-in Guest Account Enabled",
        Category: "Domain Configuration",
        Description: "Ensures that the built-in Guest account of the domain is disabled.",
        Severity: CheckSeverity.Medium)
    {
        // Scanner estimate: the risk packs contain no entry for this check yet.
        CvssScore = 5.3m,
        CvssVector = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        ExtendedDescription = "The Guest account is a shared, non-personal identity that exists in every domain and is disabled by default. When it is enabled, anybody who knows its (usually empty) password can authenticate without a personal account, and the resulting activity cannot be attributed to a person.",
        MitigationGuidance = "1. Identify the account by its well-known RID 501 (it may have been renamed).\n2. Disable it (`Disable-ADAccount`) and verify that no application depends on it.\n3. Remove it from every group other than Domain Guests and alert on any change of its enabled state."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Disable the Guest account and monitor its state.",
            TechnicalBackground = "An enabled Guest account gives unauthenticated-style access with a shared identity and defeats accountability.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-default-user-accounts"
        };

        if (!domain.IsReadable(DomainInfoParts.Guest))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData ? "The Guest account could not be read." : "Domain information could not be collected.";
            return result;
        }

        if (!domain.GuestAccountEnabled)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The Guest account is disabled.";
            return result;
        }

        result.AddFindingDetail($"The built-in Guest account (RID 501) of {domain.DomainName} is enabled.");
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 53);
        result.Summary = "The built-in Guest account is enabled.";
        return result;
    }
}
