using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>AD-0630 – domain and forest functional levels that lack current security features.</summary>
public sealed class FunctionalLevelCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0630",
        Title: "Low Domain and Forest Functional Levels",
        Category: "Operations",
        Description: "Detects domain and forest functional levels that lack current security features.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 6.5m,
        ExtendedDescription = "The functional level decides which security features of Active Directory are available. A low level stays in place after the last old domain controller is gone until somebody raises it.",
        MitigationGuidance = "Check that all domain controllers run a suitable Windows Server version and that the replication works. Raise the domain functional level first and then the forest functional level."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Replace domain controllers that block a higher level, then raise the domain functional level and the forest functional level.",
            TechnicalBackground = "Functional levels gate features: AES and DFSR (2008), the Recycle Bin (2008 R2), claims and compound authentication (2012), Protected Users and authentication policies (2012 R2), PIM trusts (2016).",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/active-directory-functional-levels"
        };

        if (!domain.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The functional levels could not be collected.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var (scope, level) in new[] { ("Domain", domain.DomainFunctionalLevel), ("Forest", domain.ForestFunctionalLevel) })
        {
            var text = $"{scope} functional level {DomainInfo.FunctionalLevels.Describe(level)}";
            if (level < DomainInfo.FunctionalLevels.Windows2008R2)
            {
                failures.Add($"{text} (no Recycle Bin, outdated replication and Kerberos features)");
            }
            else if (level < DomainInfo.FunctionalLevels.Windows2012R2)
            {
                warnings.Add($"{text} (no Protected Users group or authentication policies)");
            }
        }

        return result.Conclude(failures, warnings, "The domain and forest functional levels are current.", (f, w) => $"Functional levels: {f} too low, {w} outdated.", warningRisk: 55);
    }
}
