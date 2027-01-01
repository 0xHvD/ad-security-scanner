using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0601 – unsupported domain controller operating systems and low domain/forest functional levels.
/// </summary>
public sealed class ObsoleteDomainControllerCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0601",
        Title: "Obsolete Domain Controller OS and Functional Levels",
        Category: "Operations",
        Description: "Detects domain controllers on unsupported Windows Server versions and domain/forest functional levels that lack current security features.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Build new domain controllers on a supported Windows Server version, move the FSMO roles, demote the old controllers and then raise the domain and forest functional levels.",
            TechnicalBackground = "Domain controllers on unsupported systems receive no security fixes. Functional levels gate features: AES and DFSR (2008), the Recycle Bin (2008 R2), claims and compound authentication (2012), Protected Users and authentication policies (2012 R2), PIM trusts (2016).",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/active-directory-functional-levels"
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
                var entry = OperatingSystemLifecycle.Find(dc.OperatingSystem);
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

        if (domain.HasData)
        {
            assessed = true;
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
        }

        if (!assessed)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Neither domain nor domain controller data could be collected.";
            return result;
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Domain controllers run supported systems and the functional levels are current.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 90) : 55;
        result.Summary = $"Domain controller and functional level findings: {failures.Count} unsupported, {warnings.Count} outdated.";
        return result;
    }
}
