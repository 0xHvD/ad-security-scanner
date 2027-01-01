using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0618 – protection of credentials in LSASS by policy: LSA protection (RunAsPPL), Credential Guard and WDigest.
/// </summary>
public sealed class LsassProtectionPolicyCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0618",
        Title: "LSASS Protections Not Enforced by Policy",
        Category: "Group Policy",
        Description: "Checks whether Group Policy enables LSA protection and Credential Guard domain-wide and whether WDigest clear-text caching is switched on.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Enable 'Configure LSASS to run as a protected process' (RunAsPPL = 1 or 2) and Credential Guard ('Turn On Virtualization Based Security', Credential Guard configuration) on all supported computers, starting with administrative workstations and servers, and make sure WDigest UseLogonCredential is 0.",
            TechnicalBackground = "Tools such as Mimikatz read credentials from the memory of the LSASS process. LSA protection stops unsigned code from opening the process, Credential Guard moves secrets into a virtualization-isolated process, and WDigest caching would keep clear-text passwords in memory.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var wdigest in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.WDigest, "UseLogonCredential").Where(v => v.Value.Number == 1))
        {
            failures.Add($"WDigest clear-text credential caching is enabled via {PolicyValues.Source(wdigest)}");
        }

        var ppl = policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.LsaPolicy, "RunAsPPL")
            .Concat(policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.Lsa, "RunAsPPL"))
            .ToList();
        foreach (var disabled in ppl.Where(v => v.Value.Number == 0))
        {
            failures.Add($"LSA protection is explicitly disabled (RunAsPPL = 0) via {PolicyValues.Source(disabled)}");
        }

        var domainPpl = policy.ForDomain(PolicyHive.Machine, PolicyKeys.LsaPolicy, "RunAsPPL") ?? policy.ForDomain(PolicyHive.Machine, PolicyKeys.Lsa, "RunAsPPL");
        var domainGuard = policy.ForDomain(PolicyHive.Machine, PolicyKeys.DeviceGuard, "LsaCfgFlags");
        var pplEnabledDomain = PolicyValues.Number(domainPpl) is 1 or 2;
        // Credential Guard runs in the virtualization-based security environment: the flag alone does not start it
        var vbsEnabledDomain = PolicyValues.Number(policy.ForDomain(PolicyHive.Machine, PolicyKeys.DeviceGuard, "EnableVirtualizationBasedSecurity")) == 1;
        var guardEnabledDomain = PolicyValues.Number(domainGuard) is 1 or 2 && vbsEnabledDomain;

        if (!pplEnabledDomain)
        {
            var scoped = ppl.FirstOrDefault(v => v.Value.Number is 1 or 2);
            warnings.Add(scoped is null
                ? "LSA protection (RunAsPPL) is not configured by Group Policy"
                : $"LSA protection is configured only for part of the domain via {PolicyValues.Source(scoped)}, not at the domain root");
        }

        if (!guardEnabledDomain)
        {
            var scoped = policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.DeviceGuard, "LsaCfgFlags").FirstOrDefault(v => v.Value.Number is 1 or 2);
            warnings.Add(scoped is null
                ? "Credential Guard (LsaCfgFlags) is not configured by Group Policy"
                : PolicyValues.Number(domainGuard) is 1 or 2
                    ? "Credential Guard (LsaCfgFlags) is set at the domain root, but virtualization-based security (EnableVirtualizationBasedSecurity = 1) is not enabled by Group Policy"
                    : $"Credential Guard is configured only for part of the domain via {PolicyValues.Source(scoped)}, not at the domain root");
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "LSA protection and Credential Guard are enabled domain-wide.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 88) : 60;
        result.Summary = (failures.Count, warnings.Count) switch
        {
            (1, _) => "1 setting actively weakens credential protection in LSASS.",
            (> 1, _) => $"{failures.Count} settings actively weaken credential protection in LSASS.",
            (_, 1) => "1 LSASS protection is not enforced domain-wide (local configuration is not visible to Group Policy analysis).",
            _ => $"{warnings.Count} LSASS protections are not enforced domain-wide (local configuration is not visible to Group Policy analysis)."
        };
        return result;
    }
}
