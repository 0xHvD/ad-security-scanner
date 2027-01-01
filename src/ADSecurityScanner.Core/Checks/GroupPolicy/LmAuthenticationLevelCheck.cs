using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0605 – LAN Manager authentication level as enforced by Group Policy. The levels are documented in the
/// Microsoft article "Network security: LAN Manager authentication level".
/// </summary>
public sealed class LmAuthenticationLevelCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0605",
        Title: "LM and NTLMv1 Are Not Refused",
        Category: "Infrastructure Security",
        Description: "Evaluates the effective LAN Manager authentication level of domain controllers and domain members.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "The LAN Manager authentication level decides which NTLM versions a computer sends and accepts. LM and NTLMv1 use outdated cryptography. Only level 5 on the domain controllers refuses both.",
        MitigationGuidance = "Find the systems that still use NTLMv1 in the logon events (4624, package name NTLM V1) and update them. Then set level 5 by Group Policy, first on a pilot group and then on all systems.",
        DetectionGuidance = "The value LmCompatibilityLevel is read from the Group Policies that apply to the domain controllers and to the domain.",
        ValidationSteps = "Run gpresult /h on a domain controller and check that LmCompatibilityLevel is 5.",
        RiskAndImpact = "An attacker who records an LM or NTLMv1 logon can calculate the password hash from it and log on as this user. If domain controllers still accept these versions, an attacker can also force a system to use them."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM & NTLM' (5) on domain controllers and at least level 3 everywhere. Check the use of NTLMv1 in the logon events (4624) first.",
            TechnicalBackground = "LM and NTLMv1 responses can be cracked offline within minutes.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        // LAN Manager authentication level
        var dcLevel = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Lsa, "LmCompatibilityLevel");
        var clientLevel = policy.ForDomain(PolicyHive.Machine, PolicyKeys.Lsa, "LmCompatibilityLevel");
        switch (PolicyValues.Number(dcLevel))
        {
            case null:
                warnings.Add("Domain controllers: " + PolicyValues.Describe("LmCompatibilityLevel", dcLevel) + " (the operating-system default of 3 still accepts LM and NTLMv1)");
                break;
            case < 3:
                failures.Add("Domain controllers: " + PolicyValues.Describe("LmCompatibilityLevel", dcLevel) + " (LM/NTLMv1 responses are sent and accepted)");
                break;
            case < 5:
                warnings.Add("Domain controllers: " + PolicyValues.Describe("LmCompatibilityLevel", dcLevel) + " (set 5 to refuse LM and NTLMv1)");
                break;
        }

        if (PolicyValues.Number(clientLevel) is < 3)
        {
            failures.Add("Domain members: " + PolicyValues.Describe("LmCompatibilityLevel", clientLevel) + " (clients send LM/NTLMv1)");
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Domain controllers refuse LM and NTLMv1, and no policy lets domain members send them.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 93) : 60;
        result.Summary = $"LAN Manager authentication level: {failures.Count} insecure, {warnings.Count} not enforced.";
        return result;
    }
}
