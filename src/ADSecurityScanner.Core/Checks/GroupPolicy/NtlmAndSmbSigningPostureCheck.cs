using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0605 – LAN Manager authentication level and SMB signing as enforced by Group Policy. The levels are documented in the
/// Microsoft article "Network security: LAN Manager authentication level".
/// </summary>
public sealed class NtlmAndSmbSigningPostureCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0605",
        Title: "Weak NTLM Posture and SMB Signing Not Required",
        Category: "Infrastructure Security",
        Description: "Evaluates the effective LAN Manager authentication level and the SMB signing requirements for domain controllers and domain members.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM & NTLM' (5) on domain controllers and at least level 3 everywhere, and require SMB signing ('Microsoft network server/client: Digitally sign communications (always)') on all domain controllers, servers and clients. Roll out in audit mode first.",
            TechnicalBackground = "LM and NTLMv1 responses can be cracked or relayed within minutes. Without required SMB signing an attacker in the network path can relay captured authentication to servers and domain controllers and act with the victim's rights.",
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
        var passes = 0;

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
            default:
                passes++;
                break;
        }

        if (PolicyValues.Number(clientLevel) is < 3)
        {
            failures.Add("Domain members: " + PolicyValues.Describe("LmCompatibilityLevel", clientLevel) + " (clients send LM/NTLMv1)");
        }
        else
        {
            passes++;
        }

        // SMB signing
        var serverDc = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.LanmanServer, "RequireSecuritySignature");
        var serverMembers = policy.ForDomain(PolicyHive.Machine, PolicyKeys.LanmanServer, "RequireSecuritySignature");
        var client = policy.ForDomain(PolicyHive.Machine, PolicyKeys.LanmanWorkstation, "RequireSecuritySignature");
        Evaluate("SMB server signing on domain controllers", serverDc, notConfiguredIsFailure: false);
        Evaluate("SMB server signing on domain members", serverMembers, notConfiguredIsFailure: false);
        Evaluate("SMB client signing", client, notConfiguredIsFailure: false);

        void Evaluate(string label, EffectivePolicyValue? value, bool notConfiguredIsFailure)
        {
            switch (PolicyValues.Number(value))
            {
                case 1:
                    passes++;
                    break;
                case null:
                    (notConfiguredIsFailure ? failures : warnings).Add($"{label}: not required by Group Policy (the operating-system default does not guarantee signing)");
                    break;
                default:
                    failures.Add($"{label}: {PolicyValues.Describe("RequireSecuritySignature", value)} (signing is explicitly not required)");
                    break;
            }
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Only NTLMv2 is used, and SMB signing is enforced.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 93) : 60;
        result.Summary = $"NTLM and SMB signing settings: {failures.Count} insecure, {warnings.Count} not enforced.";
        return result;
    }
}
