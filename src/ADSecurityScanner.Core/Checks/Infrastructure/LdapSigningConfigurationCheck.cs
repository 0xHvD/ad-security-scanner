using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0604 - verify LDAP signing and channel binding are enforced.
/// </summary>
public sealed class LdapSigningConfigurationCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0604",
        Title: "LDAP Signing and Channel Binding",
        Category: "Infrastructure Security",
        Description: "Ensures LDAP signing and channel binding are enforced on domain controllers.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var settings = await adapter.GetLdapSecuritySettingsAsync(cancellationToken);
        var discovery = await adapter.GetLdapClientDiscoveryStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Set the LDAP server signing requirement to 'Require signing' and enable channel binding tokens on all domain controllers.",
            TechnicalBackground = "Unsigned or unbound LDAP traffic can be intercepted or modified, leading to credential abuse.",
            BestPracticeReference = "https://support.microsoft.com/topic/2020-ldap-changes-and-security-hardening-6b3ba5f2-08a5-348e-9b96-1c4ce83a2723"
        };

        if (!settings.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Neither the Group Policy settings nor the domain controllers could be read, so the LDAP signing and channel binding state is unknown.";
            if (!string.IsNullOrWhiteSpace(settings.Detail))
            {
                result.AddFindingDetail(settings.Detail);
            }

            return result;
        }

        var issues = new List<string>();

        // the policy can require signing while domain controllers still accept unsigned binds: then the policy does not take effect
        var policyNotEffective = settings.SigningRequiredByPolicy && settings.AcceptingUnsignedBinds > 0;
        if (!settings.LdapSigningRequired)
        {
            issues.Add("LDAP signing is not enforced on domain controllers.");
        }
        else if (policyNotEffective)
        {
            issues.Add(settings.AcceptingUnsignedBinds == 1
                ? "LDAP signing is required by Group Policy, but 1 domain controller accepts unsigned binds."
                : $"LDAP signing is required by Group Policy, but {settings.AcceptingUnsignedBinds} domain controllers accept unsigned binds.");
        }

        if (!settings.LdapChannelBindingEnabled)
        {
            issues.Add("LDAP channel binding tokens are not required.");
        }

        if (!string.IsNullOrWhiteSpace(settings.Detail))
        {
            result.AddFindingDetail(settings.Detail);
        }

        if (discovery.HasData)
        {
            foreach (var issue in discovery.UnsignedBinds.Take(15))
            {
                result.AddFindingDetail($"Unsigned bind client: {issue.Client} ({issue.Detail ?? issue.Issue})");
            }

            if (discovery.UnsignedBinds.Count > 15)
            {
                result.AddFindingDetail($"... {discovery.UnsignedBinds.Count - 15} additional unsigned clients");
            }

            foreach (var issue in discovery.MissingChannelBinding.Take(15))
            {
                result.AddFindingDetail($"Missing channel binding: {issue.Client} ({issue.Detail ?? issue.Issue})");
            }

            if (discovery.MissingChannelBinding.Count > 15)
            {
                result.AddFindingDetail($"... {discovery.MissingChannelBinding.Count - 15} additional clients missing channel binding");
            }

            if (!string.IsNullOrWhiteSpace(discovery.Detail))
            {
                result.AddFindingDetail(discovery.Detail);
            }

            if (discovery.UnsignedBinds.Count > 0 || discovery.MissingChannelBinding.Count > 0)
            {
                issues.Add("LDAP discovery found clients requiring remediation before enforcement.");
            }
        }
        else
        {
            result.AddFindingDetail("LDAP discovery telemetry not available; unable to list non-compliant clients.");
        }

        if (issues.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "LDAP signing and channel binding are enabled.";
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = 90;
        var parts = new List<string>();
        if (policyNotEffective)
        {
            var who = (settings.AcceptingUnsignedBinds, settings.ProbedControllers) switch
            {
                (2, 2) => "both domain controllers accept",
                (1, 1) => "the only domain controller accepts",
                (var a, var p) when a == p => $"all {a} domain controllers accept",
                (1, var p) => $"1 of {p} domain controllers accepts",
                (var a, var p) => $"{a} of {p} domain controllers accept"
            };
            parts.Add($"the signing requirement is set by Group Policy, but {who} unsigned binds in the test");
        }
        else if (!settings.LdapSigningRequired)
        {
            parts.Add("LDAP signing is not required");
        }

        if (!settings.LdapChannelBindingEnabled)
        {
            parts.Add("channel binding is not enforced");
        }

        if (issues.Contains("LDAP discovery found clients requiring remediation before enforcement."))
        {
            parts.Add("clients that need remediation before enforcement were found");
        }

        result.Summary = parts.Count == 0 ? "LDAP hardening is incomplete." : $"LDAP hardening is incomplete: {string.Join("; ", parts)}.";
        if (policyNotEffective)
        {
            // the recommendation must explain why the configured policy does not take effect instead of asking to configure it
            result.Remediation = "Check why the signing requirement set by Group Policy (\"Require signing\") does not take effect on the domain controllers (application of the policy, a different local setting). Then identify and fix non-compliant clients through event 2889 and afterwards set channel binding tokens to \"Always\" on all domain controllers.";
        }

        return result;
    }
}
