using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0613 – Security Options that permit anonymous (null session) enumeration and access on the domain controllers.
/// </summary>
public sealed class AnonymousAccessPolicyCheck : IHealthCheck
{
    private static readonly string[] DomainControllerPipes = { "LSARPC", "NETLOGON", "SAMR" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0613",
        Title: "Anonymous / Null Session Access Allowed",
        Category: "Infrastructure Security",
        Description: "Detects policies that allow anonymous enumeration of accounts and shares or give Everyone permissions to anonymous users.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Enable 'Network access: Do not allow anonymous enumeration of SAM accounts' and 'of SAM accounts and shares', disable 'Network access: Let Everyone permissions apply to anonymous users', enable 'Network access: Restrict anonymous access to Named Pipes and Shares' and empty the NullSessionPipes/NullSessionShares lists.",
            TechnicalBackground = "A null session is an SMB/RPC connection without credentials. When it is allowed, anyone with network access can list users, groups and shares of the domain controller, which is the starting point for password spraying and targeted attacks.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-access-let-everyone-permissions-apply-to-anonymous-users"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        var everyone = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Lsa, "EveryoneIncludesAnonymous");
        if (PolicyValues.Number(everyone) == 1)
        {
            failures.Add(PolicyValues.Describe("EveryoneIncludesAnonymous", everyone) + " (Everyone permissions apply to anonymous users)");
        }

        var samEnumeration = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Lsa, "RestrictAnonymousSAM");
        if (PolicyValues.Number(samEnumeration) == 0)
        {
            failures.Add(PolicyValues.Describe("RestrictAnonymousSAM", samEnumeration) + " (anonymous enumeration of SAM accounts is allowed)");
        }

        var nullSessions = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.LanmanServer, "RestrictNullSessAccess");
        if (PolicyValues.Number(nullSessions) == 0)
        {
            failures.Add(PolicyValues.Describe("RestrictNullSessAccess", nullSessions) + " (null sessions may access named pipes and shares)");
        }

        var restrictAnonymous = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Lsa, "RestrictAnonymous");
        if (PolicyValues.Number(restrictAnonymous) == 0)
        {
            warnings.Add(PolicyValues.Describe("RestrictAnonymous", restrictAnonymous) + " (anonymous enumeration of shares is allowed)");
        }

        foreach (var list in new[] { "NullSessionPipes", "NullSessionShares" })
        {
            var value = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.LanmanServer, list);
            // the three pipes of a domain controller (LSARPC, NETLOGON, SAMR) are what the CIS benchmark asks for: only others are questionable
            var entries = (value?.Value.Text ?? string.Empty).Split(new[] { '|', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(e => list != "NullSessionPipes" || !DomainControllerPipes.Contains(e, StringComparer.OrdinalIgnoreCase))
                .ToList();
            if (entries.Count > 0)
            {
                warnings.Add($"{list} = {string.Join("|", entries)} via {PolicyValues.Source(value!)} (accessible without authentication)");
            }
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No policy permits anonymous access to the domain controllers.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 53) : 45;
        result.Summary = $"Anonymous-access settings: {failures.Count} insecure, {warnings.Count} questionable.";
        return result;
    }
}
