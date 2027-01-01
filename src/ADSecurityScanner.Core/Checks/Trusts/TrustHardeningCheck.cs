using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Trusts;

/// <summary>
/// AD-0101 – SID filtering, selective authentication and TGT delegation of the trusts of the domain.
/// </summary>
public sealed class TrustHardeningCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0101",
        Title: "Trust Boundary Weakening (SID Filtering / TGT Delegation)",
        Category: "Trusts",
        Description: "Detects trusts that accept foreign SIDs, allow TGT delegation or lack selective authentication.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var trusts = await adapter.GetDomainTrustsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Enable SID filtering on external and forest trusts (netdom trust <this domain> /domain:<other domain> /quarantine:yes) unless a documented migration is running, switch off TGT delegation and enable selective authentication for trusts that only serve a few applications.",
            TechnicalBackground = "SID filtering strips foreign SIDs from tickets that cross the trust. Without it, an administrator of the trusted domain can add the SID of a privileged group of this domain to an account and take over the whole forest. TGT delegation lets servers of the trusted forest impersonate users of this forest.",
            BestPracticeReference = "https://learn.microsoft.com/openspecs/windows_protocols/ms-pac/55fc19f2-55ba-4251-8a6a-103dd7c66280"
        };

        if (trusts.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The domain has no trust relationships.";
            return result;
        }

        var failures = new List<string>();
        failures.AddRange(trusts.Where(TrustSecurity.AcceptsForeignSids)
            .Select(t => $"{t.TargetName}: SID filtering is not enforced ({t.Direction})"));
        failures.AddRange(trusts.Where(TrustSecurity.AllowsTgtDelegation)
            .Select(t => $"{t.TargetName}: TGT delegation is enabled on an inbound forest trust"));
        var warnings = trusts.Where(TrustSecurity.LacksSelectiveAuthentication)
            .Select(t => $"{t.TargetName}: selective authentication is not enabled ({t.Direction})")
            .ToList();

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = trusts.Count == 1
                ? "The only trust enforces SID filtering, has no TGT delegation and uses selective authentication."
                : $"All {trusts.Count} trusts enforce SID filtering, have no TGT delegation and use selective authentication.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 85) : 50;
        var withoutSelective = trusts.Where(TrustSecurity.LacksSelectiveAuthentication).ToList();
        var hard = failures.Count switch
        {
            0 => "no weakness of SID filtering or TGT delegation was found",
            1 => "1 weakness of SID filtering or TGT delegation was found",
            _ => $"{failures.Count} weaknesses of SID filtering or TGT delegation were found"
        };
        var selective = withoutSelective.Count switch
        {
            0 => null,
            1 => $"1 trust does not use selective authentication: {withoutSelective[0].TargetName}",
            _ => $"{withoutSelective.Count} trusts do not use selective authentication: {string.Join(", ", withoutSelective.Select(t => t.TargetName))}"
        };
        result.Summary = failures.Count == 0 ? $"{selective}; {hard}." : selective is null ? $"{hard}." : $"{hard}; {selective}.";
        result.Summary = char.ToUpperInvariant(result.Summary[0]) + result.Summary[1..];

        // the reviewed wording of the report for the common case: one trust without selective authentication and no hard weakness
        if (failures.Count == 0 && withoutSelective.Count == 1)
        {
            result.TextValues["selectiveTrust"] = withoutSelective[0].TargetName;
            result.TextValues["trustKind"] = withoutSelective[0].Direction switch
            {
                TrustDirection.Bidirectional => "two-way trust",
                TrustDirection.Inbound => "inbound trust",
                TrustDirection.Outbound => "outbound trust",
                _ => "trust"
            };
        }

        return result;
    }
}
