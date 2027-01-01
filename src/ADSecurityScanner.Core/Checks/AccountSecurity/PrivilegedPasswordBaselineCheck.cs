using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0203 – privileged accounts need a stricter password baseline than ordinary users, delivered through
/// fine-grained password policies.
/// </summary>
public sealed class PrivilegedPasswordBaselineCheck : IHealthCheck
{
    private const int TargetMinimumLength = 14;
    private const int FailBelowLength = 12;
    private static readonly string[] TierZeroGroups = { "Domain Admins", "Enterprise Admins" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0203",
        Title: "Weak Password Baseline for Privileged Accounts",
        Category: "Account Security",
        Description: "Verifies that Domain Admins and Enterprise Admins are covered by a password policy with at least 14 characters.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domainPolicy = await adapter.GetPasswordPolicyAsync(cancellationToken);
        var policies = await adapter.GetFineGrainedPasswordPoliciesAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = $"Create a fine-grained password policy with a minimum length of at least {TargetMinimumLength} characters (password history 24, lockout enabled) and apply it to Domain Admins and Enterprise Admins. Prefer passphrases or smart cards for administrators.",
            TechnicalBackground = "Privileged credentials are the most valuable offline-cracking targets. A fine-grained policy raises the bar for them without forcing the same rules on all users.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#fine_grained_pswd_policy_mgmt"
        };

        var details = new List<string>
        {
            $"Domain policy: minimum length {domainPolicy.MinimumPasswordLength}"
        };

        // without the Password Settings Container "no fine-grained policy" cannot be proven: that part is reported as not assessed (AD-0204)
        var policiesReadable = !adapter.CollectionWarnings.Any(w => w.StartsWith(ADSecurityScanner.Core.Adapters.SystemDirectoryServicesAdapter.FineGrainedPoliciesUnreadable, StringComparison.Ordinal));
        var policyLines = new List<string>();

        var gaps = new List<string>();
        var worst = int.MaxValue; // only the lengths that actually apply to the groups count, not the domain default they replace
        foreach (var group in TierZeroGroups)
        {
            var covering = policies
                .Where(p => p.AppliesTo.Contains(group, StringComparer.OrdinalIgnoreCase))
                .OrderBy(p => p.Precedence)
                .FirstOrDefault();
            var effective = covering?.MinimumPasswordLength ?? domainPolicy.MinimumPasswordLength;
            details.Add(covering is null
                ? $"{group}: minimum length {effective} (domain policy)"
                : $"{group}: minimum length {effective} (fine-grained policy {covering.Name})");
            policyLines.Add(covering is not null
                ? $"Fine-grained password policy for {group}: {covering.Name}"
                : policiesReadable
                    ? $"Fine-grained password policy for {group}: none assigned"
                    : $"Fine-grained password policy for {group}: not assessed, the Password Settings Container could not be read (see AD-0204)");
            worst = Math.Min(worst, effective);
            if (effective < TargetMinimumLength)
            {
                gaps.Add(group);
            }
        }

        foreach (var detail in details.Concat(policyLines))
        {
            result.AddFindingDetail(detail);
        }

        if (!policiesReadable)
        {
            result.Assessment = CheckAssessment.Partial;
        }

        if (gaps.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = policiesReadable
                ? $"Domain Admins and Enterprise Admins require at least {TargetMinimumLength} characters."
                : $"Domain Admins and Enterprise Admins require at least {TargetMinimumLength} characters through the domain policy; their fine-grained password policies could not be assessed (see AD-0204).";
            return result;
        }

        result.AffectedCount = gaps.Count;
        result.Outcome = worst < FailBelowLength ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = result.Outcome == CheckOutcome.Fail ? CheckHelpers.CvssRisk(Definition, 74) : 50;
        result.Summary = $"{string.Join(" and ", gaps)} are below the {TargetMinimumLength}-character baseline (weakest policy: {worst}).";
        return result;
    }
}
