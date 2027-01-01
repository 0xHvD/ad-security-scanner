using System.Globalization;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0202 – the domain account lockout policy: without a lockout threshold every account can be attacked with unlimited
/// password guesses, and a threshold that is too high or a window that is too short leaves the same room for password spraying.
/// </summary>
public sealed class AccountLockoutPolicyCheck : IHealthCheck
{
    /// <summary>Highest lockout threshold that still limits password spraying (Microsoft security baseline: 10).</summary>
    public const int MaximumRecommendedThreshold = 10;

    /// <summary>Shortest lockout duration and observation window that still slow an attacker down (CIS and Microsoft baselines: 15 minutes).</summary>
    public static readonly TimeSpan MinimumRecommendedInterval = TimeSpan.FromMinutes(15);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0202",
        Title: "Account Lockout Policy Missing or Weak",
        Category: "Account Security",
        Description: "Checks that the domain locks accounts after a limited number of failed sign-ins (threshold 1-10) for at least 15 minutes and counts failures over at least 15 minutes.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.4m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        MitreAttackTechniques = new[] { "T1110.001", "T1110.003" },
        ExtendedDescription = "The account lockout policy of the domain decides how many wrong passwords an attacker may try against an account. With the default threshold of 0 accounts are never locked: a password can be guessed without limit and a single common password can be sprayed over every account of the domain. A threshold that is high, a short lockout duration or a short observation window each give the attacker the same room again, because the counter restarts before it matters.",
        MitigationGuidance = "1. Set the account lockout threshold to a value between 5 and 10 in the Default Domain Policy (Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Account Lockout Policy).\n2. Set the lockout duration and the reset time of the counter to at least 15 minutes.\n3. Keep the break-glass accounts reachable by other means and watch the lockout events (4740) on the domain controllers.\n4. Add smart-card or MFA sign-in for administrators; lockout does not stop attacks that guess below the threshold.",
        ValidationSteps = "1. Run `Get-ADDefaultDomainPasswordPolicy` and read LockoutThreshold, LockoutDuration and LockoutObservationWindow.\n2. Check whether fine-grained password policies (`Get-ADFineGrainedPasswordPolicy -Filter *`) override the values for privileged accounts.",
        AdditionalReferences = new[] { "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/account-lockout-threshold", "https://attack.mitre.org/techniques/T1110/003/" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPasswordPolicyAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set an account lockout threshold of 5 to 10 failed sign-ins and a lockout duration and reset time of at least 15 minutes in the Default Domain Policy.",
            TechnicalBackground = "The values are read from the domain object (lockoutThreshold, lockoutDuration, lockOutObservationWindow). Fine-grained password policies in this version carry no lockout settings that are assessed; they can override the domain values for the accounts they apply to.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/account-lockout-threshold"
        };

        if (policy.LockoutThreshold is not int threshold)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The lockout settings of the domain could not be read.";
            return result;
        }

        if (threshold == 0)
        {
            result.AddFindingDetail("Account lockout threshold is 0: accounts are never locked, however many wrong passwords are tried.");
            result.Outcome = CheckOutcome.Fail;
            result.RiskScore = CheckHelpers.CvssRisk(Definition, 74);
            result.Summary = "Accounts are never locked after failed sign-ins; password guessing and spraying are not limited.";
            return result;
        }

        var issues = new List<string>();
        if (threshold > MaximumRecommendedThreshold)
        {
            issues.Add($"Account lockout threshold is {threshold}, above the recommended maximum of {MaximumRecommendedThreshold}.");
        }

        // a lockout duration of 0 keeps the account locked until an administrator unlocks it, which is stricter than any value
        if (policy.LockoutDuration is { } duration && duration != TimeSpan.Zero && duration < MinimumRecommendedInterval)
        {
            issues.Add($"Lockout duration is {Minutes(duration)}, shorter than the recommended {Minutes(MinimumRecommendedInterval)}.");
        }

        if (policy.LockoutObservationWindow is { } window && window < MinimumRecommendedInterval)
        {
            issues.Add($"The counter of failed sign-ins is reset after {Minutes(window)}, shorter than the recommended {Minutes(MinimumRecommendedInterval)}.");
        }

        if (issues.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"Accounts are locked after {threshold} failed sign-ins; duration and reset time follow the baseline.";
            return result;
        }

        result.AddDetails(issues);
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 50;
        result.Summary = "The account lockout policy is weaker than the recommended baseline.";
        return result;
    }

    private static string Minutes(TimeSpan value) => $"{value.TotalMinutes.ToString("0.##", CultureInfo.InvariantCulture)} minutes";
}
