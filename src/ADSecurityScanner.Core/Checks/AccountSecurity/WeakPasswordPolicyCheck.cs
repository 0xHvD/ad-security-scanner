using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0201 – assesses the default domain password policy against current guidance (NIST SP 800-63B, BSI, Microsoft baselines):
/// length, history, minimum age, complexity and reversible encryption, and forced periodic rotation. Forced rotation is no longer
/// recommended: it leads to predictable passwords (Password1 → Password2). Passwords should be changed when there is a reason, such
/// as a suspected compromise, or at a long interval; the risk is covered by length, MFA or passwordless sign-in and a password manager.
/// </summary>
public sealed class WeakPasswordPolicyCheck : IHealthCheck
{
    public const int RecommendedMinimumLength = 14;
    public const int RecommendedPasswordHistory = 24;
    public static readonly TimeSpan RecommendedMinimumPasswordAge = TimeSpan.FromDays(1);

    /// <summary>
    /// A maximum age other than zero makes passwords expire on a schedule. Current guidance (NIST SP 800-63B, Microsoft security baselines)
    /// recommends event-based changes instead; the value is reported as it is, without a target value, and never turns the result into a failure.
    /// Zero means "passwords never expire", the recommended state.
    /// </summary>
    internal static bool ExpiresOnSchedule(TimeSpan maximumAge) => maximumAge != TimeSpan.Zero;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0201",
        Title: "Weak Password Policy (Default Domain Policy)",
        Category: "Account Security",
        Description: "Evaluates the default domain password policy against current guidance (length ≥14, history ≥24, minimum age ≥1 day, complexity, no reversible encryption) and reports a time-based password expiry with its value, because NIST SP 800-63B and the Microsoft security baselines no longer recommend it.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPasswordPolicyAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Align the Default Domain Policy with the company standards and the Microsoft security baselines: password length at least 14 characters (administrators see AD-0203), password history 24, complexity enforced, minimum password age at least 1 day. Check passwords against compromised and obvious passwords (for example Microsoft Entra Password Protection with a custom banned-password list). Change passwords on events instead of on a schedule: on suspicion of a compromise, after security incidents and on changes of role or staff. Expiry or regular rotation applies only to service accounts without gMSA. Use multi-factor authentication or passwordless sign-in (FIDO2 security keys, Windows Hello for Business), first for privileged access, and provide users and administrators with a password manager. For privileged groups add fine-grained password policies, assigned to one group per tier; for Tier 0 that group contains only the break-glass admins and the Tier 0 group.",
            TechnicalBackground = "Weak password policies reduce resistance to brute-force attacks and credential spray campaigns. Attackers routinely exploit low minimum length or short history to rotate through previously compromised passwords. Time-based expiry does not help: users pick predictable variations of the old password. Passwords are protected better by length, a check against compromised passwords, multi-factor or passwordless sign-in and a password manager.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/password-policy"
        };

        // deviations that weaken the policy; the advisory about rotation is kept apart so that it never turns a result into a failure
        var issues = new List<string>();

        if (policy.MinimumPasswordLength < RecommendedMinimumLength)
        {
            issues.Add($"Minimum length is {policy.MinimumPasswordLength}, below recommended {RecommendedMinimumLength} characters.");
        }

        if (policy.PasswordHistory < RecommendedPasswordHistory)
        {
            issues.Add($"Password history is {policy.PasswordHistory}, recommended ≥ {RecommendedPasswordHistory}.");
        }

        if (policy.MinimumPasswordAge < RecommendedMinimumPasswordAge)
        {
            issues.Add($"Minimum password age is {policy.MinimumPasswordAge.TotalHours:0} hours, which allows immediate reuse of previous passwords.");
        }

        if (!policy.ComplexityEnabled)
        {
            issues.Add("Password complexity is disabled.");
        }

        if (policy.ReversibleEncryptionEnabled)
        {
            issues.Add("Reversible encryption is enabled, exposing password equivalents.");
        }

        var rotation = ExpiresOnSchedule(policy.MaximumPasswordAge);
        if (issues.Count == 0 && !rotation)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The Default Domain Policy follows the recommended values: long passwords, history, complexity and no time-based expiry.";
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        if (rotation)
        {
            result.AddFindingDetail($"The maximum password age is {policy.MaximumPasswordAge.TotalDays:0} days: passwords expire on a schedule. NIST SP 800-63B and the Microsoft security baselines no longer recommend time-based password changes.");
            result.TextValues["maxAge"] = policy.MaximumPasswordAge.TotalDays.ToString("0", System.Globalization.CultureInfo.InvariantCulture);
        }

        result.Outcome = issues.Count > 2 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = issues.Count > 2 ? 70 : issues.Count > 0 ? 55 : 35;
        var points = issues.Count + (rotation ? 1 : 0);
        result.Summary = points == 1
            ? "The password policy of the domain (Default Domain Policy) deviates from the recommended values in 1 point."
            : $"The password policy of the domain (Default Domain Policy) deviates from the recommended values in {points} points.";
        if (issues.Count > 0)
        {
            result.TextValues.Remove("maxAge");   // the reviewed summary covers only the expiry
        }
        return result;
    }
}
