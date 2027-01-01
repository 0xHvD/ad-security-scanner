using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0205 – reversible password encryption in the domain policy, in fine-grained policies or on individual accounts.
/// </summary>
public sealed class ReversibleEncryptionCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0205",
        Title: "Reversible Password Encryption Enabled",
        Category: "Account Security",
        Description: "Detects reversible password storage in the domain password policy, fine-grained policies and per-account flags.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var policy = await adapter.GetPasswordPolicyAsync(cancellationToken);
        var policies = await adapter.GetFineGrainedPasswordPoliciesAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Disable 'Store passwords using reversible encryption' in the domain policy and in every fine-grained policy, clear the per-account flag, and reset the passwords of affected accounts so that the reversible copy is replaced.",
            TechnicalBackground = "With reversible encryption the directory stores a value from which the clear-text password can be recovered. Anyone who can read the directory database or replicate secrets obtains usable passwords instead of hashes.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption"
        };

        var details = new List<string>();
        if (policy.ReversibleEncryptionEnabled)
        {
            details.Add("The domain password policy stores passwords with reversible encryption.");
        }

        details.AddRange(policies.Where(p => p.ReversibleEncryptionEnabled)
            .Select(p => $"Fine-grained policy {p.Name} stores passwords with reversible encryption (applies to {string.Join(", ", p.AppliesTo)})."));
        details.AddRange(users.Where(u => u.Enabled && u.PasswordReversibleEncryption)
            .OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .Select(u => $"{u.SamAccountName}: ENCRYPTED_TEXT_PASSWORD_ALLOWED is set."));

        if (details.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Reversible password encryption is not enabled.";
            return result;
        }

        result.AddDetails(details);
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 96);
        result.Summary = details.Count == 1 ? "1 reversible password storage setting found." : $"{details.Count} reversible password storage settings found.";
        return result;
    }
}
