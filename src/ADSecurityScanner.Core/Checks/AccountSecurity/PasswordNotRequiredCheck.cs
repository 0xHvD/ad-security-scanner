using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0207 - surfaces enabled accounts configured without a password requirement.
/// </summary>
public sealed class PasswordNotRequiredCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0207",
        Title: "Password Not Required",
        Category: "Account Security",
        Description: "Detects enabled accounts configured with the 'password not required' flag.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Force password requirements on all interactive accounts. For service principals, convert them to managed service accounts or rotate credentials regularly.",
            TechnicalBackground = "Accounts that do not require passwords can be abused without authentication, enabling trivial privilege escalation.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/accounts-domain-member-passwords-must-meet-complexity-requirements"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user metadata returned by the adapter.";
            return result;
        }

        var misconfiguredAccounts = users
            .Where(user => user.Enabled && user.PasswordNotRequired)
            .OrderByDescending(user => user.IsServiceAccount)
            .ThenBy(user => user.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (misconfiguredAccounts.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "All enabled accounts enforce a password requirement.";
            return result;
        }

        result.ListAllObjects(misconfiguredAccounts.Select(a => a.SamAccountName));
        foreach (var account in misconfiguredAccounts.Take(20))
        {
            var type = account.IsServiceAccount ? "service account" : "user account";
            result.AddFindingDetail($"{account.SamAccountName} ({type})");
        }

        if (misconfiguredAccounts.Count > 20)
        {
            result.AddFindingDetail($"... {misconfiguredAccounts.Count - 20} additional accounts truncated");
        }

        var includesUserAccounts = misconfiguredAccounts.Any(account => !account.IsServiceAccount);

        result.AffectedCount = misconfiguredAccounts.Count;
        result.Outcome = includesUserAccounts ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = includesUserAccounts ? 95 : 70;
        result.Summary = includesUserAccounts
            ? "User accounts exist that do not require passwords."
            : "Service accounts exist that do not require passwords.";

        return result;
    }
}
