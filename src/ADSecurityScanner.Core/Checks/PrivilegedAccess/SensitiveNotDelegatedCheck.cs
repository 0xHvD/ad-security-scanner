using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0704 – privileged accounts must carry "Account is sensitive and cannot be delegated" (members of Protected Users
/// are implicitly not delegable).
/// </summary>
public sealed class SensitiveNotDelegatedCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0704",
        Title: "Privileged Users Not Marked as Sensitive",
        Category: "Privileged Access",
        Description: "Detects enabled privileged accounts without the 'sensitive and cannot be delegated' flag that are not Protected Users either.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set 'Account is sensitive and cannot be delegated' (UAC NOT_DELEGATED) on every privileged account, or add the account to Protected Users.",
            TechnicalBackground = "A service that is trusted for delegation can request tickets on behalf of any user that authenticates to it - including administrators, unless the account is marked as not delegable.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview"
        };

        var privileged = users.Where(u => u.Enabled && PrivilegedAccounts.IsPrivileged(u)).ToList();
        if (privileged.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No enabled privileged accounts were returned by the adapter.";
            return result;
        }

        var delegable = privileged
            .Where(u => !u.SensitiveAndNotDelegated && !u.IsProtectedUser)
            .OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // members of Protected Users cannot be delegated even without the mark: named, but no finding
        var unmarked = privileged.Count(u => !u.SensitiveAndNotDelegated && u.IsProtectedUser);
        var note = unmarked switch
        {
            0 => string.Empty,
            1 => " 1 more account is not marked, but protected as a member of Protected Users.",
            _ => $" {unmarked} more accounts are not marked, but protected as members of Protected Users."
        };
        if (delegable.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "All privileged accounts are protected against delegation." + note;
            return result;
        }

        result.AddDetails(delegable.Select(u => $"{u.SamAccountName}: not marked as sensitive and not in Protected Users").ToList());
        result.Table = PrivilegedAccounts.ProtectionTable(delegable);
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 74);
        result.Summary = (delegable.Count == 1
            ? $"1 of {privileged.Count} privileged accounts is not marked as sensitive and can be impersonated through Kerberos delegation."
            : $"{delegable.Count} of {privileged.Count} privileged accounts are not marked as sensitive and can be impersonated through Kerberos delegation.") + note;
        return result;
    }
}
