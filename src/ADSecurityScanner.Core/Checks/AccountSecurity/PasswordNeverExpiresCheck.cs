using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0206 - surfaces accounts that do not expire passwords.
/// </summary>
public sealed class PasswordNeverExpiresCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0206",
        Title: "Password Never Expires",
        Category: "Account Security",
        Description: "Identifies accounts configured with the password never expires flag.",
        Severity: CheckSeverity.High); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Re-enable password expiry for user accounts or migrate them to managed service accounts. For service accounts that cannot rotate passwords automatically, implement regular manual rotation.",
            TechnicalBackground = "Passwords that never expire become susceptible to brute-force and credential stuffing attacks over time.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/identity-protection/kerberos/validate-kerberos-overview"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user metadata returned by the directory adapter.";
            return result;
        }

        var flaggedAccounts = users
            .Where(user => user.Enabled && user.PasswordNeverExpires)
            .OrderBy(user => user.SamAccountName)
            .ToList();

        if (flaggedAccounts.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "All enabled accounts appear to require password rotation.";
            return result;
        }

        static string KindOf(UserAccountInfo account) =>
            EntraObjects.IsEntraConnectAccount(account.SamAccountName) ? "Microsoft Entra Connect account"
            : account.IsServiceAccount ? "service account" : "user account";

        foreach (var account in flaggedAccounts.Take(20))
        {
            result.AddFindingDetail($"{account.SamAccountName} ({KindOf(account)})");
        }

        var area = AuditAreaCatalog.AreaOf(Definition.Id)?.Id ?? string.Empty;
        result.Table = new DetailTable(
            new[] { "Account", "Account type", "Audit area", "Status" },
            flaggedAccounts.Select(a => (IReadOnlyList<string>)new[] { a.SamAccountName, KindOf(a), area, "Enabled" }).ToList())
        {
            TranslatedColumns = new HashSet<int> { 1, 3 }
        };

        if (flaggedAccounts.Count > 20)
        {
            result.AddFindingDetail($"... {flaggedAccounts.Count - 20} additional accounts truncated");
        }

        result.AffectedCount = flaggedAccounts.Count;

        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = 75;
        var entraConnect = flaggedAccounts.Where(a => EntraObjects.IsEntraConnectAccount(a.SamAccountName)).Select(a => a.SamAccountName).ToList();
        result.Summary = (flaggedAccounts.Count, entraConnect.Count) switch
        {
            (1, 0) => "1 enabled account has a password that never expires.",
            (1, _) => $"1 enabled account has a password that never expires: the Microsoft Entra Connect account {entraConnect[0]}.",
            (_, 0) => $"{flaggedAccounts.Count} enabled accounts have a password that never expires.",
            _ => $"{flaggedAccounts.Count} enabled accounts have a password that never expires (including the Microsoft Entra Connect account {string.Join(", ", entraConnect)})."
        };
        if (entraConnect.Count > 0)
        {
            result.TextValues["entraConnect"] = string.Join(", ", entraConnect);
        }

        return result;
    }
}
