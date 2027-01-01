using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0810 – detects accounts with msDS-KeyCredentialLink values (shadow credentials).
/// </summary>
public sealed class ShadowCredentialsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0810",
        Title: "Shadow Credentials (msDS-KeyCredentialLink)",
        Category: "Account Security",
        Description: "Flags accounts that have key material stored in msDS-KeyCredentialLink, which can be abused for stealthy persistence if unauthorized.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Review each account with msDS-KeyCredentialLink entries to confirm legitimate usage (e.g., hybrid key trust with Microsoft Entra ID). Remove unauthorized entries and restrict WriteProperty rights on msDS-KeyCredentialLink to Tier 0 administrators.",
            TechnicalBackground = "msDS-KeyCredentialLink stores key material for certificate/key-based authentication. Attackers with write access can add their own keys (shadow credentials) and authenticate as the victim without knowing their password.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/mitigating-pass-the-ticket-kerberos-delegation"
        };

        if (users.Count == 0)
        {
            return result.NoData("account data");
        }

        var flagged = users
            .Where(u => u.Enabled && u.HasShadowCredentials)
            .OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (flagged.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No shadow credential entries detected.";
            return result;
        }

        result.ListAllObjects(flagged.Select(a => a.SamAccountName));
        foreach (var account in flagged.Take(20))
        {
            result.AddFindingDetail($"{account.SamAccountName} – msDS-KeyCredentialLink present");
        }

        if (flagged.Count > 20)
        {
            result.AddFindingDetail($"... {flagged.Count - 20} additional accounts truncated");
        }

        result.AffectedCount = flagged.Count;
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 80;
        result.Summary = $"{flagged.Count} accounts contain shadow credential material in msDS-KeyCredentialLink.";
        return result;
    }
}
