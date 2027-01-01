using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0904 — detects LM hash storage and reversible password encryption settings.
/// </summary>
public sealed class LegacyCredentialStorageCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0904",
        Title: "Legacy Credential Storage Controls",
        Category: "Group Policy",
        Description: "Flags environments that allow LM hash storage or reversible password encryption at the policy or account level.",
        Severity: CheckSeverity.Medium); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var infrastructure = await adapter.GetInfrastructureProtocolsAsync(cancellationToken);
        var passwordPolicy = await adapter.GetPasswordPolicyAsync(cancellationToken);
        var users = await adapter.GetUserAccountsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Enable 'Do not store LM hash' on all systems, disable reversible encryption in the domain policy, and reset any accounts still marked for reversible storage.",
            TechnicalBackground = "LM hashes and reversible password storage dramatically lower the effort to recover credentials once directory data or backups are obtained.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption"
        };

        var issues = new List<string>();
        var lmHashEnabled = infrastructure.HasData && infrastructure.LmHashEnabled;
        if (lmHashEnabled)
        {
            issues.Add("Policy allows LM hash storage; 'Do not store LAN Manager hash value' is not enforced.");
        }

        if (passwordPolicy.ReversibleEncryptionEnabled)
        {
            issues.Add("Domain password policy permits storing passwords using reversible encryption.");
        }

        var reversibleAccounts = users
            .Where(u => u.PasswordReversibleEncryption)
            .OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        result.ListAllObjects(reversibleAccounts.Select(a => a.SamAccountName));
        foreach (var account in reversibleAccounts.Take(20))
        {
            result.AddFindingDetail($"{account.SamAccountName} allows reversible password storage (last logon {account.LastLogon?.ToString("u") ?? "unknown"}).");
        }

        if (reversibleAccounts.Count > 20)
        {
            result.AddFindingDetail($"... {reversibleAccounts.Count - 20} additional accounts truncated");
        }

        if (issues.Count == 0 && reversibleAccounts.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = infrastructure.HasData
                ? "LM hashes are disabled and no accounts permit reversible encryption."
                : "No account or the domain policy permits reversible encryption; LM hash storage could not be assessed because the Group Policy settings were not readable.";
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        result.AffectedCount = issues.Count + reversibleAccounts.Count;
        var critical = lmHashEnabled || passwordPolicy.ReversibleEncryptionEnabled || reversibleAccounts.Count > 0;
        result.Outcome = critical ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = critical ? 70 : 55;
        result.Summary = critical
            ? "Legacy credential storage controls are enabled."
            : "Credential storage controls require attention.";

        return result;
    }
}

