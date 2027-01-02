using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0105 – sIDHistory entries that point to other domains. They are a migration artifact that should be cleaned up
/// once resource permissions have been translated. Entries of the own domain are handled by AD-0104.
/// </summary>
public sealed class SidHistoryCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0105",
        Title: "sIDHistory Left Over After Migration",
        Category: "Account Security",
        Description: "Detects user and computer accounts that still carry sIDHistory entries of other domains.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Re-ACL resources to the current SIDs, then clear the attribute (Set-ADUser <name> -Remove @{sidHistory=...}). Keep entries only for a documented, time-boxed migration.",
            TechnicalBackground = "Every SID in sIDHistory is added to the access token of the account, so a leftover entry silently grants whatever the former identity could access - including privileged groups of the old domain.",
            BestPracticeReference = "https://learn.microsoft.com/windows/win32/adschema/a-sidhistory"
        };

        if (users.Count == 0 && computers.Count == 0)
        {
            return result.NoData("account data");
        }

        var ownDomain = domain.HasData ? domain.DomainSid : string.Empty;
        var entries = users
            .SelectMany(u => u.SidHistory.Select(sid => (Account: u.SamAccountName, Sid: sid, Privileged: PrivilegedAccounts.IsPrivileged(u))))
            .Concat(computers.SelectMany(c => c.SidHistory.Select(sid => (Account: c.Name + "$", Sid: sid, Privileged: false))))
            .Where(e => string.IsNullOrEmpty(ownDomain)
                        || !string.Equals(CheckHelpers.DomainPartOfSid(e.Sid), ownDomain, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (entries.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No account carries sIDHistory entries of other domains.";
            return result.NoPassWithout("account data", users.Count, computers.Count);
        }

        var details = entries
            .GroupBy(e => CheckHelpers.DomainPartOfSid(e.Sid), StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var accounts = g.Select(e => e.Account).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(a => a, StringComparer.OrdinalIgnoreCase).ToList();
                return accounts.Count == 1
                    ? $"{g.Key}: 1 account ({accounts[0]})"
                    : $"{g.Key}: {accounts.Count} accounts, e.g. {string.Join(", ", accounts.Take(5))}";
            })
            .ToList();
        result.AddDetails(details);
        result.AffectedCount = entries.Select(e => e.Account).Distinct(StringComparer.OrdinalIgnoreCase).Count();

        var privileged = entries.Any(e => e.Privileged);
        result.Outcome = privileged ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = privileged ? CheckHelpers.CvssRisk(Definition, 82) : 60;
        result.Summary = privileged
            ? $"Accounts with sIDHistory of other domains: {result.AffectedCount}, including privileged accounts; domains referenced: {details.Count}."
            : $"Accounts with sIDHistory of other domains: {result.AffectedCount}; domains referenced: {details.Count}.";
        return result;
    }
}
