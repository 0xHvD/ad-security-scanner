using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0401 - identifies enabled accounts that have been inactive for an extended period.
/// </summary>
public sealed class InactiveUserAccountsCheck : IHealthCheck
{
    private static readonly TimeSpan InactiveThreshold = TimeSpan.FromDays(90);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0401",
        Title: "Inactive User Accounts",
        Category: "Account Security",
        Description: "Detects enabled user accounts that have not logged on within the last 90 days.",
        Severity: CheckSeverity.Medium); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Disable or remove accounts that are no longer needed, and regularly review inactive accounts.",
            TechnicalBackground = "Dormant accounts increase the attack surface because they are often overlooked during lifecycle reviews.",
            BestPracticeReference = "https://www.cisecurity.org/controls/account-monitoring-and-control"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user accounts were returned by the adapter.";
            return result;
        }

        var thresholdDate = DateTimeOffset.UtcNow.Subtract(InactiveThreshold);

        var inactiveUsers = users
            .Where(user => user.Enabled && (user.LastLogon ?? user.WhenCreated ?? DateTimeOffset.MinValue) < thresholdDate)
            .OrderBy(user => user.LastLogon ?? user.WhenCreated ?? DateTimeOffset.MinValue)
            .ToList();

        if (inactiveUsers.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "No inactive enabled accounts detected within the 90-day window.";
            return result;
        }

        result.ListAllObjects(inactiveUsers.Select(a => a.SamAccountName));
        foreach (var user in inactiveUsers.Take(20))
        {
            var lastLogon = user.LastLogon?.ToString("u")
                            ?? (user.WhenCreated is { } created ? $"never (created {created:yyyy-MM-dd})" : "never");
            result.AddFindingDetail($"{user.SamAccountName} last logon: {lastLogon}");
        }

        if (inactiveUsers.Count > 20)
        {
            result.AddFindingDetail($"... {inactiveUsers.Count - 20} additional accounts truncated");
        }

        result.AffectedCount = inactiveUsers.Count;
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 55;
        result.Summary = $"{inactiveUsers.Count} enabled user accounts appear inactive for longer than 90 days.";

        return result;
    }
}
