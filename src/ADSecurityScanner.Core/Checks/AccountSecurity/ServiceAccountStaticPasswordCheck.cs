using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0502 – user-based service accounts (with SPNs) whose password never expires and that either have an old or unknown password
/// age or belong to a privileged group (a privileged service account is reported whatever the age of its password).
/// </summary>
public sealed class ServiceAccountStaticPasswordCheck : IHealthCheck
{
    private const int StaleAfterDays = 365;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0502",
        Title: "Service Accounts with Static Passwords",
        Category: "Account Security",
        Description: "Detects enabled accounts with service principal names and 'password never expires' whose password is older than a year or of unknown age, or that are privileged whatever the password age.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Migrate the services to group managed service accounts (gMSA). Where that is not possible, use long random passwords (25+ characters), rotate them at least yearly, and remove privileged group memberships from service accounts.",
            TechnicalBackground = "Any domain user can request a service ticket for an SPN and crack it offline. A service account whose password never changes gives that attack unlimited time, and such accounts frequently hold local or domain administrator rights.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user account data returned by the adapter.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var flagged = users
            .Where(u => u.Enabled && u.ServicePrincipalNames.Count > 0 && u.PasswordNeverExpires)
            .Select(u => (Account: u, AgeDays: u.PasswordLastSet is null ? (int?)null : (int)(now - u.PasswordLastSet.Value).TotalDays))
            .Where(x => x.AgeDays is null || x.AgeDays > StaleAfterDays || PrivilegedAccounts.IsPrivileged(x.Account))
            .OrderBy(x => x.Account.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (flagged.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No service account with an SPN and a non-expiring password has an old password or a privileged membership.";
            return result;
        }

        result.AddDetails(flagged.Select(x =>
        {
            var age = x.AgeDays is null ? "password age unknown" : $"password {x.AgeDays} days old";
            var privileged = PrivilegedAccounts.IsPrivileged(x.Account) ? ", privileged" : string.Empty;
            return $"{x.Account.SamAccountName}: {age}, never expires{privileged}";
        }).ToList());

        var fail = flagged.Any(x => PrivilegedAccounts.IsPrivileged(x.Account));
        result.Outcome = fail ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = fail ? CheckHelpers.CvssRisk(Definition, 85) : 60;
        result.Summary = (flagged.Count, fail) switch
        {
            (1, true) => "1 privileged service account has a static password.",
            (1, false) => "1 service account has a static password.",
            (_, true) => $"{flagged.Count} service accounts have static passwords, including privileged accounts.",
            _ => $"{flagged.Count} service accounts have static passwords."
        };
        return result;
    }
}
