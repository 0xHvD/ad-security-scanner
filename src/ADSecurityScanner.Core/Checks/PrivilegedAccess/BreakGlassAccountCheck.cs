using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0316 – emergency ("break glass") accounts are privileged accounts that exist for the day the normal administration path is
/// gone. They are only safe when they are rarely used and their password is rotated after every use. The check finds them by their
/// name and looks at what the directory shows: recent logons and old passwords.
/// </summary>
public sealed class BreakGlassAccountCheck : IHealthCheck
{
    private static readonly Regex Pattern = new(@"break[-_. ]?glass|fire[-_. ]?call|emergency|notfall|\bbg[-_.]?admin\b", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly TimeSpan RecentUse = TimeSpan.FromDays(90);
    private static readonly TimeSpan MaxPasswordAge = TimeSpan.FromDays(365);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0316",
        Title: "Break-Glass Accounts in Regular Use or With Old Passwords",
        Category: "Privileged Access",
        Description: "Finds emergency access accounts by name and flags logons within the last 90 days and passwords older than a year.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Keep break-glass accounts disabled or unused, store their credentials offline in a sealed procedure, alert on every logon and rotate the password after each use and at least once a year. Do not use them for daily administration and do not let them be the only recovery path that nobody has tested.",
            TechnicalBackground = "Accounts are recognised by names that contain break glass, firecall, emergency, notfall or an admin account named BG. Accounts with other names are not seen. The directory shows logon time and password age only; the process around the accounts (sealed credentials, alerting, tested recovery) cannot be assessed and needs a manual review.",
            BestPracticeReference = "https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-accounts"
        };

        var candidates = users.Where(u => Pattern.IsMatch(u.SamAccountName)).OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase).ToList();
        if (candidates.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No account with a break-glass name was found; if emergency access exists under another name, review it manually.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var account in candidates.Where(u => u.Enabled))
        {
            if (account.LastLogon is { } lastLogon && now - lastLogon < RecentUse)
            {
                var days = (int)(now - lastLogon).TotalDays;
                var privilegedNote = PrivilegedAccounts.IsPrivileged(account) ? " (privileged)" : string.Empty;
                failures.Add(days == 1
                    ? $"{account.SamAccountName}: logged on 1 day ago; an emergency account in regular use is either part of the daily routine or compromised{privilegedNote}"
                    : $"{account.SamAccountName}: logged on {days} days ago; an emergency account in regular use is either part of the daily routine or compromised{privilegedNote}");
            }

            if (account.PasswordLastSet is { } set && now - set > MaxPasswordAge)
            {
                warnings.Add($"{account.SamAccountName}: password not changed for {(int)(now - set).TotalDays} days");
            }

            if (!PrivilegedAccounts.IsPrivileged(account))
            {
                warnings.Add($"{account.SamAccountName}: has no privileged group membership; it may not be able to recover the directory");
            }
        }

        var disabled = candidates.Count(u => !u.Enabled);
        return result.Conclude(failures, warnings,
            $"Break-glass accounts found: {candidates.Count}, {disabled} of them disabled; none was used in the last 90 days and every password is current.",
            (f, w) => $"Break-glass accounts: {candidates.Count}; in recent use: {f}; governance warnings: {w}.");
    }
}
