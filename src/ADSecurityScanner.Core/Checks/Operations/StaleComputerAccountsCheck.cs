using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0402 – member computers that no longer log on or no longer change their machine account password. Domain controllers have
/// their own check (AD-0403).
/// </summary>
public sealed class StaleComputerAccountsCheck : IHealthCheck
{
    private static readonly TimeSpan InactiveAfter = TimeSpan.FromDays(90);

    /// <summary>Windows changes machine passwords every 30 days; three times that means the machine is gone or cannot rotate.</summary>
    private static readonly TimeSpan PasswordTooOld = TimeSpan.FromDays(90);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0402",
        Title: "Stale Computer Accounts and Machine Passwords",
        Category: "Operations",
        Description: "Finds enabled member computers without a logon for 90 days or with a machine account password older than 90 days.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.4m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        ExtendedDescription = "A computer account is a credential. When the machine behind it is gone, nobody notices if someone else uses the account, and its password (which never changes any more) can be recovered from an old disk image or backup. Machines that keep running but do not rotate their password are usually cloned images, systems with machine password changes disabled, or computers that cannot reach a domain controller.",
        MitigationGuidance = "1. Disable stale computer accounts, move them to a quarantine OU and delete them after a grace period.\n2. Investigate enabled machines whose password is older than 90 days: reset the secure channel (`Reset-ComputerMachinePassword`) and check for a policy that disables password changes.\n3. Make the clean-up a recurring task and report it."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var computers = (await adapter.GetComputerAccountsAsync(cancellationToken))
            .Where(c => c.Enabled && !c.IsDomainController && !c.IsReplicationConflict)
            .ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Disable and remove computer accounts that have not logged on for 90 days, and reset the secure channel of machines whose password has not changed for 90 days.",
            TechnicalBackground = "The last logon is read from lastLogonTimestamp, which is accurate to about 14 days. For an account that has never logged on, the password change date is used as the creation date, so a new computer is not reported.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/machine-account-password-process"
        };

        if (computers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No enabled member computer accounts were returned.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var inactive = computers.Where(c => Activity(c) is { } at && now - at > InactiveAfter).OrderBy(c => Activity(c)).ToList();
        var inactiveNames = inactive.Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var oldPassword = computers
            .Where(c => c.PasswordLastSet is { } set && now - set > PasswordTooOld && !inactiveNames.Contains(c.Name))
            .OrderBy(c => c.PasswordLastSet)
            .ToList();

        var details = inactive.Select(c => $"{c.Name}: no logon since {Activity(c):yyyy-MM-dd} ({(int)(now - Activity(c)!.Value).TotalDays} days)")
            .Concat(oldPassword.Select(c => $"{c.Name}: machine password set {(int)(now - c.PasswordLastSet!.Value).TotalDays} days ago"))
            .ToList();

        if (details.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = computers.Count == 1
                ? "The only enabled member computer logged on within 90 days and changed its password within 90 days."
                : $"All {computers.Count} enabled member computers logged on within 90 days and changed their password within 90 days.";
            return result;
        }

        result.AddDetails(details);
        var share = (inactive.Count + oldPassword.Count) * 100.0 / computers.Count;
        var bulk = details.Count >= 10 && share >= 25;
        result.Outcome = bulk ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = bulk ? CheckHelpers.CvssRisk(Definition, 54) : 40;
        var inactivePart = inactive.Count switch
        {
            0 => "No computer account has been inactive for more than 90 days",
            1 => $"1 of {computers.Count} computer accounts ({share:0}%) has not signed in for more than 90 days",
            _ => $"{inactive.Count} of {computers.Count} computer accounts ({share:0}%) have not signed in for more than 90 days"
        };
        var passwordPart = oldPassword.Count switch
        {
            0 => "no further account has a machine password older than 90 days",
            1 => "1 further account has a machine password older than 90 days",
            _ => $"{oldPassword.Count} further accounts have a machine password older than 90 days"
        };
        result.Summary = $"{inactivePart}; {passwordPart}.";
        if (inactive.Count == 1 && oldPassword.Count == 0 && Activity(inactive[0]) is { } since)
        {
            result.TextValues["computer"] = inactive[0].Name;
            result.TextValues["total"] = computers.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
            result.TextValues["share"] = share.ToString("0", System.Globalization.CultureInfo.InvariantCulture);
            result.TextValues["since.de"] = since.UtcDateTime.ToString("dd.MM.yyyy", System.Globalization.CultureInfo.InvariantCulture);
            result.TextValues["since.en"] = since.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        }
        return result;
    }

    /// <summary>Last sign of life: the last logon, or the password date for an account that never logged on.</summary>
    private static DateTimeOffset? Activity(ComputerAccountInfo computer) => computer.LastLogon ?? computer.PasswordLastSet;
}
