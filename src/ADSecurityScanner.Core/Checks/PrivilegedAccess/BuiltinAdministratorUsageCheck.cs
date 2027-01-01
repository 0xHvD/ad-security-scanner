using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0312 – the built-in Administrator (RID 500) is a shared, unattributable identity that should only be used to recover the
/// domain: it is reported when it signed in recently or when its password has not changed for a year.
/// </summary>
public sealed class BuiltinAdministratorUsageCheck : IHealthCheck
{
    private static readonly TimeSpan RecentUse = TimeSpan.FromDays(30);
    private static readonly TimeSpan PasswordTooOld = TimeSpan.FromDays(365);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0312",
        Title: "Built-in Administrator Account in Daily Use",
        Category: "Privileged Access",
        Description: "Reports an enabled built-in Administrator (RID 500) that logged on within 30 days or whose password is older than a year.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        ExtendedDescription = "The built-in Administrator cannot be locked out by the account lockout policy on a domain controller's console, is a member of every administrative group and is the same name in every domain, which makes it the first target of password guessing. When people use it for daily work, their actions cannot be attributed to a person and its password is known to many. It is meant for recovery: kept disabled or locked in a vault, used rarely and monitored.",
        MitigationGuidance = "1. Give every administrator a personal admin account and stop using the built-in Administrator for routine work.\n2. Set a long random password, store it in a vault and rotate it after each use and at least yearly.\n3. Alert on every logon of the account (event 4624 for RID 500) and consider keeping it disabled outside recovery windows."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Stop using the built-in Administrator for routine work, rotate its password and monitor every logon.",
            TechnicalBackground = "The account is found by its well-known RID 500, so a renamed account is covered. Its last logon comes from lastLogonTimestamp, which is accurate to about 14 days.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-d--securing-built-in-administrator-accounts-in-active-directory"
        };

        if (!domain.IsReadable(DomainInfoParts.Administrator) || string.IsNullOrWhiteSpace(domain.AdministratorName))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The built-in Administrator account could not be read.";
            return result;
        }

        if (!domain.AdministratorEnabled)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"The built-in Administrator ({domain.AdministratorName}) is disabled.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var warnings = new List<string>();
        int? loggedOnDaysAgo = null;
        int? passwordAgeDays = null;
        if (domain.AdministratorLastLogon is { } last && now - last <= RecentUse)
        {
            loggedOnDaysAgo = (int)(now - last).TotalDays;
            warnings.Add($"{domain.AdministratorName} logged on {loggedOnDaysAgo} days ago");
        }

        if (domain.AdministratorPasswordLastSet is { } set && now - set > PasswordTooOld)
        {
            passwordAgeDays = (int)(now - set).TotalDays;
            warnings.Add($"The password of {domain.AdministratorName} was set {passwordAgeDays} days ago");
        }

        return result.Conclude(Array.Empty<string>(), warnings,
            $"The built-in Administrator ({domain.AdministratorName}) is not in recent use and its password changed within a year.",
            (_, _) => (loggedOnDaysAgo, passwordAgeDays) switch
            {
                (null, { } age) => $"The enabled built-in administrator account shows one sign of neglect: the password has not been changed for {age} days.",
                ({ } days, null) => $"The enabled built-in administrator account shows one sign of routine use: it signed in {days} days ago.",
                ({ } days, { } age) => $"The enabled built-in administrator account shows signs of routine use and neglect: it signed in {days} days ago, and the password has not been changed for {age} days.",
                _ => "The enabled built-in administrator account shows signs of routine use or neglect."
            }, warningRisk: 45);
    }
}
