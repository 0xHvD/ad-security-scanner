using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0212 – accounts that must log on with a smart card but whose password hash never changes. Smart card logon does not remove
/// the password hash; from the Windows Server 2016 functional level on the hash is rotated, but not for accounts whose password
/// never expires.
/// </summary>
public sealed class SmartCardPasswordRotationCheck : IHealthCheck
{
    private static readonly TimeSpan HashTooOld = TimeSpan.FromDays(180);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0212",
        Title: "Smart Card Accounts With a Static Password Hash",
        Category: "Account Security",
        Description: "Finds enabled accounts that require a smart card but whose password has not changed for 180 days because the domain cannot rotate it.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 6.5m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        ExtendedDescription = "Setting *Smart card is required for interactive logon* gives the account a random password, but the NT hash derived from it stays valid for NTLM authentication and does not change by itself. An attacker who has read the hash once can use it for as long as the account exists. Domains at the Windows Server 2016 functional level rotate the hash automatically when the account's password would have expired, which does not happen for accounts set to *Password never expires* and does not exist at lower functional levels.",
        MitigationGuidance = "1. Raise the domain functional level to Windows Server 2016 or later and remove *Password never expires* from smart card accounts, so that the hash is rotated automatically.\n2. Until then, rotate the password of smart card accounts by clearing and setting the smart card flag, at least every 180 days (for example in the card renewal process).\n3. For privileged accounts, also add them to the Protected Users group, which blocks NTLM for them."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = (await adapter.GetUserAccountsAsync(cancellationToken)).Where(u => u.Enabled && u.SmartCardRequired).ToList();
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Enable automatic NTLM secret rotation (domain functional level 2016 or later, no non-expiring passwords) or rotate the hash of smart card accounts on a schedule.",
            TechnicalBackground = "The password date is read from pwdLastSet. Accounts whose password can be rotated automatically (functional level 2016 or later and a password that expires) are not reported.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/whats-new-in-credential-protection"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Assessment = CheckAssessment.NotPresent;
            result.Summary = "No enabled account requires a smart card.";
            return result;
        }

        var rotates = domain.HasData && domain.DomainFunctionalLevel >= DomainInfo.FunctionalLevels.Windows2016;
        var now = DateTimeOffset.UtcNow;
        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var user in users.OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase))
        {
            if (user.PasswordLastSet is not { } set || now - set <= HashTooOld || (rotates && !user.PasswordNeverExpires))
            {
                continue;
            }

            var reason = rotates ? "the password never expires, so the hash is not rotated" : "the domain functional level is below Windows Server 2016";
            var line = $"{user.SamAccountName}: password hash unchanged for {(int)(now - set).TotalDays} days ({reason})";
            (user.IsAdminCount ? failures : warnings).Add(line);
        }

        return result.Conclude(failures, warnings,
            users.Count == 1
                ? "The only smart card account has a recent password or is rotated automatically."
                : $"The {users.Count} smart card accounts have a recent password or are rotated automatically.",
            (f, w) => $"Smart card accounts with a static password hash: {f} privileged, {w} other.");
    }
}
