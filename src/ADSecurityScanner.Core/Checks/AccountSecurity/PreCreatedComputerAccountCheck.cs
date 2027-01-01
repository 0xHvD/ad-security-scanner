using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0211 – computer accounts that were pre-created with "Assign this computer account as a pre-Windows 2000 computer". Such an account
/// has the flag PASSWD_NOTREQD and the lower-case computer name as its initial password until a computer joins with it. One that never
/// authenticated still has that password, and everybody who knows the naming scheme can authenticate as the computer.
/// </summary>
public sealed class PreCreatedComputerAccountCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0211",
        Title: "Pre-Created Computer Accounts With a Guessable Password",
        Category: "Account Security",
        Description: "Finds enabled computer accounts that do not require a password (PASSWD_NOTREQD), most of all those that never authenticated: their password is the computer name in lower case.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        ExtendedDescription = "When an administrator pre-creates a computer account and ticks the pre-Windows 2000 option, Active Directory sets the initial password to the computer name in lower case (without the trailing $) and the flag PASSWD_NOTREQD. Until the computer joins with this account and changes the password, anybody who can guess the name can request a Kerberos ticket as the computer, read what the computer account may read and, if the account has rights (a staging account for an OU delegation, a server in a privileged group), use them. Tools such as pre2k enumerate the accounts and test the password. An account that was created long ago and never used is the typical find.",
        MitigationGuidance = "1. Reset the password of every listed account to a long random value (Set-ADAccountPassword -Reset) or delete the account when the computer no longer exists.\n2. Join computers with a non-privileged account that has the right to join, instead of pre-creating accounts with the pre-Windows 2000 option.\n3. Remove PASSWD_NOTREQD from the other accounts (Set-ADComputer -PasswordNotRequired $false).\n4. Prevent users from creating accounts by setting ms-DS-MachineAccountQuota to 0.",
        ValidationSteps = "Get-ADComputer -Filter 'PasswordNotRequired -eq $true' -Properties PasswordNotRequired, LastLogonDate, whenCreated | Select Name, LastLogonDate, whenCreated.",
        TierImpact = "Tier 1 / Tier 2",
        MitreAttackTechniques = new[] { "T1078.002", "T1110.001" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Reset the password of each listed account to a random value or delete the account, join computers with a delegated joining account, and remove PASSWD_NOTREQD.",
            TechnicalBackground = "A pre-created account has PASSWD_NOTREQD (0x20) set and has never been used for a logon. Joined computers always carry a logon timestamp and a machine-generated password. The check cannot test the password, which would mean authenticating as the computer; the combination of the flag and a missing logon is what identifies the candidates.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties"
        };

        if (computers.Count == 0)
        {
            return result.NoData("computer accounts");
        }

        var candidates = computers.Where(c => c.Enabled && !c.IsDomainController && !c.IsReplicationConflict && c.PasswordNotRequired).ToList();
        var failures = candidates
            .Where(c => c.LastLogon is null)
            .Select(c => $"{c.Name}: never authenticated and does not require a password; its initial password is the computer name in lower case")
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var warnings = candidates
            .Where(c => c.LastLogon is not null)
            .Select(c => $"{c.Name}: the flag PASSWD_NOTREQD is set, so the password may be empty")
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return result.Conclude(failures, warnings,
            "No pre-created computer account that has never signed in has the flag \"no password required\".",
            (f, w) =>
            {
                var parts = new List<string>();
                if (f > 0)
                {
                    parts.Add(f == 1 ? "1 pre-created computer account has a guessable password" : $"{f} pre-created computer accounts have a guessable password");
                }

                if (w > 0)
                {
                    parts.Add(w == 1 ? "1 further computer account does not require a password" : $"{w} further computer accounts do not require a password");
                }

                return string.Join("; ", parts) + ".";
            }, warningRisk: 50);
    }
}
