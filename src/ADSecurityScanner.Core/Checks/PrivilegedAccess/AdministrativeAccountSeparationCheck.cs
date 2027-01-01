using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0321 – looks for privileged accounts that are also used as personal, daily-use accounts: accounts with a mailbox or an e-mail
/// address and privileged accounts that live in the same container as the standard user accounts instead of a separate administrative OU.
/// </summary>
public sealed class AdministrativeAccountSeparationCheck : IHealthCheck
{
    /// <summary>Prefixes and suffixes that mark a dedicated administrative account (adm-jdoe, jdoe.adm, t0-jdoe, a_jdoe ...).</summary>
    private static readonly Regex AdminMarker = new(@"^(adm|admin|a|t0|t1|t2|da|sa)[-_.]|[-_.](adm|admin|a|t0|t1|t2|da|sa)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0321",
        Title: "Administrative Accounts Not Separated From Personal Accounts",
        Category: "Privileged Access",
        Description: "Reports privileged user accounts with a mailbox or an e-mail address and privileged accounts that share their container with standard user accounts, both signs that administrators work with one account for daily tasks and administration.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H",
        MitreAttackTechniques = new[] { "T1078.002", "T1566", "T1204" },
        ExtendedDescription = "The administrative account of a person must be a second account that is used for nothing but administration. When the same account reads mail, browses the internet and opens documents, every phishing mail, every malicious attachment and every compromised website runs with domain privileges, and the credentials of the account are left on every workstation the person uses. A mailbox or an e-mail address on a privileged account is the clearest sign of this: administrative accounts do not need to receive mail. A second sign is the location: when the privileged accounts live in the same container or OU as the standard user accounts, they receive the same Group Policy (no logon restrictions, no tiering), are managed by the same delegated helpdesk groups and are hard to tell apart in reviews.",
        DetectionGuidance = "Privileged accounts are the members of the privileged and operator groups and the accounts protected by SDProp (adminCount=1); service accounts with an SPN are excluded.\n\nLDAP: (&(objectCategory=person)(objectClass=user)(adminCount=1)(|(mail=*)(homeMDB=*)(msExchRecipientTypeDetails=*)))\n\nPowerShell:\nGet-ADUser -LDAPFilter '(adminCount=1)' -Properties mail, homeMDB, msExchRecipientTypeDetails, CanonicalName | Where-Object { $_.mail -or $_.homeMDB -or $_.msExchRecipientTypeDetails }",
        RiskAndImpact = "A phishing mail or a drive-by download on the workstation of an administrator directly compromises a privileged account. Its credentials are cached on every system the person logs on to for daily work. For members of Domain Admins this is a direct path to the domain.",
        ValidationSteps = "1. Get-ADUser <account> -Properties mail, homeMDB, msExchRecipientTypeDetails, MemberOf.\n2. Ask the owner whether the account is used for mail, browsing or office work.\n3. Check the OU of the account and the Group Policy that applies to it.",
        MitigationGuidance = "1. Give every administrator a dedicated administrative account (for example adm-<name>) that is used only for administration, and remove all privileged group memberships from the personal account.\n2. Remove mailboxes and e-mail addresses from administrative accounts; send alerts to the personal account instead.\n3. Move administrative accounts into a separate OU per tier with its own Group Policy (logon restrictions, no internet access) and its own delegation.\n4. Block internet access and mail clients for administrative accounts (for example by AppLocker/WDAC and proxy rules on the admin workstations).",
        TierImpact = "Tier 0 for members of Domain Admins, Enterprise Admins and Administrators",
        AdditionalReferences = new[]
        {
            "https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-accounts",
            "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models"
        }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Give every administrator a dedicated administrative account without mailbox and e-mail address, keep the privileged group memberships off the personal accounts and move the administrative accounts into a separate OU per tier.",
            TechnicalBackground = "An administrator who reads mail and browses with a privileged account runs every phishing attachment and every malicious website with domain privileges.",
            BestPracticeReference = "https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-accounts"
        };

        if (users.Count == 0)
        {
            return result.NoData("user account data");
        }

        var people = users.Where(u => u.Enabled && !u.IsServiceAccount && !string.Equals(u.SamAccountName, "krbtgt", StringComparison.OrdinalIgnoreCase)).ToList();
        var privileged = people.Where(PrivilegedAccounts.IsPrivileged).OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase).ToList();
        if (privileged.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No enabled privileged user account other than service accounts was found.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var account in privileged)
        {
            if (account.HasMailbox)
            {
                failures.Add($"{account.SamAccountName}: privileged account with a mailbox");
            }
            else if (!string.IsNullOrWhiteSpace(account.Mail))
            {
                warnings.Add($"{account.SamAccountName}: privileged account with an e-mail address");
            }
        }

        // containers in which privileged accounts sit next to standard accounts: no separate administrative OU
        var privilegedNames = privileged.Select(u => u.SamAccountName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var sharedContainers = new List<(int Admins, int Standard)>();
        foreach (var container in people
                     .Where(u => !string.IsNullOrWhiteSpace(u.DistinguishedName))
                     .GroupBy(u => Parent(u.DistinguishedName!), StringComparer.OrdinalIgnoreCase)
                     .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var admins = container.Where(u => privilegedNames.Contains(u.SamAccountName)).Select(u => u.SamAccountName).ToList();
            var standard = container.Count(u => !privilegedNames.Contains(u.SamAccountName));
            if (admins.Count > 0 && standard > 0)
            {
                var where = CheckHelpers.ShortDn(container.Key);
                var preview = CheckHelpers.Preview(admins);
                warnings.Add((admins.Count == 1, standard == 1) switch
                {
                    (true, true) => $"{where}: 1 privileged account ({preview}) in the same container as 1 standard account",
                    (true, false) => $"{where}: 1 privileged account ({preview}) in the same container as {standard} standard accounts",
                    (false, true) => $"{where}: {admins.Count} privileged accounts ({preview}) in the same container as 1 standard account",
                    _ => $"{where}: {admins.Count} privileged accounts ({preview}) in the same container as {standard} standard accounts"
                });
                sharedContainers.Add((admins.Count, standard));
            }
        }

        var separated = privileged.Count(a => AdminMarker.IsMatch(a.SamAccountName)
                                              && people.Any(p => !privilegedNames.Contains(p.SamAccountName)
                                                                 && string.Equals(p.SamAccountName, AdminMarker.Replace(a.SamAccountName, string.Empty), StringComparison.OrdinalIgnoreCase)));
        result.Data["privilegedAccounts"] = privileged.Count;
        result.Data["withMailbox"] = privileged.Count(a => a.HasMailbox);
        result.Data["withMail"] = privileged.Count(a => !string.IsNullOrWhiteSpace(a.Mail));
        result.Data["separatedByNamingConvention"] = separated;

        result.Conclude(
            failures,
            warnings,
            privileged.Count == 1
                ? "The only privileged user account has no mailbox and no e-mail address and does not share its container with standard accounts."
                : $"None of the {privileged.Count} privileged user accounts has a mailbox or an e-mail address or shares its container with standard accounts.",
            (failed, warned) => (failed, warned) switch
            {
                (1, 0) => "1 privileged account has a mailbox and is used for daily work.",
                (1, 1) => "1 privileged account has a mailbox and is used for daily work; 1 further finding.",
                (1, _) => $"1 privileged account has a mailbox and is used for daily work; {warned} further findings.",
                (_, 0) => $"{failed} privileged accounts have a mailbox and are used for daily work.",
                (_, 1) when failed > 0 => $"{failed} privileged accounts have a mailbox and are used for daily work; 1 further finding.",
                _ when failed > 0 => $"{failed} privileged accounts have a mailbox and are used for daily work; {warned} further findings.",
                (0, 1) => "1 finding shows administrative accounts that are not clearly separated from personal accounts.",
                _ => $"{warned} findings show administrative accounts that are not clearly separated from personal accounts."
            },
            warningRisk: 50);
        result.AddFindingDetail(separated switch
        {
            _ when privileged.Count == 1 && separated == 1 => "The only privileged account follows an administrative naming convention and has a separate standard account.",
            _ when privileged.Count == 1 => "The only privileged account does not follow an administrative naming convention with a separate standard account.",
            0 => $"None of the {privileged.Count} privileged accounts follows an administrative naming convention with a separate standard account.",
            1 => $"1 of {privileged.Count} privileged accounts follows an administrative naming convention and has a separate standard account.",
            _ => $"{separated} of {privileged.Count} privileged accounts follow an administrative naming convention and have a separate standard account."
        });

        // the reviewed wording of the report: one shared container and no account with a mailbox or an e-mail address
        if (failures.Count == 0 && warnings.Count == 1 && sharedContainers.Count == 1 && sharedContainers[0].Admins > 1 && sharedContainers[0].Standard > 1)
        {
            result.TextValues["admins"] = sharedContainers[0].Admins.ToString(System.Globalization.CultureInfo.InvariantCulture);
            result.TextValues["standard"] = sharedContainers[0].Standard.ToString(System.Globalization.CultureInfo.InvariantCulture);
            result.TextValues["naming"] = separated switch
            {
                0 => $"none of the {privileged.Count} privileged accounts follows an administrative naming convention",
                1 => $"1 of the {privileged.Count} privileged accounts follows an administrative naming convention",
                _ => $"{separated} of the {privileged.Count} privileged accounts follow an administrative naming convention"
            };
        }
        return result;
    }

    private static string Parent(string distinguishedName)
    {
        var parts = CheckHelpers.SplitDn(distinguishedName);
        return parts.Count > 1 ? string.Join(",", parts.Skip(1)) : distinguishedName;
    }
}
