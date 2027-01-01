using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0209 – passwords written into the description or the info (notes) attribute of an account. Every authenticated user can read both
/// attributes, so the password is public to the whole domain. The report names the attribute and never shows the text.
/// </summary>
public sealed class PasswordInDescriptionCheck : IHealthCheck
{
    private static readonly string[] PrivilegedGroups =
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Server Operators", "Backup Operators", "Print Operators", "DnsAdmins"
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0209",
        Title: "Passwords Written Into Description or Info Attributes",
        Category: "Account Security",
        Description: "Finds accounts whose description or info attribute reads like a password (\"Initial password: ...\"), the attributes every authenticated user can read.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.1m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        ExtendedDescription = "Administrators note the initial password of a service account or a new employee in the description so that the next colleague finds it. Both description and info are readable by every authenticated user without any special right, so a single LDAP query returns all of them. Password spraying and credential stuffing tools search for this pattern first; a hit on a service or admin account is a direct take-over. The password is also stored in the replication metadata and in backups.",
        MitigationGuidance = "1. Change the password of every listed account and clear the attribute.\n2. Keep initial passwords out of the directory: hand them over in a password manager or let the user set the first password at the first logon.\n3. Use group managed service accounts for services so that nobody has to note a password.\n4. Add a review of description and info to the joiner and mover process.",
        ValidationSteps = "Get-ADUser -Filter * -Properties description, info | Where-Object { $_.description -match 'pass|pwd|kennwort' -or $_.info -match 'pass|pwd|kennwort' } | Select SamAccountName, description.",
        TierImpact = "Tier 0 / Tier 1 / Tier 2",
        MitreAttackTechniques = new[] { "T1552", "T1087.002" },
        AdditionalReferences = new[] { "https://attack.mitre.org/techniques/T1552/" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Change the password of each listed account, clear the attribute and hand over initial passwords outside the directory.",
            TechnicalBackground = "The scanner reads description and info and keeps only the names of the attributes that read like a password: an assignment such as \"password: Welcome1\" or \"Kennwort ist ...\". The text itself is never stored or shown. A sentence such as \"password never expires\" is not a hit.",
            BestPracticeReference = "https://attack.mitre.org/techniques/T1552/"
        };

        if (users.Count == 0)
        {
            return result.NoData("user accounts");
        }

        bool IsPrivileged(UserAccountInfo user) => user.IsAdminCount || user.GroupMembership.Any(g => PrivilegedGroups.Contains(g, StringComparer.OrdinalIgnoreCase));
        var hits = users.Where(u => u.PasswordHintAttributes.Count > 0).OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase).ToList();
        string Line(UserAccountInfo u) =>
            $"{u.SamAccountName}: the {string.Join(" and ", u.PasswordHintAttributes)} attribute reads like a password (text not shown){(IsPrivileged(u) ? "; privileged account" : string.Empty)}{(u.Enabled ? string.Empty : "; account disabled")}";

        return result.Conclude(
            hits.Where(u => u.Enabled).Select(Line).ToList(),
            hits.Where(u => !u.Enabled).Select(Line).ToList(),
            "No description or info attribute of an account reads like a password.",
            (f, w) => $"Accounts with a password in a readable attribute: {f} enabled, {w} disabled.", warningRisk: 40);
    }
}
