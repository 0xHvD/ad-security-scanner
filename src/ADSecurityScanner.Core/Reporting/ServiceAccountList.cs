using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The accounts that run services (<c>scannerData.accounts.serviceAccounts</c>): managed service accounts, users with a service principal name and
/// users whose name says so. The directory has no mark for a service account, so <c>recognizedBy</c> names the reason for every one.
/// </summary>
internal static class ServiceAccountList
{
    /// <summary>"svc_sql", "svc-sql", "svcsql", "service.web", "sql_svc", "dienst-backup"; not "servicedesk".</summary>
    private static readonly Regex ServiceName = new(@"^svc|^(?:service|dienst)[-_.]|[-_.](?:svc|service|dienst)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>The list in the current language; <paramref name="location"/> shortens a distinguished name when the report is anonymized.</summary>
    public static object Build(IReadOnlyCollection<UserAccountInfo> users, bool usersComplete, ManagedServiceAccountScan managed, IReadOnlyList<InventoryGroup> groups,
        IReadOnlySet<string> privileged, DateTimeOffset now, bool anonymize, Func<string, string> location)
    {
        // the host and the account behind the class of an SPN are names as well
        IEnumerable<string> Spns(IEnumerable<string> names) => anonymize ? names.Select(n => n.Split('/')[0] + "/***").Distinct() : names;
        string? Date(DateTimeOffset? date) => date?.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

        var rows = users.Select(u => (User: u, Reason: Reason(u))).Where(x => x.Reason is not null).Select(x =>
        {
            var u = x.User;
            var memberOf = groups.Where(g => g.Members.Any(m => string.Equals(m.Name, u.SamAccountName, StringComparison.OrdinalIgnoreCase))).Select(g => g.Name).ToList();
            var lastUse = u.LastLogon ?? u.WhenCreated ?? DateTimeOffset.MinValue;
            return new
            {
                name = u.SamAccountName,
                type = T("Benutzer", "User"),
                recognizedBy = x.Reason,
                enabled = u.AccessDenied ? (bool?)null : u.Enabled,
                active = u.AccessDenied ? (bool?)null : u.Enabled && now - lastUse <= TimeSpan.FromDays(AccountInventory.InactiveAfterDays),
                privileged = memberOf.Count > 0 || privileged.Contains(u.SamAccountName) || PrivilegedAccounts.IsPrivileged(u),
                passwordNeverExpires = u.AccessDenied ? (bool?)null : u.PasswordNeverExpires,
                passwordLastSet = Date(u.PasswordLastSet),
                lastLogon = Date(u.LastLogon),
                encryption = (string?)Encryption(u),
                delegation = (string?)Delegation(u),
                servicePrincipalNames = Spns(u.ServicePrincipalNames),
                delegationTargets = Spns(u.DelegationTargets),
                privilegedGroups = (IReadOnlyList<string>)memberOf,
                passwordReaders = Enumerable.Empty<string>(),
                noPreAuthentication = u.AccessDenied ? (bool?)null : u.DoNotRequirePreAuthentication,
                reversibleEncryption = u.AccessDenied ? (bool?)null : u.PasswordReversibleEncryption,
                cannotBeDelegated = u.AccessDenied ? (bool?)null : u.SensitiveAndNotDelegated,
                lockedOut = (bool?)u.IsLockedOut,
                created = Date(u.WhenCreated),
                distinguishedName = u.DistinguishedName is null ? null : anonymize ? location(u.DistinguishedName) : u.DistinguishedName
            };
        }).Concat(managed.Accounts.Select(a => new
        {
            name = a.Name,
            type = a.Kind == ManagedServiceAccountKind.Delegated ? "dMSA" : "gMSA",
            recognizedBy = (string?)T("Verwaltetes Dienstkonto", "Managed service account"),
            enabled = (bool?)a.Enabled,
            active = (bool?)null,
            privileged = a.PrivilegedGroups.Count > 0,
            passwordNeverExpires = (bool?)null,
            passwordLastSet = (string?)null,
            lastLogon = (string?)null,
            encryption = (string?)null,
            delegation = (string?)null,
            servicePrincipalNames = Enumerable.Empty<string>(),
            delegationTargets = Enumerable.Empty<string>(),
            privilegedGroups = a.PrivilegedGroups,
            passwordReaders = a.PasswordReaders.Select(r => anonymize ? "***" : r.Name),
            noPreAuthentication = (bool?)null,
            reversibleEncryption = (bool?)null,
            cannotBeDelegated = (bool?)null,
            lockedOut = (bool?)null,
            created = (string?)null,
            distinguishedName = (string?)(anonymize ? location(a.DistinguishedName) : a.DistinguishedName)
        }));

        var gaps = new[]
        {
            usersComplete ? null : T("Die Benutzerkonten waren nicht vollständig lesbar.", "The user accounts could not be read completely."),
            managed.HasData ? null : T("Die verwalteten Dienstkonten (gMSA, dMSA) waren nicht lesbar.", "The managed service accounts (gMSA, dMSA) could not be read.")
        }.OfType<string>().ToList();
        return new
        {
            lead = T("Verwaltete Dienstkonten (gMSA, dMSA), Benutzer mit einem Dienstprinzipalnamen (SPN) und Benutzer, deren Name auf ein Dienstkonto hinweist. Dienstkonten ohne diese Merkmale erkennt die Prüfung nicht. Ein Klick auf den Namen zeigt alle Attribute.",
                "Managed service accounts (gMSA, dMSA), users with a service principal name (SPN) and users whose name points to a service account. The scan does not recognize service accounts without these signs. A click on the name shows all attributes."),
            note = gaps.Count == 0 ? null : string.Join(' ', gaps),
            accounts = rows.OrderBy(r => r.name, StringComparer.OrdinalIgnoreCase).ToList()
        };
    }

    private static string? Reason(UserAccountInfo user) =>
        // krbtgt has an SPN, but it is the account of the Kerberos service itself
        string.Equals(user.SamAccountName, "krbtgt", StringComparison.OrdinalIgnoreCase) ? null
        : user.ServicePrincipalNames.Count > 0 ? "SPN"
        : user.IsServiceAccount || ServiceName.IsMatch(user.SamAccountName) ? T("Name", "Name")
        : null;

    /// <summary>The Kerberos encryption types of msDS-SupportedEncryptionTypes.</summary>
    private static string Encryption(UserAccountInfo user)
    {
        var types = user.SupportedEncryptionTypes;
        var names = new[] { (user.UseDesKeyOnly || (types & 0x3) != 0, "DES"), ((types & 0x4) != 0, "RC4"), ((types & 0x18) != 0, "AES") }.Where(t => t.Item1).Select(t => t.Item2).ToList();
        return names.Count == 0 ? T("Nicht festgelegt", "Not set") : string.Join(", ", names);
    }

    private static string Delegation(UserAccountInfo user) =>
        user.TrustedForDelegation ? T("Uneingeschränkt", "Unconstrained")
        : user.DelegationTargets.Count > 0 && user.TrustedToAuthForDelegation ? T("Eingeschränkt, mit Protokollübergang", "Constrained, with protocol transition")
        : user.DelegationTargets.Count > 0 ? T("Eingeschränkt", "Constrained")
        : user.HasResourceBasedDelegation ? T("Ressourcenbasiert", "Resource-based")
        : T("Keine", "None");

    private static string T(string german, string english) => Loc.IsGerman ? german : english;
}
