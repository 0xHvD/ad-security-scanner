using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.DomainConfiguration;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>One user or computer account of the lists, with the keys of the marks that apply to it.</summary>
public sealed record InventoryAccount(string Name, string? DistinguishedName, bool Enabled, DateTimeOffset? LastLogon, DateTimeOffset? PasswordLastSet,
    DateTimeOffset? Created, string? OperatingSystem, IReadOnlyList<string> Flags);

/// <summary>
/// All user and computer accounts of the domain (<c>scannerData.accounts</c>). The marks use the rules of the checks they name; a finding can
/// count more cases than the mark (AD-0402 has both inactive computers and old machine passwords). Except for "disabled" and "domain controller", only enabled accounts have marks.
/// </summary>
public sealed class AccountInventory
{
    public const int InactiveAfterDays = 90;
    private const int UserPasswordOldAfterDays = 365;

    /// <summary>Windows changes machine passwords every 30 days (see AD-0402).</summary>
    private const int MachinePasswordOldAfterDays = 90;

    private sealed record Mark(string Key, bool Risk, string? CheckId, string De, string En, string TextDe, string TextEn);

    private static readonly Mark[] UserMarks =
    {
        new("inactive", true, "AD-0401", "Inaktiv", "Inactive",
            "Keine Anmeldung seit mehr als 90 Tagen. Bei Konten ohne Anmeldung zählt das Erstellungsdatum.",
            "No logon for more than 90 days. For an account without a logon, the creation date counts."),
        new("neverLoggedOn", false, null, "Nie angemeldet", "Never logged on",
            "Das Verzeichnis enthält keine Anmeldung für dieses Konto.", "The directory holds no logon for this account."),
        new("passwordNotRequired", true, "AD-0207", "Kennwort möglicherweise leer", "Password may be empty",
            "Das Kennzeichen PASSWD_NOTREQD ist gesetzt: Das Konto darf ein leeres Kennwort haben. Ob es leer ist, steht nicht im Verzeichnis.",
            "The flag PASSWD_NOTREQD is set: the account may have an empty password. The directory does not show whether it is empty."),
        new("passwordHint", true, "AD-0209", "Kennwort in Beschreibung vermutet", "Password suspected in description",
            "Die Beschreibung oder das Feld Info liest sich wie ein Kennwort. Der Text wird nicht gespeichert.",
            "The description or the info field reads like a password. The text is not stored."),
        new("passwordNeverExpires", true, "AD-0206", "Kennwort läuft nie ab", "Password never expires",
            "Das Konto ist vom Ablauf des Kennworts ausgenommen.", "The account is exempt from password expiry."),
        new("passwordOld", true, null, "Kennwort älter als 1 Jahr", "Password older than 1 year",
            "Das Kennwort wurde seit mehr als 365 Tagen nicht geändert.", "The password has not changed for more than 365 days."),
        new("reversibleEncryption", true, "AD-0205", "Umkehrbare Verschlüsselung", "Reversible encryption",
            "Das Kennwort wird so gespeichert, dass es sich zurückrechnen lässt.", "The password is stored in a form that can be turned back into plain text."),
        new("noPreAuthentication", true, "AD-0208", "Ohne Kerberos-Vorauthentifizierung", "No Kerberos pre-authentication",
            "Das Kennwort lässt sich ohne Anmeldung offline angreifen (AS-REP-Roasting).", "The password can be attacked offline without a logon (AS-REP roasting)."),
        new("servicePrincipalName", false, "AD-0501", "Dienstkonto (SPN)", "Service account (SPN)",
            "Das Konto hat einen Dienstprinzipalnamen. Bei einem schwachen Kennwort ist Kerberoasting möglich.",
            "The account has a service principal name. With a weak password, Kerberoasting is possible."),
        new("unconstrainedDelegation", true, "AD-0701", "Uneingeschränkte Delegierung", "Unconstrained delegation",
            "Das Konto kann sich als jeder Benutzer ausgeben, der sich an seinem Dienst anmeldet.", "The account can act as every user who logs on to its service."),
        new("sidHistory", false, "AD-0105", "SID-Verlauf", "SID history",
            "Das Konto trägt SIDs aus einer früheren Domäne und deren Rechte.", "The account carries SIDs of an earlier domain and their rights."),
        new("privileged", false, null, "Privilegiert", "Privileged",
            "Mitglied einer privilegierten Gruppe, auch verschachtelt, oder über adminCount geschützt.",
            "Member of a privileged group, also nested, or protected through adminCount."),
        new("lockedOut", false, null, "Gesperrt", "Locked out",
            "Das Konto war zum Zeitpunkt der Prüfung nach Fehlanmeldungen gesperrt.", "The account was locked out after failed logons at the time of the scan."),
        new("disabled", false, null, "Deaktiviert", "Disabled",
            "Das Konto ist deaktiviert. Weitere Merkmale werden dafür nicht gesetzt.", "The account is disabled. It has no other marks.")
    };

    private static readonly Mark[] ComputerMarks =
    {
        new("inactive", true, "AD-0402", "Inaktiv", "Inactive",
            "Keine Anmeldung seit mehr als 90 Tagen, ohne Domänencontroller. Bei Konten ohne Anmeldung zählt die letzte Kennwortänderung.",
            "No logon for more than 90 days, without domain controllers. For an account without a logon, the last password change counts."),
        new("neverLoggedOn", false, null, "Nie angemeldet", "Never logged on",
            "Das Verzeichnis enthält keine Anmeldung für dieses Konto.", "The directory holds no logon for this account."),
        new("passwordNotRequired", true, "AD-0211", "Kennwort möglicherweise leer", "Password may be empty",
            "Das Kennzeichen PASSWD_NOTREQD ist gesetzt: Das Kennwort kann leer oder der Computername sein. Ob das so ist, steht nicht im Verzeichnis.",
            "The flag PASSWD_NOTREQD is set: the password can be empty or the computer name. The directory does not show whether it is."),
        new("passwordOld", true, "AD-0402", "Computerkennwort älter als 90 Tage", "Machine password older than 90 days",
            "Windows ändert das Kennwort alle 30 Tage. Ein altes Kennwort heißt, dass der Computer fehlt oder die Änderung nicht gelingt.",
            "Windows changes the password every 30 days. An old one means that the computer is gone or cannot change it."),
        new("unsupportedSystem", true, "AD-0406", "Betriebssystem ohne Support", "Unsupported operating system",
            "Aktiver Computer mit einem Betriebssystem, das keine Sicherheitsupdates mehr bekommt.",
            "Active computer with an operating system that gets no security updates any more."),
        new("noLaps", true, "AD-1106", "Ohne LAPS", "Without LAPS",
            "Aktiver Computer, für dessen lokalen Administrator kein LAPS-Kennwort im Verzeichnis steht.",
            "Active computer without a LAPS password for its local administrator in the directory."),
        new("unconstrainedDelegation", true, "AD-0703", "Uneingeschränkte Delegierung", "Unconstrained delegation",
            "Der Computer kann sich als jeder Benutzer ausgeben, der sich an ihm anmeldet. Bei Domänencontrollern ist das normal und nicht markiert.",
            "The computer can act as every user who logs on to it. This is normal for domain controllers, which are not marked."),
        new("sidHistory", false, "AD-0105", "SID-Verlauf", "SID history",
            "Das Konto trägt SIDs aus einer früheren Domäne und deren Rechte.", "The account carries SIDs of an earlier domain and their rights."),
        new("domainController", false, null, "Domänencontroller", "Domain controller",
            "Schreibbarer oder schreibgeschützter Domänencontroller.", "Writable or read-only domain controller."),
        new("disabled", false, null, "Deaktiviert", "Disabled",
            "Das Konto ist deaktiviert. Weitere Merkmale werden dafür nicht gesetzt.", "The account is disabled. It has no other marks.")
    };

    /// <summary>The first part of a distinguished name with its comma, and the domain at the end.</summary>
    private static readonly Regex OutsideLocation = new(@"^(?:\\.|[^,\\])+(?:,|$)|(?:^|,)DC=.*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public IReadOnlyList<InventoryAccount> Users { get; private init; } = Array.Empty<InventoryAccount>();

    public IReadOnlyList<InventoryAccount> Computers { get; private init; } = Array.Empty<InventoryAccount>();

    /// <summary><c>false</c> when the directory did not return every account.</summary>
    public bool UsersComplete { get; private init; }

    public bool ComputersComplete { get; private init; }

    public static async Task<AccountInventory> BuildAsync(IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        var (users, usersRead) = await ReadAsync(adapter.GetUserAccountsAsync, cancellationToken);
        var (computers, computersRead) = await ReadAsync(adapter.GetComputerAccountsAsync, cancellationToken);
        var (groups, _) = await ReadAsync(adapter.GetPrivilegedGroupsAsync, cancellationToken);
        var privileged = groups.Where(g => !g.IsInformational).SelectMany(g => g.EffectiveUsers).Select(u => u.SamAccountName).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // the live adapter reports a list that broke off with these words (SystemDirectoryServicesAdapter)
        bool BrokeOff(string kind) => adapter.CollectionWarnings.Any(w => w.StartsWith(kind + " accounts could not be enumerated completely", StringComparison.Ordinal));

        return new AccountInventory
        {
            Users = users.OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
                .Select(u => new InventoryAccount(u.SamAccountName, u.DistinguishedName, u.Enabled, u.LastLogon, u.PasswordLastSet, u.WhenCreated, null,
                    FlagsOf(u, privileged, now))).ToList(),
            Computers = computers.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
                .Select(c => new InventoryAccount(c.Name.ReplaceLineEndings(" "), c.DistinguishedName, c.Enabled, c.LastLogon, c.PasswordLastSet, c.WhenCreated,
                    c.OperatingSystem, FlagsOf(c, now))).ToList(),
            UsersComplete = usersRead && !BrokeOff("User"),
            ComputersComplete = computersRead && !BrokeOff("Computer")
        };
    }

    /// <summary>The content of <c>scannerData.accounts</c> in the current language.</summary>
    internal object ToFindings(bool anonymize) => new
    {
        inactiveAfterDays = InactiveAfterDays,
        users = List(Users, UserMarks, UsersComplete, anonymize, T(
            "Alle Benutzerkonten der Domäne. Deaktivierte Konten tragen keine weiteren Merkmale. Die letzte Anmeldung (lastLogonTimestamp) ist auf etwa 14 Tage genau.",
            "All user accounts of the domain. Disabled accounts have no other marks. The last logon (lastLogonTimestamp) is accurate to about 14 days.")),
        computers = List(Computers, ComputerMarks, ComputersComplete, anonymize, T(
            "Alle Computerkonten der Domäne. Deaktivierte Konten tragen keine weiteren Merkmale. Die letzte Anmeldung (lastLogonTimestamp) ist auf etwa 14 Tage genau.",
            "All computer accounts of the domain. Disabled accounts have no other marks. The last logon (lastLogonTimestamp) is accurate to about 14 days."))
    };

    private static object List(IReadOnlyList<InventoryAccount> accounts, Mark[] marks, bool complete, bool anonymize, string lead) => new
    {
        lead,
        complete,
        note = complete ? null : T("Die Liste ist unvollständig: Nicht alle Konten waren lesbar.", "The list is incomplete: not every account could be read."),
        total = accounts.Count,
        enabled = accounts.Count(a => a.Enabled),
        flags = marks.Select(m => new
        {
            key = m.Key,
            label = T(m.De, m.En),
            text = T(m.TextDe, m.TextEn),
            risk = m.Risk,
            checkId = m.CheckId,
            count = accounts.Count(a => a.Flags.Contains(m.Key))
        }),
        accounts = accounts.Select(a => new
        {
            // the anonymizer cannot replace names of one or two characters in a text
            name = anonymize && a.Name.Length < 3 ? "***" : a.Name,
            enabled = a.Enabled,
            operatingSystem = a.OperatingSystem,
            lastLogon = Date(a.LastLogon),
            passwordLastSet = Date(a.PasswordLastSet),
            created = Date(a.Created),
            location = a.DistinguishedName is null ? null : OutsideLocation.Replace(a.DistinguishedName, string.Empty),
            flags = a.Flags
        })
    };

    private static IReadOnlyList<string> FlagsOf(UserAccountInfo user, HashSet<string> privileged, DateTimeOffset now)
    {
        if (!user.Enabled)
        {
            return new[] { "disabled" };
        }

        return Keys(
            ("inactive", IsOlder(user.LastLogon ?? user.WhenCreated ?? DateTimeOffset.MinValue, InactiveAfterDays, now)),
            ("neverLoggedOn", user.LastLogon is null),
            ("passwordNotRequired", user.PasswordNotRequired),
            ("passwordHint", user.PasswordHintAttributes.Count > 0),
            ("passwordNeverExpires", user.PasswordNeverExpires),
            ("passwordOld", IsOlder(user.PasswordLastSet, UserPasswordOldAfterDays, now)),
            ("reversibleEncryption", user.PasswordReversibleEncryption),
            ("noPreAuthentication", user.DoNotRequirePreAuthentication),
            ("servicePrincipalName", user.ServicePrincipalNames.Count > 0),
            ("unconstrainedDelegation", user.TrustedForDelegation),
            ("sidHistory", user.SidHistory.Count > 0),
            ("privileged", privileged.Contains(user.SamAccountName) || PrivilegedAccounts.IsPrivileged(user)),
            ("lockedOut", user.IsLockedOut));
    }

    private static IReadOnlyList<string> FlagsOf(ComputerAccountInfo computer, DateTimeOffset now)
    {
        if (!computer.Enabled)
        {
            return Keys(("domainController", computer.IsDomainController), ("disabled", true));
        }

        var member = !computer.IsDomainController && !computer.IsReplicationConflict;
        var active = !computer.IsDomainController && computer.LastLogon is not null && !IsOlder(computer.LastLogon, InactiveAfterDays, now);
        return Keys(
            ("inactive", member && IsOlder(computer.LastLogon ?? computer.PasswordLastSet, InactiveAfterDays, now)),
            ("neverLoggedOn", computer.LastLogon is null),
            ("passwordNotRequired", member && computer.PasswordNotRequired),
            ("passwordOld", member && IsOlder(computer.PasswordLastSet, MachinePasswordOldAfterDays, now)),
            ("unsupportedSystem", active && OperatingSystemLifecycle.Find(computer.OperatingSystem) is { } entry
                && OperatingSystemLifecycle.StateAt(entry, now.UtcDateTime) == SupportState.Unsupported),
            ("noLaps", active && !computer.HasLapsPassword && !LapsCoverageCheck.IsServiceObject(computer)),
            ("unconstrainedDelegation", member && computer.TrustedForDelegation),
            ("sidHistory", computer.SidHistory.Count > 0),
            ("domainController", computer.IsDomainController));
    }

    private static IReadOnlyList<string> Keys(params (string Key, bool Applies)[] marks) => marks.Where(m => m.Applies).Select(m => m.Key).ToList();

    private static bool IsOlder(DateTimeOffset? date, int days, DateTimeOffset now) => date is { } at && now - at > TimeSpan.FromDays(days);

    private static string? Date(DateTimeOffset? date) => date?.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    private static string T(string german, string english) => Loc.IsGerman ? german : english;

    /// <summary>A list that cannot be read never stops the run: it is empty and shown as incomplete.</summary>
    private static async Task<(IReadOnlyCollection<T> Items, bool Read)> ReadAsync<T>(Func<CancellationToken, Task<IReadOnlyCollection<T>>> read, CancellationToken cancellationToken)
    {
        try
        {
            return (await read(cancellationToken), true);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return (Array.Empty<T>(), false);
        }
    }
}
