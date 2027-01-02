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

/// <summary>A user of a privileged group; <c>null</c> for a value the directory did not return.</summary>
public sealed record InventoryMember(string Name, bool Enabled, bool Active, bool PasswordNeverExpires, bool? LockedOut, bool SmartCardRequired, bool ServiceAccount,
    bool CannotBeDelegated, DateTimeOffset? Created, DateTimeOffset? LastLogon, DateTimeOffset? PasswordLastSet, bool ProtectedUser, string? DistinguishedName);

/// <summary>A built-in privileged group with all its users, direct and nested.</summary>
public sealed record InventoryGroup(string Name, IReadOnlyList<InventoryMember> Members, IReadOnlyList<string> NestedGroups, IReadOnlyList<string> Computers, int ExternalMembers);

/// <summary>
/// All user and computer accounts of the domain (<c>scannerData.accounts</c>). The marks use the rules of the checks they name; a finding can
/// count more cases than the mark (AD-0402 has both inactive computers and old machine passwords). A disabled account has only the marks that stay a risk when somebody enables it.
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
        new("enabled", false, null, "Aktiviert", "Enabled", "Das Konto ist aktiviert.", "The account is enabled."),
        new("disabled", false, null, "Deaktiviert", "Disabled",
            "Das Konto ist deaktiviert. Markiert werden dafür nur die uneingeschränkte Delegierung und die primäre Gruppe.",
            "The account is disabled. Only unconstrained delegation and the primary group are marked for it."),
        new("active", false, null, "Aktiv", "Active", "Aktiviert und nicht inaktiv.", "Enabled and not inactive."),
        new("inactive", true, "AD-0401", "Inaktiv", "Inactive",
            "Keine Anmeldung seit mehr als 90 Tagen. Bei Konten ohne Anmeldung zählt das Erstellungsdatum.",
            "No logon for more than 90 days. For an account without a logon, the creation date counts."),
        new("accessDenied", true, null, "Zugriff verweigert", "Access denied",
            "Das Konto wurde gefunden, aber sein Zustand war für das Prüfkonto nicht lesbar. Es zählt weder als aktiviert noch als deaktiviert. Objekte, die das Prüfkonto gar nicht sieht, fehlen in der Liste.",
            "The account was found, but the scan account could not read its state. It counts neither as enabled nor as disabled. Objects that the scan account cannot see at all are missing from the list."),
        new("lockedOut", false, null, "Gesperrt", "Locked out",
            "Das Konto war zum Zeitpunkt der Prüfung nach Fehlanmeldungen gesperrt.", "The account was locked out after failed logons at the time of the scan."),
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
        new("unconstrainedDelegation", true, "AD-0701", "Uneingeschränkte Delegierung (aktiviert)", "Unconstrained delegation (enabled)",
            "Das Konto kann sich als jeder Benutzer ausgeben, der sich an seinem Dienst anmeldet.", "The account can act as every user who logs on to its service."),
        new("unconstrainedDelegationDisabled", true, null, "Uneingeschränkte Delegierung (deaktiviert)", "Unconstrained delegation (disabled)",
            "Das Konto ist deaktiviert, das Recht ist aber noch eingetragen und gilt wieder, sobald es jemand aktiviert.",
            "The account is disabled, but the right is still set and applies again as soon as someone enables it."),
        new("badPrimaryGroup", true, null, "Falsche primäre Gruppe", "Bad primary group",
            "Die primäre Gruppe ist weder Domain Users (513) noch Domain Guests (514).", "The primary group is neither Domain Users (513) nor Domain Guests (514)."),
        new("desEnabled", true, "AD-0504", "DES aktiviert", "DES enabled",
            "Das Konto darf Kerberos-Tickets mit DES verwenden. Diese Verschlüsselung gilt als gebrochen.", "The account may use Kerberos tickets with DES. This encryption is broken."),
        new("sidHistory", false, "AD-0105", "SID-Verlauf", "SID history",
            "Das Konto trägt SIDs aus einer früheren Domäne und deren Rechte.", "The account carries SIDs of an earlier domain and their rights."),
        new("privileged", false, null, "Privilegiert", "Privileged",
            "Mitglied einer privilegierten Gruppe, auch verschachtelt, oder über adminCount geschützt.",
            "Member of a privileged group, also nested, or protected through adminCount.")
    };

    private static readonly Mark[] ComputerMarks =
    {
        new("enabled", false, null, "Aktiviert", "Enabled",
            "Das Konto ist aktiviert.", "The account is enabled."),
        new("disabled", false, null, "Deaktiviert", "Disabled",
            "Das Konto ist deaktiviert. Inaktivität, altes Kennwort und fehlendes LAPS werden dafür nicht markiert.", "The account is disabled. Inactivity, an old password and missing LAPS are not marked for it."),
        new("active", false, null, "Aktiv", "Active",
            "Aktiviert und nicht inaktiv. Domänencontroller zählen immer als aktiv, solange sie aktiviert sind.", "Enabled and not inactive. Domain controllers always count as active while they are enabled."),
        new("inactive", true, "AD-0402", "Inaktiv", "Inactive",
            "Keine Anmeldung seit mehr als 90 Tagen, ohne Domänencontroller. Bei Konten ohne Anmeldung zählt die letzte Kennwortänderung.",
            "No logon for more than 90 days, without domain controllers. For an account without a logon, the last password change counts."),
        new("accessDenied", true, null, "Zugriff verweigert", "Access denied",
            "Das Konto wurde gefunden, aber sein Zustand war für das Prüfkonto nicht lesbar. Es zählt weder als aktiviert noch als deaktiviert. Objekte, die das Prüfkonto gar nicht sieht, fehlen in der Liste.",
            "The account was found, but the scan account could not read its state. It counts neither as enabled nor as disabled. Objects that the scan account cannot see at all are missing from the list."),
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
        new("unconstrainedDelegation", true, "AD-0703", "Uneingeschränkte Delegierung (aktiviert)", "Unconstrained delegation (enabled)",
            "Der Computer kann sich als jeder Benutzer ausgeben, der sich an ihm anmeldet. Bei Domänencontrollern ist das normal und nicht markiert.",
            "The computer can act as every user who logs on to it. This is normal for domain controllers, which are not marked."),
        new("unconstrainedDelegationDisabled", true, null, "Uneingeschränkte Delegierung (deaktiviert)", "Unconstrained delegation (disabled)",
            "Das Konto ist deaktiviert, das Recht ist aber noch eingetragen und gilt wieder, sobald es jemand aktiviert.",
            "The account is disabled, but the right is still set and applies again as soon as someone enables it."),
        new("badPrimaryGroup", true, null, "Falsche primäre Gruppe", "Bad primary group",
            "Die primäre Gruppe ist nicht die vorgesehene: Domain Computers (515), Domain Controllers (516) oder Read-only Domain Controllers (521).",
            "The primary group is not the intended one: Domain Computers (515), Domain Controllers (516) or Read-only Domain Controllers (521)."),
        new("reversibleEncryption", true, null, "Umkehrbare Verschlüsselung", "Reversible password",
            "Das Kennwort wird so gespeichert, dass es sich zurückrechnen lässt.", "The password is stored in a form that can be turned back into plain text."),
        new("sidHistory", false, "AD-0105", "SID-Verlauf", "SID history",
            "Das Konto trägt SIDs aus einer früheren Domäne und deren Rechte.", "The account carries SIDs of an earlier domain and their rights."),
        new("domainController", false, null, "Domänencontroller", "Domain controller",
            "Schreibbarer oder schreibgeschützter Domänencontroller.", "Writable or read-only domain controller.")
    };

    /// <summary>The first part of a distinguished name with its comma, and the domain at the end.</summary>
    private static readonly Regex OutsideLocation = new(@"^(?:\\.|[^,\\])+(?:,|$)|(?:^|,)DC=.*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public IReadOnlyList<InventoryAccount> Users { get; private init; } = Array.Empty<InventoryAccount>();

    public IReadOnlyList<InventoryAccount> Computers { get; private init; } = Array.Empty<InventoryAccount>();

    public IReadOnlyList<InventoryGroup> Groups { get; private init; } = Array.Empty<InventoryGroup>();

    public bool GroupsRead { get; private init; }

    /// <summary>Writes the service accounts in the current language; the argument says if the report is anonymized.</summary>
    private Func<bool, object> ServiceAccounts { get; init; } = _ => new { };

    /// <summary><c>false</c> when the directory did not return every account.</summary>
    public bool UsersComplete { get; private init; }

    public bool ComputersComplete { get; private init; }

    public static async Task<AccountInventory> BuildAsync(IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        var (users, usersRead) = await ReadAsync(adapter.GetUserAccountsAsync, cancellationToken);
        var (computers, computersRead) = await ReadAsync(adapter.GetComputerAccountsAsync, cancellationToken);
        var (groups, groupsRead) = await ReadAsync(adapter.GetPrivilegedGroupsAsync, cancellationToken);
        var managed = await ReadManagedAsync(adapter, cancellationToken);
        var privileged = groups.Where(g => !g.IsInformational).SelectMany(g => g.EffectiveUsers).Select(u => u.SamAccountName).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // the live adapter reports a list that broke off with these words (SystemDirectoryServicesAdapter)
        bool BrokeOff(string kind) => adapter.CollectionWarnings.Any(w => w.StartsWith(kind + " accounts could not be enumerated completely", StringComparison.Ordinal));

        var inventoryGroups = GroupsOf(groups, users, now);
        var usersComplete = usersRead && !BrokeOff("User");
        return new AccountInventory
        {
            Users = users.OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
                .Select(u => new InventoryAccount(u.SamAccountName, u.DistinguishedName, u.Enabled && !u.AccessDenied, u.LastLogon, u.PasswordLastSet, u.WhenCreated, null,
                    FlagsOf(u, privileged, now))).ToList(),
            Computers = computers.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
                .Select(c => new InventoryAccount(c.Name.ReplaceLineEndings(" "), c.DistinguishedName, c.Enabled && !c.AccessDenied, c.LastLogon, c.PasswordLastSet, c.WhenCreated,
                    c.OperatingSystem, FlagsOf(c, now))).ToList(),
            Groups = inventoryGroups,
            ServiceAccounts = anonymize => ServiceAccountList.Build(users, usersComplete, managed, inventoryGroups, privileged, now, anonymize,
                dn => OutsideLocation.Replace(dn, string.Empty)),
            GroupsRead = groupsRead && groups.Count > 0,
            UsersComplete = usersComplete,
            ComputersComplete = computersRead && !BrokeOff("Computer")
        };
    }

    /// <summary>The primary group is not in <c>memberOf</c>: an account whose primary group is Domain Admins is found by its number only.</summary>
    private static readonly IReadOnlyDictionary<string, int> PrimaryGroupIds = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
    {
        ["Domain Admins"] = 512, ["Cert Publishers"] = 517, ["Schema Admins"] = 518, ["Enterprise Admins"] = 519, ["Group Policy Creator Owners"] = 520
    };

    private static IReadOnlyList<InventoryGroup> GroupsOf(IReadOnlyCollection<PrivilegedGroupInfo> groups, IReadOnlyCollection<UserAccountInfo> users, DateTimeOffset now)
    {
        var byName = groups.DistinctBy(g => g.Name, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Name, StringComparer.OrdinalIgnoreCase);
        var accounts = users.DistinctBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase).ToDictionary(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase);

        InventoryMember Member(string name, bool enabled, DateTimeOffset? lastLogon, DateTimeOffset? created, DateTimeOffset? passwordLastSet, bool neverExpires, bool smartCard,
            bool service, bool cannotBeDelegated, bool protectedUser, string? dn) =>
            new(name, enabled, enabled && !IsOlder(lastLogon ?? created ?? DateTimeOffset.MinValue, InactiveAfterDays, now), neverExpires,
                accounts.TryGetValue(name, out var account) ? account.IsLockedOut : null, smartCard, service, cannotBeDelegated, created ?? accounts.GetValueOrDefault(name)?.WhenCreated,
                lastLogon, passwordLastSet, protectedUser, dn);

        // a group has the members of its nested groups too; "seen" stops at a circle
        void Collect(PrivilegedGroupInfo group, HashSet<string> seen, Dictionary<string, InventoryMember> members)
        {
            if (!seen.Add(group.Name))
            {
                return;
            }

            foreach (var m in group.EffectiveUsers)
            {
                var created = m.WhenCreated ?? accounts.GetValueOrDefault(m.SamAccountName)?.WhenCreated;
                members.TryAdd(m.SamAccountName, Member(m.SamAccountName, m.Enabled, m.LastLogon, created, m.PasswordLastSet, m.PasswordNeverExpires, m.SmartCardRequired,
                    m.IsServiceAccount, !m.CanBeDelegated, m.IsProtectedUser, m.DistinguishedName));
            }

            var id = PrimaryGroupIds.GetValueOrDefault(group.Name);
            foreach (var u in group.DirectMembers.Select(d => accounts.GetValueOrDefault(d)).OfType<UserAccountInfo>().Concat(accounts.Values.Where(u => id > 0 && u.PrimaryGroupId == id)))
            {
                members.TryAdd(u.SamAccountName, Member(u.SamAccountName, u.Enabled, u.LastLogon, u.WhenCreated, u.PasswordLastSet, u.PasswordNeverExpires, u.SmartCardRequired,
                    u.ServicePrincipalNames.Count > 0, u.SensitiveAndNotDelegated, u.IsProtectedUser, u.DistinguishedName));
            }

            foreach (var nested in group.NestedGroups.Select(n => byName.GetValueOrDefault(n)).OfType<PrivilegedGroupInfo>())
            {
                Collect(nested, seen, members);
            }
        }

        return byName.Values.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            var members = new Dictionary<string, InventoryMember>(StringComparer.OrdinalIgnoreCase);
            Collect(g, new HashSet<string>(StringComparer.OrdinalIgnoreCase), members);
            return new InventoryGroup(g.Name, members.Values.OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase).ToList(), g.NestedGroups, g.ComputerMembers, g.ExternalMemberCount);
        }).ToList();
    }

    private static async Task<ManagedServiceAccountScan> ReadManagedAsync(IActiveDirectoryAdapter adapter, CancellationToken cancellationToken)
    {
        try
        {
            return await adapter.GetManagedServiceAccountsAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new ManagedServiceAccountScan();
        }
    }

    private object GroupList(bool anonymize) => new
    {
        lead = T("Die integrierten Gruppen mit administrativen Rechten und alle Benutzer darin, direkt oder über verschachtelte Gruppen. Ein Klick auf den Namen zeigt die Mitglieder.",
            "The built-in groups with administrative rights and all users in them, directly or through nested groups. A click on the name shows the members."),
        note = GroupsRead ? null : T("Die privilegierten Gruppen waren nicht lesbar.", "The privileged groups could not be read."),
        groups = Groups.Select(g => new
        {
            name = g.Name,
            nestedGroups = g.NestedGroups,
            computers = g.Computers,
            externalMembers = g.ExternalMembers,
            members = g.Members.Select(m => new
            {
                name = anonymize && m.Name.Length < 3 ? "***" : m.Name,
                enabled = m.Enabled,
                active = m.Active,
                passwordNeverExpires = m.PasswordNeverExpires,
                lockedOut = m.LockedOut,
                smartCardRequired = m.SmartCardRequired,
                serviceAccount = m.ServiceAccount,
                cannotBeDelegated = m.CannotBeDelegated,
                created = Date(m.Created),
                lastLogon = Date(m.LastLogon),
                passwordLastSet = Date(m.PasswordLastSet),
                protectedUser = m.ProtectedUser,
                // the common name can be the real name of a person, which the anonymizer does not know
                distinguishedName = m.DistinguishedName is null ? null : anonymize ? OutsideLocation.Replace(m.DistinguishedName, string.Empty) : m.DistinguishedName
            })
        })
    };

    /// <summary>The content of <c>scannerData.accounts</c> in the current language.</summary>
    internal object ToFindings(bool anonymize) => new
    {
        inactiveAfterDays = InactiveAfterDays,
        privilegedGroups = GroupList(anonymize),
        serviceAccounts = ServiceAccounts(anonymize),
        users = List(Users, UserMarks, UsersComplete, anonymize, T(
            "Alle Benutzerkonten der Domäne. Ein Klick auf einen Spaltenkopf sortiert die Tabelle. Die letzte Anmeldung (lastLogonTimestamp) ist auf etwa 14 Tage genau.",
            "All user accounts of the domain. A click on a column header sorts the table. The last logon (lastLogonTimestamp) is accurate to about 14 days.")),
        computers = List(Computers, ComputerMarks, ComputersComplete, anonymize, T(
            "Alle Computerkonten der Domäne. Ein Klick auf einen Spaltenkopf sortiert die Tabelle. Die letzte Anmeldung (lastLogonTimestamp) ist auf etwa 14 Tage genau.",
            "All computer accounts of the domain. A click on a column header sorts the table. The last logon (lastLogonTimestamp) is accurate to about 14 days."))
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
        if (user.AccessDenied)
        {
            return new[] { "accessDenied" };
        }

        // 0: the primary group was not collected
        var badPrimaryGroup = user.PrimaryGroupId is not (0 or 513 or 514);
        if (!user.Enabled)
        {
            return Keys(("disabled", true), ("unconstrainedDelegationDisabled", user.TrustedForDelegation), ("badPrimaryGroup", badPrimaryGroup));
        }

        var inactive = IsOlder(user.LastLogon ?? user.WhenCreated ?? DateTimeOffset.MinValue, InactiveAfterDays, now);
        return Keys(
            ("enabled", true),
            ("active", !inactive),
            ("inactive", inactive),
            ("lockedOut", user.IsLockedOut),
            ("neverLoggedOn", user.LastLogon is null),
            ("passwordNotRequired", user.PasswordNotRequired),
            ("passwordHint", user.PasswordHintAttributes.Count > 0),
            ("passwordNeverExpires", user.PasswordNeverExpires),
            ("passwordOld", IsOlder(user.PasswordLastSet, UserPasswordOldAfterDays, now)),
            ("reversibleEncryption", user.PasswordReversibleEncryption),
            ("noPreAuthentication", user.DoNotRequirePreAuthentication),
            ("servicePrincipalName", user.ServicePrincipalNames.Count > 0),
            ("unconstrainedDelegation", user.TrustedForDelegation),
            ("badPrimaryGroup", badPrimaryGroup),
            // DES-CBC-CRC and DES-CBC-MD5
            ("desEnabled", user.UseDesKeyOnly || (user.SupportedEncryptionTypes & 0x3) != 0),
            ("sidHistory", user.SidHistory.Count > 0),
            ("privileged", privileged.Contains(user.SamAccountName) || PrivilegedAccounts.IsPrivileged(user)));
    }

    private static IReadOnlyList<string> FlagsOf(ComputerAccountInfo computer, DateTimeOffset now)
    {
        if (computer.AccessDenied)
        {
            return new[] { "accessDenied" };
        }

        // 0: the primary group was not collected
        var intended = computer.IsReadOnlyDomainController ? 521 : computer.IsDomainController ? 516 : 515;
        var badPrimaryGroup = computer.PrimaryGroupId != 0 && computer.PrimaryGroupId != intended;
        if (!computer.Enabled)
        {
            return Keys(("disabled", true), ("unconstrainedDelegationDisabled", computer.TrustedForDelegation && !computer.IsDomainController), ("badPrimaryGroup", badPrimaryGroup),
                ("reversibleEncryption", computer.PasswordReversibleEncryption), ("sidHistory", computer.SidHistory.Count > 0), ("domainController", computer.IsDomainController));
        }

        var member = !computer.IsDomainController && !computer.IsReplicationConflict;
        var active = !computer.IsDomainController && computer.LastLogon is not null && !IsOlder(computer.LastLogon, InactiveAfterDays, now);
        var inactive = member && IsOlder(computer.LastLogon ?? computer.PasswordLastSet, InactiveAfterDays, now);
        return Keys(
            ("enabled", true),
            ("active", !inactive),
            ("inactive", inactive),
            ("neverLoggedOn", computer.LastLogon is null),
            ("passwordNotRequired", member && computer.PasswordNotRequired),
            ("passwordOld", member && IsOlder(computer.PasswordLastSet, MachinePasswordOldAfterDays, now)),
            ("unsupportedSystem", active && OperatingSystemLifecycle.Find(computer.OperatingSystem, computer.OperatingSystemVersion) is { } entry
                && OperatingSystemLifecycle.StateAt(entry, now.UtcDateTime) == SupportState.Unsupported),
            ("noLaps", active && !computer.HasLapsPassword && !LapsCoverageCheck.IsServiceObject(computer)),
            ("unconstrainedDelegation", member && computer.TrustedForDelegation),
            ("badPrimaryGroup", badPrimaryGroup),
            ("reversibleEncryption", computer.PasswordReversibleEncryption),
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
