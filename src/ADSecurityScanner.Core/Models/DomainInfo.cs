namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Domain- and forest-level facts required by several domain-level checks
/// (functional levels, KRBTGT age, Guest account, MachineAccountQuota, Recycle Bin, ...).
/// </summary>
public sealed record DomainInfo
{
    /// <summary>
    /// Functional level values as published in RootDSE (domainFunctionality / forestFunctionality).
    /// </summary>
    public static class FunctionalLevels
    {
        public const int Windows2000 = 0;
        public const int Windows2003Interim = 1;
        public const int Windows2003 = 2;
        public const int Windows2008 = 3;
        public const int Windows2008R2 = 4;
        public const int Windows2012 = 5;
        public const int Windows2012R2 = 6;
        public const int Windows2016 = 7;
        public const int Windows2025 = 10;

        public static string Describe(int level) => level switch
        {
            Windows2000 => "Windows 2000",
            Windows2003Interim => "Windows 2003 interim",
            Windows2003 => "Windows 2003",
            Windows2008 => "Windows 2008",
            Windows2008R2 => "Windows 2008 R2",
            Windows2012 => "Windows 2012",
            Windows2012R2 => "Windows 2012 R2",
            Windows2016 => "Windows 2016",
            Windows2025 => "Windows 2025",
            _ => $"Unknown ({level})"
        };
    }

    /// <summary>
    /// Schema version of Windows Server 2012 R2, which introduced the Protected Users group.
    /// </summary>
    public const int SchemaVersionProtectedUsers = 69;

    /// <summary>
    /// <c>false</c> when the adapter could not collect domain-level data; checks then report "not applicable".
    /// </summary>
    public bool HasData { get; init; }

    public string DomainName { get; init; } = string.Empty;

    /// <summary>
    /// Pre-Windows 2000 (NetBIOS) name of the domain, for example <c>CONTOSO</c>.
    /// </summary>
    public string NetBiosName { get; init; } = string.Empty;

    /// <summary>
    /// Creation time of the domain object (<c>whenCreated</c>), <c>null</c> when unknown.
    /// </summary>
    public DateTimeOffset? CreatedAt { get; init; }

    public string ForestName { get; init; } = string.Empty;

    /// <summary>
    /// Names of all domains of the forest (empty when they could not be enumerated).
    /// </summary>
    public IReadOnlyCollection<string> ForestDomains { get; init; } = Array.Empty<string>();

    /// <summary>
    /// SID of the domain (S-1-5-21-x-y-z), used to tell same-domain from foreign SIDs in sIDHistory.
    /// </summary>
    public string DomainSid { get; init; } = string.Empty;

    /// <summary>
    /// SID of the forest root domain; the Enterprise Admins and Schema Admins groups carry its domain part.
    /// </summary>
    public string ForestRootSid { get; init; } = string.Empty;

    public int DomainFunctionalLevel { get; init; }

    public int ForestFunctionalLevel { get; init; }

    public int SchemaVersion { get; init; }

    /// <summary>
    /// Last password change of the krbtgt account (null when unknown).
    /// </summary>
    public DateTimeOffset? KrbtgtPasswordLastSet { get; init; }

    public bool GuestAccountEnabled { get; init; }

    /// <summary>
    /// Value of ms-DS-MachineAccountQuota on the domain object (Windows default: 10).
    /// </summary>
    public int MachineAccountQuota { get; init; } = 10;

    public bool RecycleBinEnabled { get; init; }

    /// <summary>
    /// tombstoneLifetime of the forest in days (the value that applies when the attribute is not set is 60); 0 when it could not be read.
    /// </summary>
    public int TombstoneLifetimeDays { get; init; }

    /// <summary>
    /// Members of the Schema Admins group (should be empty outside schema updates).
    /// </summary>
    public IReadOnlyCollection<string> SchemaAdminMembers { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Objects that belong to Schema Admins only through nested groups (the group itself is listed in <see cref="SchemaAdminMembers"/>).
    /// </summary>
    public IReadOnlyCollection<string> SchemaAdminNestedMembers { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Non-default members of "Pre-Windows 2000 Compatible Access" (anything except Authenticated Users, Everyone, Anonymous).
    /// </summary>
    public IReadOnlyCollection<string> PreWindows2000NonDefaultMembers { get; init; } = Array.Empty<string>();

    public bool PreWindows2000AnonymousAccess { get; init; }

    public bool PreWindows2000AuthenticatedUsers { get; init; }

    /// <summary>
    /// Raw dSHeuristics string from CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration.
    /// </summary>
    public string? DsHeuristics { get; init; }

    /// <summary>
    /// <c>true</c> when the legacy LAPS (ms-Mcs-AdmPwd) or Windows LAPS (msLAPS-Password) schema extension is installed.
    /// </summary>
    public bool LapsSchemaInstalled { get; init; }

    /// <summary>
    /// schemaIDGUID of the schema objects in <see cref="SchemaObjects.Tracked"/> that exist in this forest, by their lDAPDisplayName. The GUID is what an
    /// access control entry carries as its object type, so it is what tells "may read the LAPS password" from "may read any property". Objects that
    /// are not in the schema (no LAPS, no Windows Server 2025 schema) are missing from the list.
    /// </summary>
    public IReadOnlyDictionary<string, Guid> SchemaGuids { get; init; } = new Dictionary<string, Guid>();

    /// <summary>
    /// sAMAccountName of the built-in Administrator account (RID 500), which may have been renamed. Empty when it could not be read.
    /// </summary>
    public string AdministratorName { get; init; } = string.Empty;

    public bool AdministratorEnabled { get; init; } = true;

    /// <summary>
    /// Last logon of the built-in Administrator (lastLogonTimestamp, accurate to about 14 days).
    /// </summary>
    public DateTimeOffset? AdministratorLastLogon { get; init; }

    public DateTimeOffset? AdministratorPasswordLastSet { get; init; }

    /// <summary>
    /// Distinguished name of the container that receives new computer accounts (redircmp); <c>CN=Computers,...</c> by default.
    /// </summary>
    public string? DefaultComputersContainer { get; init; }

    /// <summary>
    /// Distinguished name of the container that receives new user accounts (redirusr); <c>CN=Users,...</c> by default.
    /// </summary>
    public string? DefaultUsersContainer { get; init; }

    /// <summary>
    /// Names of the parts (see <see cref="DomainInfoParts"/>) that could not be read although the rest could; their values are
    /// defaults and say nothing, so checks that depend on them report "not applicable".
    /// </summary>
    public IReadOnlyCollection<string> UnreadableParts { get; init; } = Array.Empty<string>();

    public bool IsReadable(string part) => HasData && !UnreadableParts.Contains(part, StringComparer.OrdinalIgnoreCase);
}

/// <summary>Names of the separately collected parts of <see cref="DomainInfo"/>.</summary>
/// <summary>Schema objects whose GUID the assessment needs to recognise in access control entries.</summary>
public static class SchemaObjects
{
    public const string LapsLegacyPassword = "ms-Mcs-AdmPwd";
    public const string WindowsLapsPassword = "msLAPS-Password";
    public const string WindowsLapsEncryptedPassword = "msLAPS-EncryptedPassword";
    public const string WindowsLapsEncryptedPasswordHistory = "msLAPS-EncryptedPasswordHistory";

    /// <summary>Class of the delegated managed service accounts (Windows Server 2025).</summary>
    public const string DelegatedManagedServiceAccount = "msDS-DelegatedManagedServiceAccount";

    /// <summary>The attributes that hold a local administrator password.</summary>
    public static IReadOnlyList<string> LapsAttributes { get; } = new[]
    {
        LapsLegacyPassword, WindowsLapsPassword, WindowsLapsEncryptedPassword, WindowsLapsEncryptedPasswordHistory
    };

    /// <summary>Everything that is looked up in the schema.</summary>
    public static IReadOnlyList<string> Tracked { get; } = LapsAttributes.Concat(new[] { DelegatedManagedServiceAccount }).ToArray();
}

public static class DomainInfoParts
{
    public const string Krbtgt = "krbtgt";
    public const string Guest = "guest";
    public const string Administrator = "administrator";
    public const string DefaultContainers = "default containers";
    public const string RecycleBin = "recycle bin";
    public const string SchemaAdmins = "schema admins";
    public const string PreWindows2000 = "pre-windows 2000";
    public const string DsHeuristics = "dsheuristics";
    public const string Schema = "schema";
}
