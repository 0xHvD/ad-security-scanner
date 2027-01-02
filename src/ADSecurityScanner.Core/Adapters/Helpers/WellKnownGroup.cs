namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// English names of the built-in groups. Windows returns them in the language of the domain ("Domänen-Admins"), but the checks compare English names.
/// </summary>
internal static class WellKnownGroup
{
    private static readonly Dictionary<string, string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        ["S-1-1-0"] = "Everyone",
        ["S-1-3-0"] = "CREATOR OWNER",
        ["S-1-5-2"] = @"NT AUTHORITY\NETWORK",
        ["S-1-5-4"] = @"NT AUTHORITY\INTERACTIVE",
        ["S-1-5-7"] = @"NT AUTHORITY\ANONYMOUS LOGON",
        ["S-1-5-9"] = @"NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS",
        ["S-1-5-10"] = @"NT AUTHORITY\SELF",
        ["S-1-5-11"] = @"NT AUTHORITY\Authenticated Users",
        ["S-1-5-18"] = @"NT AUTHORITY\SYSTEM",
        ["S-1-5-32-544"] = @"BUILTIN\Administrators",
        ["S-1-5-32-545"] = @"BUILTIN\Users",
        ["S-1-5-32-546"] = @"BUILTIN\Guests",
        ["S-1-5-32-548"] = @"BUILTIN\Account Operators",
        ["S-1-5-32-549"] = @"BUILTIN\Server Operators",
        ["S-1-5-32-550"] = @"BUILTIN\Print Operators",
        ["S-1-5-32-551"] = @"BUILTIN\Backup Operators",
        ["S-1-5-32-552"] = @"BUILTIN\Replicator",
        ["S-1-5-32-554"] = @"BUILTIN\Pre-Windows 2000 Compatible Access"
    };

    private static readonly Dictionary<string, string> DomainGroups = new()
    {
        ["498"] = "Enterprise Read-only Domain Controllers",
        ["512"] = "Domain Admins",
        ["513"] = "Domain Users",
        ["514"] = "Domain Guests",
        ["515"] = "Domain Computers",
        ["516"] = "Domain Controllers",
        ["517"] = "Cert Publishers",
        ["518"] = "Schema Admins",
        ["519"] = "Enterprise Admins",
        ["520"] = "Group Policy Creator Owners",
        ["521"] = "Read-only Domain Controllers",
        ["526"] = "Key Admins",
        ["527"] = "Enterprise Key Admins"
    };

    /// <summary>The English name when the SID is a built-in group; the domain in front of the name stays. Otherwise <paramref name="name"/>.</summary>
    public static string EnglishName(string sid, string name)
    {
        if (Names.TryGetValue(sid, out var known))
        {
            return known;
        }

        // without a resolved name the SID stays: it still shows that the group belongs to another domain
        return !name.Equals(sid, StringComparison.OrdinalIgnoreCase) && sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)
               && DomainGroups.TryGetValue(sid[(sid.LastIndexOf('-') + 1)..], out var group)
            ? name[..(name.LastIndexOf('\\') + 1)] + group
            : name;
    }
}
