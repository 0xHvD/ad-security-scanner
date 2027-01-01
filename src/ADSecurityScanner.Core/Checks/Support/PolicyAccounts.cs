using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// Interprets the account entries of user rights assignments and restricted groups (SIDs without the template marker, or names).
/// </summary>
internal static class PolicyAccounts
{
    private static readonly Dictionary<string, string> WellKnown = new(StringComparer.OrdinalIgnoreCase)
    {
        ["S-1-1-0"] = "Everyone",
        ["S-1-5-7"] = "Anonymous Logon",
        ["S-1-5-9"] = "Enterprise Domain Controllers",
        ["S-1-5-11"] = "Authenticated Users",
        ["S-1-5-18"] = "SYSTEM",
        ["S-1-5-19"] = "LOCAL SERVICE",
        ["S-1-5-20"] = "NETWORK SERVICE",
        ["S-1-5-32-544"] = "Administrators",
        ["S-1-5-32-545"] = "Users",
        ["S-1-5-32-546"] = "Guests",
        ["S-1-5-32-547"] = "Power Users",
        ["S-1-5-32-548"] = "Account Operators",
        ["S-1-5-32-549"] = "Server Operators",
        ["S-1-5-32-550"] = "Print Operators",
        ["S-1-5-32-551"] = "Backup Operators",
        ["S-1-5-32-555"] = "Remote Desktop Users",
        ["S-1-5-32-580"] = "Remote Management Users"
    };

    private static readonly Dictionary<int, string> DomainRids = new()
    {
        [500] = "Administrator",
        [501] = "Guest",
        [512] = "Domain Admins",
        [513] = "Domain Users",
        [514] = "Domain Guests",
        [515] = "Domain Computers",
        [516] = "Domain Controllers",
        [518] = "Schema Admins",
        [519] = "Enterprise Admins"
    };

    private static readonly string[] BroadNames =
    {
        "everyone", "authenticated users", "users", "domain users", "domain computers", "guests", "domain guests", "anonymous logon", "interactive", "network", "pre-windows 2000 compatible access"
    };

    /// <summary>Readable name: well-known accounts by name, other SIDs and names as written.</summary>
    public static string Describe(string account)
    {
        if (WellKnown.TryGetValue(account, out var name))
        {
            return name;
        }

        return AclAnalysis.TryGetDomainRid(account, out var rid) && DomainRids.TryGetValue(rid, out var domainName)
            ? domainName
            : account;
    }

    /// <summary>Everyone-like accounts: every user, every authenticated account or every computer.</summary>
    public static bool IsBroad(string account)
    {
        if (account.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            return AclAnalysis.Classify(account) == PrincipalClass.Broad
                   || (AclAnalysis.TryGetDomainRid(account, out var rid) && rid is 513 or 514 or 515);
        }

        var name = account[(account.LastIndexOf('\\') + 1)..].Trim().ToLowerInvariant();
        return BroadNames.Contains(name);
    }

    /// <summary>The account is the domain or built-in group with the given RID (512 Domain Admins, 519 Enterprise Admins, ...) or its name.</summary>
    public static bool IsDomainGroup(string account, int rid) =>
        (AclAnalysis.TryGetDomainRid(account, out var found) && found == rid)
        || (DomainRids.TryGetValue(rid, out var name) && string.Equals(account[(account.LastIndexOf('\\') + 1)..].Trim(), name, StringComparison.OrdinalIgnoreCase));

    public static string DescribeAll(IEnumerable<string> accounts) => string.Join(", ", accounts.Select(Describe));

    /// <summary>
    /// The accounts of an effective user right or restricted-group value (empty when it is not configured).
    /// </summary>
    public static IReadOnlyList<string> Accounts(EffectivePolicyValue? value) =>
        Adapters.Helpers.UserRightsParser.SplitAccounts(value?.Value.Text);
}
