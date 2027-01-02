using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// Replaces the names of accounts, computers and the domain in the finished report and JSON by pseudonyms (<c>--anonymize</c>), so
/// that a report can be passed on (to a vendor, a forum, a ticket) without naming people and systems. The mapping exists only in
/// memory for this run. Names of the operating system itself (Administrator, krbtgt, Domain Admins) and OU names stay: they describe
/// the structure, not people.
/// </summary>
public sealed class Anonymizer
{
    private static readonly HashSet<string> Kept = new(StringComparer.OrdinalIgnoreCase)
    {
        "Administrator", "Guest", "krbtgt", "DefaultAccount", "WDAGUtilityAccount", "Domain Admins", "Enterprise Admins", "Schema Admins",
        "Default Domain Policy", "Default Domain Controllers Policy", "Domain Controllers", "Default-First-Site-Name"
    };

    /// <summary>Fields of the findings file with fixed values. A computer called "open" must not change a status.</summary>
    private static readonly HashSet<string> FixedFields = new(StringComparer.Ordinal)
    {
        "status", "displayStatus", "severity", "documentKind", "language", "schemaVersion", "key", "flags"
    };

    private readonly Dictionary<string, string> _map;
    private readonly Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>> _names;

    /// <summary>The lengths of the names, longest first, so that "dc01.lab.local" wins over "dc01" and "lab.local".</summary>
    private readonly int[] _lengths;

    /// <summary>The first part of a distinguished name; a comma in the name is written as <c>\,</c>.</summary>
    private static readonly Regex CommonName = new(@"^CN=((?:\\.|[^,\\])+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private Anonymizer(Dictionary<string, string> map)
    {
        _map = map;
        _names = map.GetAlternateLookup<ReadOnlySpan<char>>();
        _lengths = map.Keys.Select(k => k.Length).Distinct().OrderDescending().ToArray();
    }

    public int NameCount => _map.Count;

    /// <summary>What could not be read: names from there can still be in the files.</summary>
    public IReadOnlyList<string> Unread { get; private init; } = Array.Empty<string>();

    /// <summary>Collects the names that occur in the directory data.</summary>
    public static async Task<Anonymizer> BuildAsync(IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var counters = new Dictionary<string, int>(StringComparer.Ordinal);
        var domain = new DomainInfo();
        void Add(string? name, string prefix)
        {
            if (string.IsNullOrWhiteSpace(name) || Kept.Contains(name) || map.ContainsKey(name))
            {
                return;
            }

            if (name.Length < 3)
            {
                // a short name is often a word of the text as well: replace it only where the notation shows that it is a name
                if (map.ContainsKey($"CN={name}"))
                {
                    return;
                }

                counters[prefix] = counters.GetValueOrDefault(prefix) + 1;
                var pseudonymOfShort = $"{prefix}-{counters[prefix]:0000}";
                map[$"CN={name}"] = $"CN={pseudonymOfShort}";
                map.TryAdd($"{domain.NetBiosName}\\{name}", $"DOMAIN\\{pseudonymOfShort}");
                map.TryAdd($"{name}@{domain.DomainName}", $"{pseudonymOfShort}@domain");
                return;
            }

            counters[prefix] = counters.GetValueOrDefault(prefix) + 1;
            map[name] = $"{prefix}-{counters[prefix]:0000}";
        }

        // another notation of a name that already has a pseudonym
        void AddAlias(string? alias, string? name, string format = "{0}")
        {
            if (!string.IsNullOrWhiteSpace(alias) && alias.Length >= 3 && !Kept.Contains(alias) && name is not null && map.TryGetValue(name, out var pseudonym))
            {
                map.TryAdd(alias, string.Format(System.Globalization.CultureInfo.InvariantCulture, format, pseudonym));
            }
        }

        void AddCommonName(string? distinguishedName, string? name)
        {
            if (distinguishedName is not null && CommonName.Match(distinguishedName) is { Success: true } match)
            {
                AddAlias(match.Groups[1].Value, name);
                AddAlias(match.Groups[1].Value.Replace("\\", string.Empty), name);
            }
        }

        // a collector that fails (the live adapter throws for unreadable trusts) must not cost the findings of the whole run
        var unread = new List<string>();
        async Task<T> Read<T>(string what, Func<CancellationToken, Task<T>> read, T empty)
        {
            try
            {
                return await read(cancellationToken);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                unread.Add(what);
                return empty;
            }
        }

        domain = await Read("domain", adapter.GetDomainInfoAsync, new DomainInfo());
        Add(domain.DomainName, "domain");
        Add(domain.ForestName, "forest");
        Add(domain.NetBiosName, "netbios");
        foreach (var name in new[] { domain.DomainName, domain.ForestName }.Where(n => !string.IsNullOrWhiteSpace(n)))
        {
            AddAlias("DC=" + name.Replace(".", ",DC="), name, "DC={0}");
        }

        foreach (var user in await Read("user accounts", adapter.GetUserAccountsAsync, Array.Empty<UserAccountInfo>()))
        {
            Add(user.SamAccountName, "user");
            AddCommonName(user.DistinguishedName, user.SamAccountName);
        }

        foreach (var computer in await Read("computer accounts", adapter.GetComputerAccountsAsync, Array.Empty<ComputerAccountInfo>()))
        {
            var name = computer.Name.Split('\n')[0];
            Add(computer.DnsHostName, "host");
            Add(name, "host");
        }

        foreach (var group in await Read("privileged groups", adapter.GetPrivilegedGroupsAsync, Array.Empty<PrivilegedGroupInfo>()))
        {
            foreach (var member in group.EffectiveUsers)
            {
                Add(member.SamAccountName, "user");
                AddCommonName(member.DistinguishedName, member.SamAccountName);
            }
        }

        var extended = await Read("groups", adapter.GetExtendedDirectoryInfoAsync, new ExtendedDirectoryInfo());
        foreach (var group in extended.Groups.Where(g => !g.IsWellKnown))
        {
            Add(group.Name, "group");
        }

        foreach (var account in (await Read("managed service accounts", adapter.GetManagedServiceAccountsAsync, new ManagedServiceAccountScan())).Accounts)
        {
            Add(account.Name.TrimEnd('$'), "service");
        }

        foreach (var trust in await Read("trusts", adapter.GetDomainTrustsAsync, Array.Empty<DomainTrustInfo>()))
        {
            Add(trust.TargetName, "trust");
        }

        foreach (var policy in await Read("Group Policy Objects", adapter.GetGroupPolicyObjectsAsync, Array.Empty<GroupPolicyObject>()))
        {
            Add(policy.Name, "gpo");
        }

        foreach (var site in await Read("sites", adapter.GetActiveDirectorySitesAsync, Array.Empty<ActiveDirectorySiteInfo>()))
        {
            Add(site.Name, "site");
        }

        foreach (var authority in (await Read("certification authorities", adapter.GetCertificateServicesAsync, new CertificateServicesInfo())).Authorities)
        {
            Add(authority.Name, "ca");
        }

        foreach (var printer in extended.Printers)
        {
            Add(printer.Name, "printer");
            Add(printer.ShareName, "printer");
        }

        // the name of an OU is often a common word ("Server"): without "OU=" it is replaced only when it cannot be one
        foreach (var unit in extended.OrganizationalUnits.Where(u => !Kept.Contains(u.Name) && u.Name.Length > 0))
        {
            counters["ou"] = counters.GetValueOrDefault("ou") + 1;
            var pseudonym = $"ou-{counters["ou"]:0000}";
            if (map.TryAdd($"OU={unit.Name}", $"OU={pseudonym}") && unit.Name.Length >= 3 && unit.Name.Any(c => !char.IsLetter(c)))
            {
                map.TryAdd(unit.Name, pseudonym);
            }
        }

        // members that are known by their distinguished name only
        foreach (var member in domain.PreWindows2000NonDefaultMembers)
        {
            if (CommonName.Match(member) is { Success: true } match)
            {
                Add(match.Groups[1].Value, "member");
            }
        }

        return new Anonymizer(map) { Unread = unread };
    }

    /// <summary>
    /// Replaces the names in the string values of a findings file. The names of the fields and the fields with fixed values stay.
    /// Working on the values and not on the text of the file also finds a name behind a line break (<c>\n</c> in JSON).
    /// </summary>
    public string ApplyToJson(string json)
    {
        var root = JsonNode.Parse(json);
        return (Replace(root, null) ?? root)?.ToJsonString(FindingsDocument.SerializerOptions) ?? json;
    }

    /// <summary>The new value of a string node; <c>null</c> when the node stays (objects and lists are changed in place).</summary>
    private JsonNode? Replace(JsonNode? node, string? field)
    {
        switch (node)
        {
            case JsonObject item:
                foreach (var name in item.Select(p => p.Key).ToList())
                {
                    if (Replace(item[name], name) is { } value)
                    {
                        item[name] = value;
                    }
                }

                return null;
            case JsonArray list:
                for (var i = 0; i < list.Count; i++)
                {
                    if (Replace(list[i], field) is { } value)
                    {
                        list[i] = value;
                    }
                }

                return null;
            case JsonValue single when (field is null || !FixedFields.Contains(field)) && single.TryGetValue<string>(out var text):
                var replaced = Apply(text);
                return replaced == text ? null : JsonValue.Create(replaced);
            default:
                return null;
        }
    }

    /// <summary>Applies the pseudonyms to a plain text.</summary>
    public string Apply(string text)
    {
        StringBuilder? result = null;
        var copied = 0;
        for (var start = 0; start < text.Length; start++)
        {
            if (start > 0 && IsNamePart(text[start - 1]))
            {
                continue;
            }

            foreach (var length in _lengths)
            {
                var end = start + length;
                if (end > text.Length || (end < text.Length && IsNamePart(text[end])) || !_names.TryGetValue(text.AsSpan(start, length), out var pseudonym))
                {
                    continue;
                }

                (result ??= new StringBuilder()).Append(text, copied, start - copied).Append(pseudonym);
                copied = end;
                start = end - 1;
                break;
            }
        }

        return result is null ? text : result.Append(text, copied, text.Length - copied).ToString();
    }

    private static bool IsNamePart(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '-';
}
