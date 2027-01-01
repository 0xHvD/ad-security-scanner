using System.DirectoryServices;
using System.Net;
using System.Security.Principal;
using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

// Inventory collectors behind the "More domain information" tab: OUs, groups, schema objects, DNS records, printers and
// BitLocker recovery information. Every part is read on its own; a part that fails is listed as unreadable.
public sealed partial class SystemDirectoryServicesAdapter
{
    private const int MaxInventoryRows = 5000;
    private const int MaxDnsRecordRows = 3000;
    private static readonly Regex GpLinkPattern = new(@"\[LDAP://[^\]]*\]", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public Task<ExtendedDirectoryInfo> GetExtendedDirectoryInfoAsync(CancellationToken cancellationToken = default) =>
        Cached("GetExtendedDirectoryInfoAsync", CollectExtendedDirectoryInfoAsync, cancellationToken);

    private Task<ExtendedDirectoryInfo> CollectExtendedDirectoryInfoAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var unreadable = new List<string>();

        List<T> Part<T>(string name, Func<List<T>> read)
        {
            try
            {
                return read();
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                unreadable.Add(name);
                Warn($"{name} could not be collected: {ex.Message}");
                return new List<T>();
            }
        }

        var domainNc = _defaultNamingContext.Value;
        var ous = Part("Organizational units", () => CollectOrganizationalUnits(domainNc, cancellationToken));
        var groups = Part("Groups", () => CollectDirectoryGroups(domainNc, cancellationToken));
        var schema = Part("Schema objects", () => CollectSchemaObjects(cancellationToken));
        var dns = Part("DNS records", () => CollectDnsRecords(domainNc, cancellationToken));
        var printers = Part("Printers", () => CollectPrinters(domainNc, cancellationToken));
        var keys = Part("BitLocker recovery keys", () => CollectBitLockerKeys(domainNc, cancellationToken));
        var siteLinks = Part("Site links", () => CollectSiteLinks(cancellationToken));
        var silos = Part("Authentication silos", () => CollectAuthenticationSilos(cancellationToken));
        var authPolicies = Part("Authentication policies", () => CollectAuthenticationPolicies(cancellationToken));

        return new ExtendedDirectoryInfo
        {
            HasData = unreadable.Count < 9,
            OrganizationalUnits = ous,
            Groups = groups,
            SchemaObjects = schema,
            DnsRecords = dns,
            Printers = printers,
            BitLockerKeys = keys,
            SiteLinks = siteLinks,
            AuthenticationSilos = silos,
            AuthenticationPolicies = authPolicies,
            Unreadable = unreadable
        };
    }, CancellationToken.None);

    private List<SearchResult> Search(string? baseDn, string filter, string[] properties, int pageSize, int max, CancellationToken cancellationToken, System.DirectoryServices.SearchScope scope = System.DirectoryServices.SearchScope.Subtree)
    {
        var rows = new List<SearchResult>();
        using var entry = Bind(baseDn);
        using var searcher = new DirectorySearcher(entry) { Filter = filter, PageSize = pageSize, SearchScope = scope };
        foreach (var property in properties)
        {
            searcher.PropertiesToLoad.Add(property);
        }

        // a SearchResultCollection that is not disposed leaks its native handle; the rows are read completely while it is enumerated
        using var results = searcher.FindAll();
        foreach (SearchResult result in results)
        {
            cancellationToken.ThrowIfCancellationRequested();
            rows.Add(result);
            if (rows.Count >= max)
            {
                Warn($"The inventory for '{filter}' was cut off after {max} objects.");
                break;
            }
        }

        return rows;
    }

    private List<OrganizationalUnitInfo> CollectOrganizationalUnits(string domainNc, CancellationToken cancellationToken)
    {
        return Search(domainNc, "(objectCategory=organizationalUnit)",
                new[] { "name", "distinguishedName", "gPLink", "gPOptions", "whenCreated" }, 1000, MaxInventoryRows, cancellationToken)
            .Select(r => new OrganizationalUnitInfo
            {
                Name = ReadString(r, "name") ?? string.Empty,
                DistinguishedName = ReadString(r, "distinguishedName") ?? string.Empty,
                LinkedGpoCount = ReadString(r, "gPLink") is { } link ? GpLinkPattern.Matches(link).Count : 0,
                BlocksInheritance = (ReadInt(r, "gPOptions") & 1) != 0,
                WhenCreated = ReadDirectoryDate(r, "whenCreated")
            })
            .OrderBy(o => o.DistinguishedName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private List<DirectoryGroupInfo> CollectDirectoryGroups(string domainNc, CancellationToken cancellationToken)
    {
        const int GlobalGroup = 0x2, DomainLocalGroup = 0x4, UniversalGroup = 0x8, BuiltinGroup = 0x1, SecurityEnabled = unchecked((int)0x80000000);
        return Search(domainNc, "(objectCategory=group)",
                new[] { "name", "distinguishedName", "groupType", "member", "adminCount", "objectSid" }, 1000, MaxInventoryRows, cancellationToken)
            .Select(r =>
            {
                var type = ReadInt(r, "groupType");
                return new DirectoryGroupInfo
                {
                    Name = ReadString(r, "name") ?? string.Empty,
                    DistinguishedName = ReadString(r, "distinguishedName") ?? string.Empty,
                    Scope = (type & BuiltinGroup) != 0 ? "Builtin local" : (type & UniversalGroup) != 0 ? "Universal" : (type & DomainLocalGroup) != 0 ? "Domain local" : (type & GlobalGroup) != 0 ? "Global" : "Unknown",
                    IsSecurity = (type & SecurityEnabled) != 0,
                    // a group with more than 1500 members returns a ranged "member;range=0-1499" property instead
                    MemberCount = r.Properties.Contains("member") ? r.Properties["member"].Count : r.Properties.PropertyNames.Cast<string>().Any(n => n.StartsWith("member;range", StringComparison.OrdinalIgnoreCase)) ? 1500 : 0,
                    IsAdminCount = ReadInt(r, "adminCount") > 0,
                    Sid = r.Properties.Contains("objectSid") && r.Properties["objectSid"][0] is byte[] sid ? new SecurityIdentifier(sid, 0).Value : string.Empty
                };
            })
            .OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private List<SchemaObjectInfo> CollectSchemaObjects(CancellationToken cancellationToken)
    {
        var schemaNc = ReadNamingContext("schemaNamingContext");
        return Search(schemaNc, "(|(objectClass=attributeSchema)(objectClass=classSchema))",
                new[] { "cn", "objectClass", "whenCreated", "whenChanged" }, 1000, MaxInventoryRows * 2, cancellationToken)
            .Select(r => new SchemaObjectInfo
            {
                Name = ReadString(r, "cn") ?? string.Empty,
                ObjectClass = ReadStringCollection(r, "objectClass").Contains("classSchema", StringComparer.OrdinalIgnoreCase) ? "classSchema" : "attributeSchema",
                WhenCreated = ReadDirectoryDate(r, "whenCreated"),
                WhenChanged = ReadDirectoryDate(r, "whenChanged")
            })
            .ToList();
    }

    private static readonly string[] ReservedDnsNames = { "wpad", "isatap" };

    /// <summary>Adds the records of the nodes; returns <c>false</c> when the limit was reached before all of them were added.</summary>
    private static bool AddDnsNodes(List<DnsRecordInfo> records, string zone, IEnumerable<SearchResult> nodes, int limit)
    {
        foreach (var node in nodes)
        {
            var name = ReadString(node, "name") ?? string.Empty;
            var tombstoned = ReadProperty(node, "dNSTombstoned") is bool dead && dead;
            if (!node.Properties.Contains("dnsRecord"))
            {
                continue;
            }

            foreach (var raw in node.Properties["dnsRecord"])
            {
                if (records.Count >= limit)
                {
                    return false;
                }

                if (raw is byte[] bytes && ParseDnsRecord(bytes) is var (type, data))
                {
                    records.Add(new DnsRecordInfo { Zone = zone, Name = name, Type = type, Data = data, Tombstoned = tombstoned });
                }
            }
        }

        return true;
    }

    private List<DnsRecordInfo> CollectDnsRecords(string domainNc, CancellationToken cancellationToken)
    {
        var records = new List<DnsRecordInfo>();
        var capped = false;
        foreach (var container in new[] { $"CN=MicrosoftDNS,DC=DomainDnsZones,{domainNc}", $"CN=MicrosoftDNS,CN=System,{domainNc}" })
        {
            List<SearchResult> zones;
            try
            {
                zones = Search(container, "(objectClass=dnsZone)", new[] { "name", "distinguishedName" }, 100, MaxDnsZones, cancellationToken, System.DirectoryServices.SearchScope.OneLevel);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] DNS records in '{container}' skipped: {ex.Message}");
                continue;
            }

            foreach (var zone in zones)
            {
                var zoneName = ReadString(zone, "name");
                var zoneDn = ReadString(zone, "distinguishedName");
                if (zoneName is null || zoneDn is null || zoneName.StartsWith("..", StringComparison.Ordinal) || zoneName.Equals("RootDNSServers", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // wpad and isatap are looked up directly so that the check does not mistake a record that was cut off by the row limit for a missing one
                var reserved = Search(zoneDn, "(&(objectClass=dnsNode)(|(name=wpad)(name=isatap)))", new[] { "name", "dnsRecord", "dNSTombstoned" }, 100, 20, cancellationToken, System.DirectoryServices.SearchScope.OneLevel);
                AddDnsNodes(records, zoneName, reserved, int.MaxValue);
                if (capped)
                {
                    continue;
                }

                var nodes = Search(zoneDn, "(objectClass=dnsNode)", new[] { "name", "dnsRecord", "dNSTombstoned" }, 1000, MaxDnsRecordRows, cancellationToken, System.DirectoryServices.SearchScope.OneLevel)
                    .Where(n => !ReservedDnsNames.Contains(ReadString(n, "name") ?? string.Empty, StringComparer.OrdinalIgnoreCase))
                    .ToList();
                capped = !AddDnsNodes(records, zoneName, nodes, MaxDnsRecordRows);
                if (capped)
                {
                    Warn($"The DNS record inventory was cut off after {MaxDnsRecordRows} records.");
                }
            }
        }

        return records;
    }

    /// <summary>
    /// Reads the type (and the address of A/AAAA records) from the binary dnsRecord value: wDataLength (2 bytes), wType (2 bytes),
    /// then 20 bytes of version, rank, serial, TTL and timestamp before the data.
    /// </summary>
    internal static (string Type, string? Data)? ParseDnsRecord(byte[] bytes)
    {
        if (bytes.Length < 24)
        {
            return null;
        }

        var length = BitConverter.ToUInt16(bytes, 0);
        var type = BitConverter.ToUInt16(bytes, 2);
        string? data = null;
        if (type == 1 && length == 4 && bytes.Length >= 28)
        {
            data = new IPAddress(bytes.AsSpan(24, 4)).ToString();
        }
        else if (type == 28 && length == 16 && bytes.Length >= 40)
        {
            data = new IPAddress(bytes.AsSpan(24, 16)).ToString();
        }

        var name = type switch
        {
            0 => "TOMBSTONE", 1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT", 28 => "AAAA", 33 => "SRV",
            _ => $"TYPE{type}"
        };
        return (name, data);
    }

    private List<PrinterInfo> CollectPrinters(string domainNc, CancellationToken cancellationToken)
    {
        return Search(domainNc, "(objectCategory=printQueue)",
                new[] { "printerName", "cn", "serverName", "printShareName", "driverName", "location" }, 500, MaxInventoryRows, cancellationToken)
            .Select(r => new PrinterInfo
            {
                Name = ReadString(r, "printerName") ?? ReadString(r, "cn") ?? string.Empty,
                Server = ReadString(r, "serverName"),
                ShareName = ReadString(r, "printShareName"),
                DriverName = ReadString(r, "driverName"),
                Location = ReadString(r, "location")
            })
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private List<BitLockerRecoveryInfo> CollectBitLockerKeys(string domainNc, CancellationToken cancellationToken)
    {
        // the recovery objects are children of the computer object: CN=<date>{<guid>},CN=<computer>,...
        return Search(domainNc, "(objectClass=msFVE-RecoveryInformation)",
                new[] { "distinguishedName", "whenCreated" }, 1000, MaxInventoryRows, cancellationToken)
            .Select(r => (Dn: ReadString(r, "distinguishedName") ?? string.Empty, Created: ReadDirectoryDate(r, "whenCreated")))
            .Select(x => (Computer: ComputerOfRecoveryObject(x.Dn), x.Created))
            .Where(x => x.Computer.Length > 0)
            .GroupBy(x => x.Computer, StringComparer.OrdinalIgnoreCase)
            .Select(g => new BitLockerRecoveryInfo { ComputerName = g.Key, KeyCount = g.Count(), LastBackup = g.Max(x => x.Created) })
            .OrderBy(b => b.ComputerName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private List<SiteLinkInfo> CollectSiteLinks(CancellationToken cancellationToken)
    {
        var configNc = _configurationNamingContext.Value;
        return Search($"CN=Inter-Site Transports,CN=Sites,{configNc}", "(objectClass=siteLink)",
                new[] { "cn", "cost", "replInterval", "siteList", "options" }, 200, 2000, cancellationToken)
            .Select(r => new SiteLinkInfo
            {
                Name = ReadString(r, "cn") ?? string.Empty,
                Cost = ReadInt(r, "cost"),
                IntervalMinutes = ReadInt(r, "replInterval"),
                Sites = ReadStringCollection(r, "siteList").Select(CommonNameOf).ToList(),
                ChangeNotification = (ReadInt(r, "options") & 1) != 0
            })
            .OrderBy(l => l.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private List<AuthenticationSiloInfo> CollectAuthenticationSilos(CancellationToken cancellationToken)
    {
        var configNc = _configurationNamingContext.Value;
        var container = $"CN=AuthN Silos,CN=AuthN Policy Configuration,CN=Services,{configNc}";
        if (!DirectoryEntry.Exists($"LDAP://{(string.IsNullOrWhiteSpace(_domain) ? string.Empty : _domain + "/")}{container}"))
        {
            return new List<AuthenticationSiloInfo>();
        }

        return Search(container, "(objectClass=msDS-AuthNPolicySilo)",
                new[] { "cn", "msDS-AuthNPolicySiloEnforced", "msDS-AuthNPolicySiloMembers" }, 200, 1000, cancellationToken)
            .Select(r => new AuthenticationSiloInfo
            {
                Name = ReadString(r, "cn") ?? string.Empty,
                Enforced = ReadProperty(r, "msDS-AuthNPolicySiloEnforced") is bool enforced && enforced,
                Members = ReadStringCollection(r, "msDS-AuthNPolicySiloMembers").ToList()
            })
            .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private List<AuthenticationPolicyInfo> CollectAuthenticationPolicies(CancellationToken cancellationToken)
    {
        var configNc = _configurationNamingContext.Value;
        var container = $"CN=AuthN Policies,CN=AuthN Policy Configuration,CN=Services,{configNc}";
        if (!DirectoryEntry.Exists($"LDAP://{(string.IsNullOrWhiteSpace(_domain) ? string.Empty : _domain + "/")}{container}"))
        {
            return new List<AuthenticationPolicyInfo>();
        }

        return Search(container, "(objectClass=msDS-AuthNPolicy)",
                new[] { "cn", "msDS-AuthNPolicyEnforced", "msDS-UserTGTLifetime" }, 200, 1000, cancellationToken)
            .Select(r => new AuthenticationPolicyInfo
            {
                Name = ReadString(r, "cn") ?? string.Empty,
                Enforced = ReadProperty(r, "msDS-AuthNPolicyEnforced") is bool enforced && enforced,
                UserTgtLifetimeMinutes = ReadInt(r, "msDS-UserTGTLifetime")
            })
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string CommonNameOf(string dn)
    {
        var first = dn.Split(',')[0];
        return first.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? first[3..] : first;
    }

    private static string ComputerOfRecoveryObject(string dn)
    {
        var parts = dn.Split(',');
        return parts.Length > 1 && parts[1].StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? parts[1][3..] : string.Empty;
    }
}
