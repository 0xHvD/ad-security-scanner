using System.DirectoryServices;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

public sealed partial class SystemDirectoryServicesAdapter
{
    public Task<DomainServicesInfo> GetDomainServicesAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDomainServicesAsync", CollectDomainServicesAsync, cancellationToken);

    private Task<DomainServicesInfo> CollectDomainServicesAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var info = new DomainServicesInfo();
        var unreadable = new List<string>();
        void Part(string name, Func<DomainServicesInfo, DomainServicesInfo> read)
        {
            try
            {
                info = read(info);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                unreadable.Add(name);
                Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] Domain services ({name}) not read: {Describe(ex)}");
            }
        }

        // a missing container is no error: the domain does not have the service
        List<SearchResult> Find(string baseDn, string filter, params string[] properties) =>
            DirectoryEntry.Exists($"LDAP://{(string.IsNullOrWhiteSpace(_domain) ? string.Empty : _domain + "/")}{baseDn}")
                ? Search(baseDn, filter, properties, 200, 2000, cancellationToken)
                : new List<SearchResult>();

        Part(DomainServicesInfo.ForestPart, i => i with
        {
            UpnSuffixes = Find($"CN=Partitions,{_configurationNamingContext.Value}", "(objectClass=crossRefContainer)", "uPNSuffixes")
                .SelectMany(r => ReadStringCollection(r, "uPNSuffixes")).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList()
        });

        Part(DomainServicesInfo.DhcpPart, i => i with
        {
            DhcpServers = Find($"CN=NetServices,CN=Services,{_configurationNamingContext.Value}", "(&(objectClass=dHCPClass)(!(cn=DhcpRoot)))", "cn", "whenCreated")
                .Select(r => new RegisteredServer { Name = ReadString(r, "cn") ?? string.Empty, WhenCreated = ReadTime(r, "whenCreated") }).ToList()
        });

        Part(DomainServicesInfo.ExchangePart, i =>
        {
            var container = $"CN=Microsoft Exchange,CN=Services,{_configurationNamingContext.Value}";
            var organization = Find(container, "(objectClass=msExchOrganizationContainer)", "cn", "objectVersion", "whenCreated").FirstOrDefault();
            var schema = Find($"CN=Schema,{_configurationNamingContext.Value}", "(cn=ms-Exch-Schema-Version-Pt)", "rangeUpper").FirstOrDefault();
            return i with
            {
                ExchangeOrganization = organization is null ? null : ReadString(organization, "cn"),
                ExchangeOrganizationVersion = organization is null ? 0 : ReadInt(organization, "objectVersion"),
                ExchangeOrganizationCreated = organization is null ? null : ReadTime(organization, "whenCreated"),
                ExchangeSchemaVersion = schema is null ? 0 : ReadInt(schema, "rangeUpper"),
                ExchangeServers = Find(container, "(objectClass=msExchExchangeServer)", "cn", "serialNumber", "whenCreated")
                    .Select(r => new RegisteredServer { Name = ReadString(r, "cn") ?? string.Empty, Version = ReadString(r, "serialNumber"), WhenCreated = ReadTime(r, "whenCreated") }).ToList()
            };
        });

        Part(DomainServicesInfo.ConfigurationManagerPart, i =>
        {
            var container = $"CN=System Management,CN=System,{_defaultNamingContext.Value}";
            return i with
            {
                ConfigurationManagerSites = Find(container, "(objectClass=mSSMSSite)", "cn", "mSSMSSiteCode", "whenCreated")
                    .Select(r => new RegisteredServer { Name = ReadString(r, "cn") ?? string.Empty, SiteCode = ReadString(r, "mSSMSSiteCode"), WhenCreated = ReadTime(r, "whenCreated") }).ToList(),
                ManagementPoints = Find(container, "(objectClass=mSSMSManagementPoint)", "cn", "dNSHostName", "mSSMSSiteCode", "mSSMSVersion", "whenCreated")
                    .Select(r => new RegisteredServer
                    {
                        Name = ReadString(r, "dNSHostName") ?? ReadString(r, "cn") ?? string.Empty, SiteCode = ReadString(r, "mSSMSSiteCode"),
                        Version = ReadString(r, "mSSMSVersion"), WhenCreated = ReadTime(r, "whenCreated")
                    }).ToList()
            };
        });

        Part(DomainServicesInfo.FederationPart, i =>
        {
            var container = $"CN=ADFS,CN=Microsoft,CN=Program Data,{_defaultNamingContext.Value}";
            return i with
            {
                FederationFarms = Find(container, "(objectClass=container)", "cn", "distinguishedName", "whenCreated")
                    .Where(r => (ReadString(r, "distinguishedName") ?? string.Empty).Equals($"CN={ReadString(r, "cn")},{container}", StringComparison.OrdinalIgnoreCase))
                    .Select(r => new RegisteredServer { Name = ReadString(r, "cn") ?? string.Empty, WhenCreated = ReadTime(r, "whenCreated") }).ToList()
            };
        });

        Part(DomainServicesInfo.EntraPart, i =>
        {
            var keywords = Find($"CN=Device Registration Configuration,CN=Services,{_configurationNamingContext.Value}", "(objectClass=serviceConnectionPoint)", "keywords")
                .SelectMany(r => ReadStringCollection(r, "keywords")).ToList();
            string? Keyword(string key) => keywords.FirstOrDefault(k => k.StartsWith(key, StringComparison.OrdinalIgnoreCase))?[key.Length..];
            return i with
            {
                EntraTenantName = Keyword("azureADName:"),
                EntraTenantId = Keyword("azureADId:"),
                EntraObjects = Find(_defaultNamingContext.Value, "(|(samAccountName=MSOL_*)(samAccountName=Sync_*)(samAccountName=AZUREADSSOACC$)(samAccountName=AzureADKerberos$))",
                        "samAccountName", "description", "whenCreated", "pwdLastSet")
                    .Select(r => new EntraSyncObject
                    {
                        Name = ReadString(r, "samAccountName") ?? string.Empty, Description = ReadString(r, "description"),
                        WhenCreated = ReadTime(r, "whenCreated"), PasswordLastSet = ReadTime(r, "pwdLastSet")
                    }).ToList()
            };
        });

        return info with { Unreadable = unreadable };
    }, cancellationToken);

    /// <summary>A date of the directory: a generalized time arrives as DateTime in UTC, a file time as a number (0 = never).</summary>
    private static DateTimeOffset? ReadTime(SearchResult result, string property) => ReadProperty(result, property) switch
    {
        DateTime time => new DateTimeOffset(DateTime.SpecifyKind(time, DateTimeKind.Utc)),
        long fileTime when fileTime > 0 && fileTime < DateTime.MaxValue.ToFileTimeUtc() => DateTimeOffset.FromFileTime(fileTime).ToUniversalTime(),
        _ => null
    };
}
