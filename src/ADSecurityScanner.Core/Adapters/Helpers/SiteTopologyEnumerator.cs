using System.DirectoryServices;
using System.Runtime.Versioning;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Enumerates Active Directory Sites and Services topology,
/// including sites, subnets, and domain controller placement.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class SiteTopologyEnumerator
{
    private readonly string _configurationNamingContext;
    private readonly string _defaultNamingContext;
    private readonly string? _domain;

    public SiteTopologyEnumerator(string configurationNamingContext, string defaultNamingContext, string? domain)
    {
        _configurationNamingContext = configurationNamingContext ?? throw new ArgumentNullException(nameof(configurationNamingContext));
        _defaultNamingContext = defaultNamingContext ?? throw new ArgumentNullException(nameof(defaultNamingContext));
        _domain = domain;
    }

    /// <summary>
    /// Enumerates all AD sites with their subnet counts and DC placement.
    /// </summary>
    public IReadOnlyCollection<ActiveDirectorySiteInfo> EnumerateSites()
    {
        var sites = new List<ActiveDirectorySiteInfo>();

        try
        {
            var sitesContainer = $"CN=Sites,{_configurationNamingContext}";
            using var entry = Bind(sitesContainer);
            using var searcher = new DirectorySearcher(entry)
            {
                Filter = "(objectClass=site)",
                SearchScope = SearchScope.OneLevel,
                PageSize = 100
            };

            searcher.PropertiesToLoad.Add("cn");
            searcher.PropertiesToLoad.Add("description");

            using var results = searcher.FindAll();

            foreach (SearchResult result in results)
            {
                try
                {
                    var siteName = ReadString(result, "cn");
                    if (string.IsNullOrWhiteSpace(siteName))
                    {
                        continue;
                    }

                    // Get subnet count for this site
                    var subnetCount = CountSubnetsForSite(siteName);

                    // Get DC counts (writable and RODC)
                    var (writableDcs, rodcs) = CountDomainControllersForSite(siteName);

                    // Determine if critical (has DCs or multiple subnets)
                    var isCritical = writableDcs > 0 || subnetCount > 1;

                    sites.Add(new ActiveDirectorySiteInfo(
                        siteName,
                        isCritical,
                        subnetCount,
                        writableDcs,
                        rodcs));
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[SiteTopologyEnumerator] Failed to parse site: {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SiteTopologyEnumerator] Site enumeration failed: {ex.Message}");
        }

        return sites;
    }

    private int CountSubnetsForSite(string siteName)
    {
        try
        {
            var subnetsContainer = $"CN=Subnets,CN=Sites,{_configurationNamingContext}";
            var siteObjectDn = $"CN={siteName},CN=Sites,{_configurationNamingContext}";

            using var entry = Bind(subnetsContainer);
            using var searcher = new DirectorySearcher(entry)
            {
                Filter = $"(&(objectClass=subnet)(siteObject={EscapeFilter(siteObjectDn)}))",
                SearchScope = SearchScope.OneLevel
            };

            searcher.PropertiesToLoad.Add("cn");

            using var results = searcher.FindAll();
            return results.Count;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SiteTopologyEnumerator] Failed to count subnets for site {siteName}: {ex.Message}");
            return 0;
        }
    }

    private (int writable, int readonly_) CountDomainControllersForSite(string siteName)
    {
        try
        {
            var serversContainer = $"CN=Servers,CN={siteName},CN=Sites,{_configurationNamingContext}";

            using var entry = Bind(serversContainer);
            using var searcher = new DirectorySearcher(entry)
            {
                Filter = "(objectClass=server)",
                SearchScope = SearchScope.OneLevel
            };

            searcher.PropertiesToLoad.Add("distinguishedName");

            using var results = searcher.FindAll();

            int writable = 0;
            int readonly_ = 0;

            foreach (SearchResult result in results)
            {
                var serverDn = ReadString(result, "distinguishedName");
                if (string.IsNullOrWhiteSpace(serverDn))
                {
                    continue;
                }

                // only a server with an "NTDS Settings" child is a domain controller (a decommissioned one leaves the server object behind);
                // msDS-isRODC lives on that child in the configuration partition, so child-domain RODCs are found as well
                var kind = ReadDomainControllerKind(serverDn);
                if (kind == ServerKind.Writable)
                {
                    writable++;
                }
                else if (kind == ServerKind.ReadOnly)
                {
                    readonly_++;
                }
            }

            return (writable, readonly_);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SiteTopologyEnumerator] Failed to count DCs for site {siteName}: {ex.Message}");
            return (0, 0);
        }
    }

    private enum ServerKind { NotADomainController, Writable, ReadOnly }

    private ServerKind ReadDomainControllerKind(string serverDn)
    {
        try
        {
            using var entry = Bind(serverDn);
            using var searcher = new DirectorySearcher(entry)
            {
                Filter = "(objectClass=nTDSDSA)",
                SearchScope = SearchScope.OneLevel
            };

            searcher.PropertiesToLoad.Add("msDS-isRODC");
            var ntds = searcher.FindOne();
            if (ntds is null)
            {
                return ServerKind.NotADomainController;
            }

            return ntds.Properties.Contains("msDS-isRODC") && ntds.Properties["msDS-isRODC"].Count > 0
                   && Convert.ToBoolean(ntds.Properties["msDS-isRODC"][0], System.Globalization.CultureInfo.InvariantCulture)
                ? ServerKind.ReadOnly
                : ServerKind.Writable;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SiteTopologyEnumerator] Failed to read the domain controller state of {serverDn}: {ex.Message}");
            return ServerKind.NotADomainController;
        }
    }

    private static string EscapeFilter(string value) =>
        value.Replace("\\", "\\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");

    private DirectoryEntry Bind(string? relativePath = null)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            return string.IsNullOrWhiteSpace(_domain)
                ? new DirectoryEntry()
                : new DirectoryEntry($"LDAP://{_domain}");
        }

        if (relativePath.StartsWith("LDAP://", StringComparison.OrdinalIgnoreCase))
        {
            return new DirectoryEntry(relativePath);
        }

        return string.IsNullOrWhiteSpace(_domain)
            ? new DirectoryEntry($"LDAP://{relativePath}")
            : new DirectoryEntry($"LDAP://{_domain}/{relativePath}");
    }

    private static string? ReadString(SearchResult result, string property)
    {
        return result.Properties.Contains(property) && result.Properties[property].Count > 0
            ? result.Properties[property][0]?.ToString()
            : null;
    }
}
