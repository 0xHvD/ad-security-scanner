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
    private readonly Func<string, DirectoryEntry> _bind;
    private readonly Action<string> _warn;

    /// <param name="configurationNamingContext">Distinguished name of the configuration partition.</param>
    /// <param name="bind">Binds to a directory object by distinguished name.</param>
    /// <param name="warn">Takes the problems that the report must name.</param>
    public SiteTopologyEnumerator(string configurationNamingContext, Func<string, DirectoryEntry> bind, Action<string> warn)
    {
        _configurationNamingContext = configurationNamingContext;
        _bind = bind;
        _warn = warn;
    }

    /// <summary>
    /// Enumerates all AD sites with their subnet counts and DC placement.
    /// </summary>
    public IReadOnlyCollection<ActiveDirectorySiteInfo> EnumerateSites()
    {
        var sites = new List<ActiveDirectorySiteInfo>();

        var sitesContainer = $"CN=Sites,{_configurationNamingContext}";
        using var entry = _bind(sitesContainer);
        using var searcher = new DirectorySearcher(entry)
        {
            Filter = "(objectClass=site)",
            SearchScope = SearchScope.OneLevel,
            PageSize = 100
        };

        searcher.PropertiesToLoad.Add("cn");
        searcher.PropertiesToLoad.Add("distinguishedName");

        // one query each for all sites: a query per site and server takes minutes over a WAN
        var subnets = Query($"CN=Subnets,{sitesContainer}", "(objectClass=subnet)", "siteObject", r => ReadString(r, "siteObject"))
            .ToLookup(site => site, StringComparer.OrdinalIgnoreCase);
        // only a server with an "NTDS Settings" object is a domain controller (a decommissioned one leaves the server object behind);
        // msDS-isRODC lives on that object in the configuration partition, so child-domain RODCs are found as well
        var controllers = Query(sitesContainer, "(objectClass=nTDSDSA)", "msDS-isRODC", r => ReadString(r, "distinguishedName") is { } dn
                ? new { Site = DistinguishedName.Parent(dn, 3), ReadOnly = bool.TryParse(ReadString(r, "msDS-isRODC"), out var rodc) && rodc }
                : null)
            .ToLookup(c => c.Site, StringComparer.OrdinalIgnoreCase);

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

                var siteDn = ReadString(result, "distinguishedName") ?? string.Empty;
                var subnetCount = subnets[siteDn].Count();
                var rodcs = controllers[siteDn].Count(c => c.ReadOnly);
                var writableDcs = controllers[siteDn].Count() - rodcs;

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
                _warn($"Failed to parse site: {ex.Message}");
            }
        }

        return sites;
    }

    private List<T> Query<T>(string container, string filter, string attribute, Func<SearchResult, T?> read) where T : class
    {
        try
        {
            using var entry = _bind(container);
            using var searcher = new DirectorySearcher(entry, filter, new[] { "distinguishedName", attribute }, SearchScope.Subtree) { PageSize = 1000 };
            using var results = searcher.FindAll();
            return results.Cast<SearchResult>().Select(read).OfType<T>().ToList();
        }
        catch (Exception ex)
        {
            _warn($"The subnets or domain controllers of the sites could not be read: {ex.Message}");
            return new List<T>();
        }
    }

    private static string? ReadString(SearchResult result, string property)
    {
        return result.Properties.Contains(property) && result.Properties[property].Count > 0
            ? result.Properties[property][0]?.ToString()
            : null;
    }
}
