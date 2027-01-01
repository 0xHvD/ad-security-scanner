using System.DirectoryServices;
using System.Runtime.Versioning;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Collects the registry based policy settings of all Group Policy Objects (Security Options of GptTmpl.inf and the
/// Registry.pol files of the computer and user configuration) together with the GPO links of the domain and its OUs.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class PolicySettingsCollector
{
    private const int MaxGpos = 5000;
    private const int ComputerConfigurationDisabledFlag = 2;
    private const int UserConfigurationDisabledFlag = 1;
    private const int BlockInheritanceFlag = 1;

    private readonly Func<string, DirectoryEntry> _bind;
    private readonly string _domainDn;
    private readonly string? _configurationDn;

    /// <param name="bind">Binds to a directory object by distinguished name.</param>
    /// <param name="domainDn">Distinguished name of the domain.</param>
    /// <param name="configurationDn">Configuration naming context; the GPOs linked to sites are read from it. <c>null</c> skips the sites.</param>
    public PolicySettingsCollector(Func<string, DirectoryEntry> bind, string domainDn, string? configurationDn = null)
    {
        _bind = bind;
        _domainDn = domainDn;
        _configurationDn = configurationDn;
    }

    public PolicySettingsSnapshot Collect(CancellationToken cancellationToken)
    {
        var gpos = new List<GpoPolicySettings>();
        var unreadable = 0;
        var truncated = false;

        using (var policies = _bind($"CN=Policies,CN=System,{_domainDn}"))
        using (var searcher = new DirectorySearcher(policies)
               {
                   Filter = "(objectClass=groupPolicyContainer)",
                   SearchScope = System.DirectoryServices.SearchScope.OneLevel,
                   PageSize = 500
               })
        {
            foreach (var attribute in new[] { "cn", "displayName", "gPCFileSysPath", "flags" })
            {
                searcher.PropertiesToLoad.Add(attribute);
            }

            using var results = searcher.FindAll();
            foreach (SearchResult result in results)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (gpos.Count >= MaxGpos)
                {
                    truncated = true;
                    break;
                }

                if (!Guid.TryParse(Read(result, "cn"), out var id))
                {
                    continue;
                }

                var flags = result.Properties.Contains("flags") && result.Properties["flags"].Count > 0
                    ? Convert.ToInt32(result.Properties["flags"][0])
                    : 0;
                var path = Read(result, "gPCFileSysPath");
                var values = new List<PolicyValue>();
                if (string.IsNullOrWhiteSpace(path) || !GpoFolderReader.TryReadValues(path, values))
                {
                    unreadable++;
                }

                gpos.Add(new GpoPolicySettings
                {
                    Id = id,
                    Name = Read(result, "displayName") ?? id.ToString("B"),
                    ComputerConfigurationEnabled = (flags & ComputerConfigurationDisabledFlag) == 0,
                    UserConfigurationEnabled = (flags & UserConfigurationDisabledFlag) == 0,
                    Values = values
                });
            }
        }

        var containers = new List<GpoContainer>();
        using (var root = _bind(_domainDn))
        using (var searcher = new DirectorySearcher(root)
               {
                   // an OU that blocks inheritance without having a link of its own still changes what its computers receive
                   Filter = "(&(|(gPLink=*)(gPOptions=1))(|(objectClass=domainDNS)(objectClass=organizationalUnit)))",
                   SearchScope = System.DirectoryServices.SearchScope.Subtree,
                   PageSize = 500
               })
        {
            foreach (var attribute in new[] { "distinguishedName", "gPLink", "gPOptions" })
            {
                searcher.PropertiesToLoad.Add(attribute);
            }

            using var results = searcher.FindAll();
            foreach (SearchResult result in results)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var dn = Read(result, "distinguishedName");
                if (dn is null)
                {
                    continue;
                }

                var options = result.Properties.Contains("gPOptions") && result.Properties["gPOptions"].Count > 0
                    ? Convert.ToInt32(result.Properties["gPOptions"][0])
                    : 0;
                containers.Add(new GpoContainer
                {
                    DistinguishedName = dn,
                    BlocksInheritance = (options & BlockInheritanceFlag) != 0,
                    Links = GroupPolicyLinkParser.Parse(Read(result, "gPLink"))
                });
            }
        }

        // a GPO linked to a site is applied there; without these links it would look unlinked
        if (!string.IsNullOrWhiteSpace(_configurationDn))
        {
            try
            {
                using var sites = _bind($"CN=Sites,{_configurationDn}");
                using var siteSearcher = new DirectorySearcher(sites)
                {
                    Filter = "(&(objectClass=site)(gPLink=*))",
                    SearchScope = System.DirectoryServices.SearchScope.Subtree,
                    PageSize = 500
                };
                siteSearcher.PropertiesToLoad.Add("distinguishedName");
                siteSearcher.PropertiesToLoad.Add("gPLink");
                using var siteResults = siteSearcher.FindAll();
                foreach (SearchResult result in siteResults)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (Read(result, "distinguishedName") is { } siteDn)
                    {
                        containers.Add(new GpoContainer { DistinguishedName = siteDn, Links = GroupPolicyLinkParser.Parse(Read(result, "gPLink")) });
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Console.Error.WriteLine($"[PolicySettingsCollector] GPO links of the sites not read: {ex.Message}");
            }
        }

        // SYSVOL unreachable (SMB blocked, access denied): every GPO is empty, and "not configured" would be a false statement
        var allUnreadable = gpos.Count > 0 && unreadable >= gpos.Count;
        return new PolicySettingsSnapshot
        {
            HasData = !allUnreadable,
            UnreadableGpoCount = unreadable,
            Truncated = truncated,
            Detail = allUnreadable
                ? $"The SYSVOL content of all {gpos.Count} GPOs is unreadable (SMB access to the domain controllers is needed)."
                : $"{gpos.Count} GPOs read ({unreadable} with unreadable SYSVOL content{(truncated ? ", collection stopped at the GPO limit" : string.Empty)}), {containers.Count} linked containers.",
            DomainDn = _domainDn,
            DomainControllersOuDn = $"OU=Domain Controllers,{_domainDn}",
            Gpos = gpos,
            Containers = containers
        };
    }

    private static string? Read(SearchResult result, string property) =>
        result.Properties.Contains(property) && result.Properties[property].Count > 0
            ? result.Properties[property][0]?.ToString()
            : null;
}
