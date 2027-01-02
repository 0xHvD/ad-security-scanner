using System.DirectoryServices;
using System.Runtime.Versioning;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>A group policy container of the directory with the attributes that the GPO collectors need.</summary>
internal sealed record GpoEntry(Guid Id, string Name, string Path, long Version, int Flags, string? WmiFilter, byte[]? SecurityDescriptor)
{
    [SupportedOSPlatform("windows")]
    public static IReadOnlyList<GpoEntry> ReadAll(Func<string, DirectoryEntry> bind, string domainDn)
    {
        using var policies = bind($"CN=Policies,CN=System,{domainDn}");
        using var searcher = new DirectorySearcher(policies)
        {
            Filter = "(objectClass=groupPolicyContainer)",
            SearchScope = System.DirectoryServices.SearchScope.OneLevel,
            PageSize = 500,
            // without a mask the server is asked for the SACL as well and returns no descriptor at all to an account that may not read it
            SecurityMasks = SecurityMasks.Dacl
        };
        searcher.PropertiesToLoad.AddRange(new[] { "cn", "displayName", "gPCFileSysPath", "versionNumber", "flags", "gPCWQLFilter", "nTSecurityDescriptor" });

        var entries = new List<GpoEntry>();
        using var results = searcher.FindAll();
        foreach (SearchResult result in results)
        {
            object? Read(string property) => result.Properties[property] is { Count: > 0 } values ? values[0] : null;
            if (!Guid.TryParse(Read("cn")?.ToString(), out var id))
            {
                continue;
            }

            entries.Add(new GpoEntry(
                id,
                Read("displayName")?.ToString() is { Length: > 0 } name ? name : id.ToString("B"),
                Read("gPCFileSysPath")?.ToString() ?? string.Empty,
                Read("versionNumber") is { } version ? Convert.ToInt64(version) : 0,
                Read("flags") is { } flags ? Convert.ToInt32(flags) : 0,
                Read("gPCWQLFilter")?.ToString() is { Length: > 0 } filter ? filter : null,
                Read("nTSecurityDescriptor") as byte[]));
        }

        return entries;
    }
}
