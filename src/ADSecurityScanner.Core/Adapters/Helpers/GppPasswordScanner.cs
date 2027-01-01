using System.DirectoryServices;
using System.Runtime.Versioning;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Scans the Preferences folders of all GPOs in SYSVOL for stored passwords (cpassword).
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class GppPasswordScanner
{

    private readonly Func<string, DirectoryEntry> _bind;
    private readonly string _domainDn;

    public GppPasswordScanner(Func<string, DirectoryEntry> bind, string domainDn)
    {
        _bind = bind;
        _domainDn = domainDn;
    }

    public GppScanResult Scan(CancellationToken cancellationToken)
    {
        var findings = new List<GppCredentialFinding>();
        var filesScanned = 0;
        var unreadable = 0;

        using var policies = _bind($"CN=Policies,CN=System,{_domainDn}");
        using var searcher = new DirectorySearcher(policies)
        {
            Filter = "(objectClass=groupPolicyContainer)",
            SearchScope = System.DirectoryServices.SearchScope.OneLevel,
            PageSize = 500
        };
        foreach (var attribute in new[] { "cn", "displayName", "gPCFileSysPath" })
        {
            searcher.PropertiesToLoad.Add(attribute);
        }

        using var results = searcher.FindAll();
        foreach (SearchResult result in results)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Guid.TryParse(Read(result, "cn"), out var id) || Read(result, "gPCFileSysPath") is not { Length: > 0 } root)
            {
                continue;
            }

            var name = Read(result, "displayName") ?? id.ToString("B");
            var scan = GppFolderScanner.Scan(root, id, name, cancellationToken);
            findings.AddRange(scan.Findings);
            filesScanned += scan.FilesScanned;
            unreadable += scan.Unreadable;
        }

        return new GppScanResult
        {
            // nothing scanned while folders were unreachable: SYSVOL was not accessible, an empty result would say "clean"
            HasData = !(filesScanned == 0 && unreadable > 0),
            FilesScanned = filesScanned,
            Detail = $"{filesScanned} preference files scanned, {unreadable} unreadable.",
            Findings = findings
        };
    }

    private static string? Read(SearchResult result, string property) =>
        result.Properties.Contains(property) && result.Properties[property].Count > 0
            ? result.Properties[property][0]?.ToString()
            : null;
}
