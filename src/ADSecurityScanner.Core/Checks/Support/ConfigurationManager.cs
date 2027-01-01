using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// What the directory shows of Microsoft Configuration Manager (SCCM/MECM): the container CN=System Management,CN=System with the published
/// site data. Setup requires Full Control on it for the computer account of every site server, so its ACL names them.
/// </summary>
internal static class ConfigurationManager
{
    public static IReadOnlyList<DirectoryObjectAcl> Objects(IEnumerable<DirectoryObjectAcl> acls) =>
        acls.Where(a => a.Kind == DirectoryAclKind.ConfigurationManager).ToList();

    /// <summary><c>true</c> when the container exists but none of its security descriptors could be read.</summary>
    public static bool IsUnreadable(IReadOnlyList<DirectoryObjectAcl> objects) =>
        objects.Count > 0 && objects.All(o => o.Entries.Count == 0 && string.IsNullOrEmpty(o.OwnerSid));

    /// <summary>A computer account by its name in an ACL (<c>DOMAIN\NAME$</c>).</summary>
    public static bool IsComputer(string principal) => principal.EndsWith('$');

    public static string NameOf(string principal) => principal[(principal.LastIndexOf('\\') + 1)..].TrimEnd('$');

    /// <summary>The names of the site servers (Full Control on the container) and of the published management points.</summary>
    public static IReadOnlyList<string> Servers(IReadOnlyList<DirectoryObjectAcl> objects) =>
        objects.SelectMany(o => o.Entries)
            .Where(e => e.IsAllow && IsComputer(e.Principal) && AclAnalysis.HasFullControl(e.Rights))
            .Select(e => NameOf(e.Principal))
            .Concat(objects.Where(o => !string.IsNullOrWhiteSpace(o.HostName)).Select(o => o.HostName!.Split('.')[0]))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
            .ToList();
}
