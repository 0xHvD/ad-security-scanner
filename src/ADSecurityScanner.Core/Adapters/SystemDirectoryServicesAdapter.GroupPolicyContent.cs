using System.DirectoryServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

// What the GPOs deliver (scripts, scheduled tasks, copied files, software packages) with the ACL of each target, and the state of the GPO
// folders in SYSVOL. The files are read through the SYSVOL share of a domain controller; the ACLs of targets on other servers are read
// only outside passive mode, because that opens an SMB connection to each of those servers.
public sealed partial class SystemDirectoryServicesAdapter
{
    private const int MaxContentGpos = 5000;
    private static readonly Regex GpoIdInDn = new(@"CN=(\{[0-9A-Fa-f\-]{36}\}),CN=Policies,", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex MsiIndexPrefix = new(@"^\d+:", RegexOptions.Compiled);

    public Task<GpoContentScanResult> GetGpoContentAsync(CancellationToken cancellationToken = default) =>
        Cached("GetGpoContentAsync", CollectGpoContentAsync, cancellationToken);

    private Task<GpoContentScanResult> CollectGpoContentAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            try
            {
                using var policies = Bind($"CN=Policies,CN=System,{_defaultNamingContext.Value}");
                var folders = new List<GpoFolderInfo>();
                var items = new List<GpoContentItem>();
                var morphed = new List<string>();
                var pathsById = new Dictionary<Guid, (string Path, string Name)>();
                var filesScanned = 0;
                string? policiesRoot = null;

                using (var searcher = new DirectorySearcher(policies)
                       {
                           Filter = "(objectClass=groupPolicyContainer)",
                           SearchScope = System.DirectoryServices.SearchScope.OneLevel,
                           PageSize = 500
                       })
                {
                    foreach (var attribute in new[] { "cn", "displayName", "gPCFileSysPath", "versionNumber" })
                    {
                        searcher.PropertiesToLoad.Add(attribute);
                    }

                    using var results = searcher.FindAll();
                    foreach (SearchResult result in results)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (folders.Count >= MaxContentGpos)
                        {
                            Warn($"The GPO content scan stopped at {MaxContentGpos} GPOs; the remaining GPOs were not assessed.");
                            break;
                        }

                        if (!Guid.TryParse(ReadString(result, "cn"), out var id))
                        {
                            continue;
                        }

                        var name = ReadString(result, "displayName") ?? id.ToString("B");
                        var path = ReadString(result, "gPCFileSysPath") ?? string.Empty;
                        var version = ReadProperty(result, "versionNumber") is { } v ? Convert.ToInt64(v) : 0;
                        pathsById[id] = (path, name);
                        if (path.Length == 0)
                        {
                            folders.Add(new GpoFolderInfo { Id = id, Name = name, AdVersion = version, FolderExists = false });
                            continue;
                        }

                        policiesRoot ??= System.IO.Path.GetDirectoryName(path.TrimEnd('\\', '/')) ?? string.Empty;
                        var scan = GpoContentScanner.ScanFolder(path, policiesRoot, id, name, version, ReadFileAcl, !_passive, cancellationToken);
                        folders.Add(scan.Folder);
                        items.AddRange(scan.Items);
                        morphed.AddRange(scan.Morphed);
                        filesScanned += scan.FilesScanned;
                    }
                }

                items.AddRange(ReadSoftwarePackages(policies, pathsById, cancellationToken));

                // the whole of SYSVOL being out of reach is "no data", not "every GPO is empty"
                var reachable = folders.Count(f => !f.Unreadable);
                var unreadable = folders.Count - reachable;
                if (folders.Count > 0 && reachable == 0)
                {
                    Warn("The GPO folders in SYSVOL could not be read; the GPO content and hygiene checks have no data.");
                    return new GpoContentScanResult { HasData = false, Detail = "SYSVOL could not be read." };
                }

                if (unreadable > 0)
                {
                    Warn(unreadable == 1 ? "1 GPO folder in SYSVOL could not be read; its content was not assessed." : $"{unreadable} GPO folders in SYSVOL could not be read; their content was not assessed.");
                }

                var orphaned = policiesRoot is { Length: > 0 }
                    ? GpoContentScanner.FindOrphanedFolders(policiesRoot, pathsById.Keys.ToHashSet())
                    : Array.Empty<string>();
                return new GpoContentScanResult
                {
                    HasData = true,
                    Detail = $"{folders.Count} GPO folders, {items.Count} items, {filesScanned} files read, {unreadable} unreadable.",
                    FilesScanned = filesScanned,
                    Items = items,
                    Gpos = folders,
                    MorphedItems = morphed,
                    OrphanedFolders = orphaned
                };
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Warn($"The GPO content could not be collected: {ex.Message}");
                return new GpoContentScanResult { HasData = false, Detail = ex.Message };
            }
        }, cancellationToken);
    }

    /// <summary>The Software Installation packages of all GPOs: the package objects below the GPO container name the installer files.</summary>
    private IEnumerable<GpoContentItem> ReadSoftwarePackages(DirectoryEntry policies, Dictionary<Guid, (string Path, string Name)> gpos, CancellationToken cancellationToken)
    {
        var packages = new List<GpoContentItem>();
        try
        {
            using var searcher = new DirectorySearcher(policies)
            {
                Filter = "(objectClass=packageRegistration)",
                SearchScope = System.DirectoryServices.SearchScope.Subtree,
                PageSize = 500
            };
            foreach (var attribute in new[] { "distinguishedName", "displayName", "msiFileList", "msiScriptPath" })
            {
                searcher.PropertiesToLoad.Add(attribute);
            }

            var aclCache = new Dictionary<string, FileSystemAclInfo?>(StringComparer.OrdinalIgnoreCase);
            using var results = searcher.FindAll();
            foreach (SearchResult result in results)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var match = GpoIdInDn.Match(ReadString(result, "distinguishedName") ?? string.Empty);
                if (!match.Success || !Guid.TryParse(match.Groups[1].Value, out var id) || !gpos.TryGetValue(id, out var gpo))
                {
                    continue;
                }

                // msiFileList: "0:\\server\share\app.msi" (the number is the index), later entries are transforms
                var file = ReadStringCollection(result, "msiFileList")
                    .Select(v => MsiIndexPrefix.Replace(v, string.Empty).Trim())
                    .FirstOrDefault(v => v.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
                    ?? ReadStringCollection(result, "msiFileList").Select(v => MsiIndexPrefix.Replace(v, string.Empty).Trim()).FirstOrDefault()
                    ?? string.Empty;
                var (location, server) = GpoContentScanner.Classify(file, gpo.Path);
                FileSystemAclInfo? acl = null;
                if (location is GpoPathLocation.GpoFolder or GpoPathLocation.Sysvol || (location == GpoPathLocation.Share && !_passive))
                {
                    if (!aclCache.TryGetValue(file, out acl))
                    {
                        aclCache[file] = acl = ReadFileAcl(file);
                    }
                }

                packages.Add(new GpoContentItem
                {
                    GpoId = id, GpoName = gpo.Name, Kind = GpoContentKind.SoftwarePackage, Source = "Software installation",
                    Name = ReadString(result, "displayName") ?? string.Empty, Path = file, Location = location, Server = server, Acl = acl
                });
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Warn($"The Software Installation packages of the GPOs could not be read: {ex.Message}");
        }

        return packages;
    }

    /// <summary>The ACL of a file or folder, or <c>null</c> when the target does not exist or cannot be read.</summary>
    private FileSystemAclInfo? ReadFileAcl(string path)
    {
        try
        {
            FileSystemSecurity? security = null;
            if (File.Exists(path))
            {
                security = new FileInfo(path).GetAccessControl(AccessControlSections.Access);
            }
            else if (Directory.Exists(path))
            {
                security = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access);
            }

            if (security is null)
            {
                return null;
            }

            var entries = new List<FileSystemAclEntry>();
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                var sid = (SecurityIdentifier)rule.IdentityReference;
                entries.Add(new FileSystemAclEntry
                {
                    Principal = ResolveName(sid),
                    PrincipalSid = sid.Value,
                    IsAllow = rule.AccessControlType == AccessControlType.Allow,
                    CanWrite = (rule.FileSystemRights & WriteLikeRights) != 0,
                    Rights = rule.FileSystemRights.ToString()
                });
            }

            return new FileSystemAclInfo { Path = path, Entries = entries };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or PrivilegeNotHeldException)
        {
            Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] ACL of '{path}' skipped: {ex.Message}");
            return null;
        }
    }
}
