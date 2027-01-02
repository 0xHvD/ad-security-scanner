using System.DirectoryServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Enumerates Group Policy Objects from Active Directory and SYSVOL,
/// parsing permissions, linked targets, and local group policy actions.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class GpoEnumerator
{
    private readonly string? _domain;
    private readonly Action<string> _warn;
    private int _sysvolUnreadable;
    private int _groupActionsUnreadable;

    /// <param name="domain">DNS name of the domain to bind to, or <c>null</c> for a serverless bind to the domain of the current user.</param>
    /// <param name="warn">Takes the problems that the report must name.</param>
    public GpoEnumerator(string? domain, Action<string> warn)
    {
        _warn = warn;
        _domain = string.IsNullOrWhiteSpace(domain) ? null : domain;
    }

    private string LdapPath(string distinguishedName) =>
        _domain is null ? $"LDAP://{distinguishedName}" : $"LDAP://{_domain}/{distinguishedName}";

    /// <summary>
    /// Enumerates all GPOs in the domain, correlating LDAP data with SYSVOL content.
    /// </summary>
    public IReadOnlyCollection<GroupPolicyObject> EnumerateGroupPolicies(string domainDn, IReadOnlyList<GpoEntry> entries)
    {
        var gpos = new List<GroupPolicyObject>();
        var linkMap = BuildGpoLinkMap(domainDn);
        foreach (var entry in entries)
        {
            try
            {
                gpos.Add(ParseGpo(entry, linkMap));
            }
            catch (Exception ex)
            {
                _warn($"Failed to parse GPO: {ex.Message}");
            }
        }

        var unreadable = gpos.Count(g => g.DirectoryPermissions.Count == 0);
        if (unreadable > 0)
        {
            _warn($"GPOs without readable permissions in the directory: {unreadable} of {gpos.Count}.");
        }

        if (_sysvolUnreadable > 0)
        {
            _warn($"GPO folders in SYSVOL whose permissions could not be read: {_sysvolUnreadable} of {gpos.Count}.");
        }

        if (_groupActionsUnreadable > 0)
        {
            _warn($"GPOs whose local group settings could not be read: {_groupActionsUnreadable} of {gpos.Count}.");
        }

        return gpos;
    }

    private GroupPolicyObject ParseGpo(GpoEntry entry, Dictionary<Guid, List<string>> linkMap)
    {
        // Get linked targets
        var linkedTargets = linkMap.TryGetValue(entry.Id, out var links) ? links.ToArray() : Array.Empty<string>();

        // Determine tier based on linked OUs
        var tier = DetermineTier(linkedTargets);

        // Parse directory permissions
        var directoryPermissions = GetGpoDirectoryPermissions(entry.SecurityDescriptor);

        // Parse SYSVOL permissions and local group actions
        var sysvolPath = entry.Path;
        var sysvolPermissions = Array.Empty<GpoPermissionEntry>();
        var localGroupActions = Array.Empty<LocalGroupPolicyAction>();

        if (!string.IsNullOrWhiteSpace(sysvolPath) && Directory.Exists(sysvolPath))
        {
            sysvolPermissions = GetSysvolPermissions(sysvolPath).ToArray();
            localGroupActions = ParseLocalGroupActions(sysvolPath, tier).ToArray();
        }

        return new GroupPolicyObject(
            entry.Id,
            entry.Name,
            tier,
            linkedTargets,
            directoryPermissions,
            sysvolPermissions,
            localGroupActions)
        {
            WmiFilter = entry.WmiFilter
        };
    }

    /// <summary>
    /// Builds a map of GPO GUID -> list of linked OU distinguished names.
    /// </summary>
    private Dictionary<Guid, List<string>> BuildGpoLinkMap(string domainDn)
    {
        var linkMap = new Dictionary<Guid, List<string>>();

        try
        {
            using var domainEntry = new DirectoryEntry(LdapPath(domainDn));
            using var searcher = new DirectorySearcher(domainEntry)
            {
                Filter = "(gPLink=*)",
                PageSize = 1000,
                SearchScope = SearchScope.Subtree
            };

            searcher.PropertiesToLoad.Add("distinguishedName");
            searcher.PropertiesToLoad.Add("gPLink");

            using var results = searcher.FindAll();

            foreach (SearchResult result in results)
            {
                var dn = ReadString(result, "distinguishedName");
                var gpLink = ReadString(result, "gPLink");

                if (string.IsNullOrWhiteSpace(gpLink) || string.IsNullOrWhiteSpace(dn))
                {
                    continue;
                }

                // a disabled link applies the GPO nowhere, so it does not make the GPO a Tier 0 / Tier 1 policy
                foreach (var link in GroupPolicyLinkParser.Parse(gpLink).Where(l => l.Enabled))
                {
                    if (!linkMap.TryGetValue(link.GpoId, out var targets))
                    {
                        linkMap[link.GpoId] = targets = new List<string>();
                    }

                    targets.Add(dn);
                }
            }
        }
        catch (Exception ex)
        {
            _warn($"Failed to build GPO link map: {ex.Message}");
        }

        return linkMap;
    }

    /// <summary>
    /// Determines the administrative tier based on linked OU patterns.
    /// </summary>
    public AdministrativeTier DetermineTier(IReadOnlyCollection<string> linkedTargets)
    {
        if (linkedTargets == null || linkedTargets.Count == 0)
        {
            return AdministrativeTier.Unknown;
        }

        foreach (var target in linkedTargets)
        {
            // a GPO linked to the domain root applies to the domain controllers as well
            if (IsDomainRoot(target))
            {
                return AdministrativeTier.Tier0;
            }

            // Tier 0 patterns
            if (target.Contains("OU=Domain Controllers", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("CN=Builtin", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("AdminSDHolder", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Tier 0", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Tier0", StringComparison.OrdinalIgnoreCase))
            {
                return AdministrativeTier.Tier0;
            }
        }

        foreach (var target in linkedTargets)
        {
            // Tier 1 patterns (servers, infrastructure)
            if (target.Contains("OU=Servers", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Infrastructure", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Tier 1", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Tier1", StringComparison.OrdinalIgnoreCase))
            {
                return AdministrativeTier.Tier1;
            }
        }

        foreach (var target in linkedTargets)
        {
            // Tier 2 patterns (workstations, users)
            if (target.Contains("OU=Workstations", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Users", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Clients", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Tier 2", StringComparison.OrdinalIgnoreCase) ||
                target.Contains("OU=Tier2", StringComparison.OrdinalIgnoreCase))
            {
                return AdministrativeTier.Tier2;
            }
        }

        return AdministrativeTier.Unknown;
    }

    /// <summary>
    /// Parses ACL permissions from the GPO Active Directory object.
    /// </summary>
    private IReadOnlyCollection<GpoPermissionEntry> GetGpoDirectoryPermissions(byte[]? descriptor)
    {
        var permissions = new List<GpoPermissionEntry>();

        try
        {
            if (descriptor is null)
            {
                return permissions;
            }

            var acl = new ActiveDirectorySecurity();
            acl.SetSecurityDescriptorBinaryForm(descriptor);

            foreach (ActiveDirectoryAccessRule rule in acl.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)))
            {
                // inherit-only entries apply to the children of the object, not to the object itself
                if (rule.AccessControlType != AccessControlType.Allow || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
                {
                    continue;
                }

                var permType = MapActiveDirectoryRightsToPermissionType(rule.ActiveDirectoryRights);
                if (permType != GpoPermissionType.Unknown)
                {
                    permissions.Add(new GpoPermissionEntry(
                        Identify(rule.IdentityReference, out var sid),
                        permType) { PrincipalSid = sid });
                }

                // "Apply Group Policy" is an extended right, not a permission level: a separate entry keeps a "Read" entry that carries it
                if (permType is not (GpoPermissionType.EditSecurity or GpoPermissionType.Apply)
                    && GrantsApply(rule.ActiveDirectoryRights, rule.ObjectType))
                {
                    permissions.Add(new GpoPermissionEntry(
                        Identify(rule.IdentityReference, out var applySid),
                        GpoPermissionType.Apply) { PrincipalSid = applySid });
                }
            }
        }
        catch (Exception ex)
        {
            _warn($"Failed to parse directory permissions: {ex.Message}");
        }

        return permissions;
    }

    /// <summary>
    /// Parses ACL permissions from the SYSVOL folder for this GPO.
    /// </summary>
    private IReadOnlyCollection<GpoPermissionEntry> GetSysvolPermissions(string sysvolPath)
    {
        var permissions = new List<GpoPermissionEntry>();

        try
        {
            if (!Directory.Exists(sysvolPath))
            {
                return permissions;
            }

            var dirInfo = new DirectoryInfo(sysvolPath);
            var acl = dirInfo.GetAccessControl();

            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
                {
                    continue;
                }

                var permType = MapFileSystemRightsToPermissionType(rule.FileSystemRights);
                if (permType != GpoPermissionType.Unknown)
                {
                    permissions.Add(new GpoPermissionEntry(
                        Identify(rule.IdentityReference, out var sid),
                        permType) { PrincipalSid = sid });
                }
            }
        }
        catch (Exception ex)
        {
            _sysvolUnreadable++;
            Console.Error.WriteLine($"[GpoEnumerator] SYSVOL permissions of {sysvolPath} not read: {ex.Message}");
        }

        return permissions;
    }

    /// <summary>
    /// Parses GPP Local Users and Groups (Groups.xml) for local administrator assignments.
    /// </summary>
    private IReadOnlyCollection<LocalGroupPolicyAction> ParseLocalGroupActions(string gpoPath, AdministrativeTier tier)
    {
        var actions = new List<LocalGroupPolicyAction>();

        try
        {
            // Path: {gpoPath}\Machine\Preferences\Groups\Groups.xml
            var groupsXmlPath = Path.Combine(gpoPath, "Machine", "Preferences", "Groups", "Groups.xml");

            if (!File.Exists(groupsXmlPath))
            {
                return actions;
            }

            return LocalGroupPreferenceParser.Parse(GppXmlParser.LoadSafe(File.ReadAllText(groupsXmlPath)) ?? throw new InvalidDataException("Groups.xml is not valid XML."), tier);
        }
        catch (Exception ex)
        {
            _groupActionsUnreadable++;
            Console.Error.WriteLine($"[GpoEnumerator] Local group actions of {gpoPath} not read: {ex.Message}");
            return actions;
        }
    }

    private readonly Dictionary<string, string> _names = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The account name of a principal (the SID when it cannot be resolved) and its SID. The name is localized, the SID is not.</summary>
    private string Identify(System.Security.Principal.IdentityReference reference, out string sid)
    {
        sid = reference is System.Security.Principal.SecurityIdentifier identifier ? identifier.Value : string.Empty;
        if (sid.Length == 0)
        {
            return reference.Value;
        }

        if (_names.TryGetValue(sid, out var cached))
        {
            return cached;
        }

        string name;
        try
        {
            name = reference.Translate(typeof(System.Security.Principal.NTAccount)).Value;
        }
        catch (Exception)
        {
            name = sid;
        }

        return _names[sid] = WellKnownGroup.EnglishName(sid, name);
    }

    /// <summary>The extended right "Apply Group Policy" ([MS-ADTS] 5.1.3.2.1): without it a GPO is not applied to the principal.</summary>
    internal static readonly Guid ApplyGroupPolicyRight = Guid.Parse("edacfd8f-ffb3-11d1-b41d-00a0c968f939");

    /// <summary>
    /// The entry grants the right to apply the GPO: the extended right Apply Group Policy, or all extended rights (which include it);
    /// other extended rights do not count. It is separate from the permission level because one entry can carry both.
    /// </summary>
    internal static bool GrantsApply(ActiveDirectoryRights rights, Guid objectType) =>
        rights.HasFlag(ActiveDirectoryRights.ExtendedRight) && (objectType == Guid.Empty || objectType == ApplyGroupPolicyRight);

    internal static GpoPermissionType MapActiveDirectoryRightsToPermissionType(ActiveDirectoryRights rights)
    {
        // Full control / Write DACL / Write Owner = Edit Security
        if (rights.HasFlag(ActiveDirectoryRights.GenericAll) ||
            rights.HasFlag(ActiveDirectoryRights.WriteDacl) ||
            rights.HasFlag(ActiveDirectoryRights.WriteOwner))
        {
            return GpoPermissionType.EditSecurity;
        }

        // Write Property / Delete / Delete Tree = Edit Settings
        if (rights.HasFlag(ActiveDirectoryRights.WriteProperty) ||
            rights.HasFlag(ActiveDirectoryRights.Delete) ||
            rights.HasFlag(ActiveDirectoryRights.DeleteTree))
        {
            return GpoPermissionType.EditSettings;
        }

        // Generic Read / Read Property = Read
        if (rights.HasFlag(ActiveDirectoryRights.GenericRead) ||
            rights.HasFlag(ActiveDirectoryRights.ReadProperty))
        {
            return GpoPermissionType.Read;
        }

        // Generic Execute / List Children = Apply
        if (rights.HasFlag(ActiveDirectoryRights.GenericExecute) ||
            rights.HasFlag(ActiveDirectoryRights.ListChildren))
        {
            return GpoPermissionType.Apply;
        }

        return GpoPermissionType.Unknown;
    }

    private static GpoPermissionType MapFileSystemRightsToPermissionType(FileSystemRights rights)
    {
        // Full Control = Edit Security
        if (rights.HasFlag(FileSystemRights.FullControl) ||
            rights.HasFlag(FileSystemRights.TakeOwnership) ||
            rights.HasFlag(FileSystemRights.ChangePermissions))
        {
            return GpoPermissionType.EditSecurity;
        }

        // Modify / Write / Delete = Edit Settings
        if (rights.HasFlag(FileSystemRights.Modify) ||
            rights.HasFlag(FileSystemRights.Write) ||
            rights.HasFlag(FileSystemRights.Delete))
        {
            return GpoPermissionType.EditSettings;
        }

        // Read = Read
        if (rights.HasFlag(FileSystemRights.Read))
        {
            return GpoPermissionType.Read;
        }

        // Execute / Traverse = Apply
        if (rights.HasFlag(FileSystemRights.ExecuteFile) ||
            rights.HasFlag(FileSystemRights.Traverse))
        {
            return GpoPermissionType.Apply;
        }

        return GpoPermissionType.Unknown;
    }

    private static bool IsDomainRoot(string distinguishedName) =>
        distinguishedName.Split(',').All(part => part.Trim().StartsWith("DC=", StringComparison.OrdinalIgnoreCase));

    private static string? ReadString(SearchResult result, string property)
    {
        return result.Properties.Contains(property) && result.Properties[property].Count > 0
            ? result.Properties[property][0]?.ToString()
            : null;
    }
}
