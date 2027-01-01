using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// What is wrong with a GPO: permissions that keep it from applying (AD-0917), hygiene (AD-0918) and what it delivers (AD-0919). The
/// three Group Policy checks and the GPO page of the report call the same functions.
/// </summary>
internal static class GpoAnalysis
{
    public const string PermissionCheckId = "AD-0917";
    public const string HygieneCheckId = "AD-0918";
    public const string ContentCheckId = "AD-0919";

    private const string AuthenticatedUsersSid = "S-1-5-11";

    private static bool IsAuthenticatedUsers(GpoPermissionEntry entry) =>
        entry.PrincipalSid.Equals(AuthenticatedUsersSid, StringComparison.OrdinalIgnoreCase)
        || (entry.PrincipalSid.Length == 0 && entry.Principal.Contains("Authenticated Users", StringComparison.OrdinalIgnoreCase))
        || (entry.PrincipalSid.Length == 0 && entry.Principal.Contains("Authentifizierte Benutzer", StringComparison.OrdinalIgnoreCase));

    private static bool IsDomainComputers(GpoPermissionEntry entry) =>
        (AclAnalysis.TryGetDomainRid(entry.PrincipalSid, out var rid) && rid == 515)
        || (entry.PrincipalSid.Length == 0 && (entry.Principal.EndsWith("Domain Computers", StringComparison.OrdinalIgnoreCase)
                                               || entry.Principal.EndsWith("Domänencomputer", StringComparison.OrdinalIgnoreCase)));

    /// <summary>The principal is one of those who administer the GPO anyway: SYSTEM, Administrators, Domain and Enterprise Admins, creator owner.</summary>
    private static bool IsAdministrative(GpoPermissionEntry entry)
    {
        if (entry.PrincipalSid.Length > 0)
        {
            return AclAnalysis.Classify(entry.PrincipalSid, DirectoryAclKind.GroupPolicyContainer) == PrincipalClass.Expected;
        }

        return new[] { "Domain Admins", "Enterprise Admins", "Administrators", "SYSTEM", "CREATOR OWNER", "ENTERPRISE DOMAIN CONTROLLERS" }
            .Any(name => entry.Principal.Contains(name, StringComparison.OrdinalIgnoreCase));
    }

    private static bool CanRead(GpoPermissionType permission) =>
        permission is GpoPermissionType.Read or GpoPermissionType.EditSettings or GpoPermissionType.EditSecurity or GpoPermissionType.Custom;

    /// <summary>
    /// Since MS16-072 the computer fetches the policy of a user, so a GPO must be readable for Authenticated Users or for Domain Computers; a
    /// security filter removes the right to <em>apply</em> from the broad groups but must leave the right to read. A GPO that nobody (except
    /// administrators) may apply is not applied at all.
    /// </summary>
    public static IReadOnlyList<GpoIssue> PermissionIssues(GroupPolicyObject gpo, bool linked)
    {
        // nothing collected: the security descriptor could not be read, and saying "nobody may read it" would be wrong
        if (gpo.DirectoryPermissions.Count == 0)
        {
            return Array.Empty<GpoIssue>();
        }

        var issues = new List<GpoIssue>();
        var permissions = gpo.DirectoryPermissions;
        if (!permissions.Any(p => (IsAuthenticatedUsers(p) || IsDomainComputers(p)) && CanRead(p.Permission)))
        {
            issues.Add(new GpoIssue(PermissionCheckId, linked ? GpoIssueLevel.Fail : GpoIssueLevel.Warning,
                "neither Authenticated Users nor Domain Computers may read it (MS16-072): the computers cannot fetch the policy of their users, and a policy that is read-protected from the machine account does not apply"));
        }

        if (linked && !permissions.Any(p => p.Permission == GpoPermissionType.Apply && !IsAdministrative(p)))
        {
            issues.Add(new GpoIssue(PermissionCheckId, GpoIssueLevel.Warning,
                "no principal besides the administrators has the right to apply it: the GPO is linked but applies to nobody"));
        }

        return issues;
    }

    /// <summary>A GPO folder version as the Group Policy console shows it: the high word is the computer, the low word the user version.</summary>
    public static string FormatVersion(long version) => $"computer {version >> 16}, user {version & 0xFFFF}";

    /// <summary>
    /// Hygiene of one GPO: where it is linked, whether it is switched off or empty, and whether Active Directory and SYSVOL agree on its version.
    /// </summary>
    public static IReadOnlyList<GpoIssue> HygieneIssues(GpoFolderInfo? folder, GpoPolicySettings? settings, IReadOnlyCollection<GpoContainer>? containers, Guid id)
    {
        var issues = new List<GpoIssue>();
        // containers == null: the links could not be read, which says nothing about whether the GPO is linked
        if (containers is not null)
        {
            var links = containers.SelectMany(c => c.Links).Where(l => l.GpoId == id).ToList();
            if (links.Count == 0)
            {
                issues.Add(new GpoIssue(HygieneCheckId, GpoIssueLevel.Warning, "not linked to a domain, OU or site: it is applied nowhere"));
            }
            else if (links.All(l => !l.Enabled))
            {
                issues.Add(new GpoIssue(HygieneCheckId, GpoIssueLevel.Warning, "only linked through disabled links: it is applied nowhere"));
            }
        }

        if (settings is { ComputerConfigurationEnabled: false, UserConfigurationEnabled: false })
        {
            issues.Add(new GpoIssue(HygieneCheckId, GpoIssueLevel.Warning, "computer and user configuration are both disabled"));
        }

        if (folder is null || folder.Unreadable)
        {
            return issues;
        }

        if (!folder.FolderExists)
        {
            issues.Add(new GpoIssue(HygieneCheckId, GpoIssueLevel.Warning, "the policy folder is missing in SYSVOL: the object exists in Active Directory but its files do not"));
            return issues;
        }

        if (folder.SysvolVersion is { } sysvol && sysvol != folder.AdVersion)
        {
            issues.Add(new GpoIssue(HygieneCheckId, GpoIssueLevel.Warning,
                $"version differs between Active Directory ({FormatVersion(folder.AdVersion)}) and SYSVOL ({FormatVersion(sysvol)}): replication of one of them is behind or broken"));
        }
        else if (folder.SysvolVersion is null)
        {
            issues.Add(new GpoIssue(HygieneCheckId, GpoIssueLevel.Warning, "GPT.INI is missing or unreadable in the policy folder: the version cannot be compared"));
        }

        if (!folder.HasSettings)
        {
            issues.Add(new GpoIssue(HygieneCheckId, GpoIssueLevel.Warning, "empty: the policy folder holds no settings"));
        }

        return issues;
    }

    private static IEnumerable<FileSystemAclEntry> Writers(FileSystemAclInfo acl)
    {
        var denied = acl.Entries.Where(e => !e.IsAllow && e.CanWrite).Select(e => e.PrincipalSid).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return acl.Entries.Where(e => e.IsAllow && e.CanWrite && !denied.Contains(e.PrincipalSid));
    }

    /// <summary>
    /// What a script, task, file copy or package of a GPO has for problems: a password in the command line or script, a target that
    /// principals other than the administrators may change (the code runs as SYSTEM or as the user on every computer the GPO applies to), a
    /// target outside the domain and a target that does not exist.
    /// </summary>
    public static IReadOnlyList<GpoIssue> ContentIssues(GpoContentItem item, IReadOnlyCollection<string> domainNames)
    {
        var issues = new List<GpoIssue>();
        var what = Describe(item);

        if (item.CredentialHints.Count > 0)
        {
            issues.Add(new GpoIssue(ContentCheckId, GpoIssueLevel.Fail, $"{what} carries a password in plain text ({string.Join("; ", item.CredentialHints)})"));
        }

        if (item.Acl is { } acl)
        {
            var writers = Writers(acl)
                .GroupBy(w => w.PrincipalSid, StringComparer.OrdinalIgnoreCase)
                .Select(g => (Name: string.IsNullOrWhiteSpace(g.First().Principal) ? g.Key : g.First().Principal, Sid: g.Key, Class: AclAnalysis.ClassifyForSysvol(g.Key)))
                .Where(w => w.Class != PrincipalClass.Expected)
                .ToList();
            if (writers.Count > 0)
            {
                var broad = writers.Any(w => w.Class == PrincipalClass.Broad);
                issues.Add(new GpoIssue(ContentCheckId, broad ? GpoIssueLevel.Fail : GpoIssueLevel.Warning,
                    $"{what} can be changed by {string.Join(", ", writers.Select(w => w.Class == PrincipalClass.Broad ? $"{w.Name} (broad group)" : w.Name))}: whoever changes it runs code on every computer or user the GPO applies to"));
            }
        }
        else if (item.Location is GpoPathLocation.GpoFolder or GpoPathLocation.Sysvol && item.Kind != GpoContentKind.ScheduledTask)
        {
            issues.Add(new GpoIssue(ContentCheckId, GpoIssueLevel.Warning, $"{what} does not exist or cannot be read in SYSVOL"));
        }

        if (item.Location == GpoPathLocation.Share && IsOutsideDomain(item.Server, domainNames))
        {
            issues.Add(new GpoIssue(ContentCheckId, GpoIssueLevel.Warning, $"{what} is loaded from {item.Server}, a server outside the domain"));
        }

        return issues;
    }

    /// <summary>A server name with a DNS suffix that is not one of the domains of the forest; a name without a dot (NetBIOS) counts as inside.</summary>
    public static bool IsOutsideDomain(string server, IReadOnlyCollection<string> domainNames)
    {
        if (string.IsNullOrWhiteSpace(server) || !server.Contains('.') || domainNames.Count == 0)
        {
            return false;
        }

        return !domainNames.Any(d => server.Equals(d, StringComparison.OrdinalIgnoreCase) || server.EndsWith("." + d, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>"startup script \\server\share\x.ps1", "scheduled task 'Cleanup' (C:\Tools\a.cmd)".</summary>
    public static string Describe(GpoContentItem item)
    {
        var kind = item.Kind switch
        {
            GpoContentKind.StartupScript => "startup script",
            GpoContentKind.ShutdownScript => "shutdown script",
            GpoContentKind.LogonScript => "logon script",
            GpoContentKind.LogoffScript => "logoff script",
            GpoContentKind.ScheduledTask => "scheduled task",
            GpoContentKind.FileCopy => "file copy",
            _ => "software package"
        };
        var name = string.IsNullOrWhiteSpace(item.Name) ? string.Empty : $" '{item.Name}'";
        var path = string.IsNullOrWhiteSpace(item.Path) ? string.Empty : $" ({ShortPath(item.Path)})";
        return $"the {kind}{name}{path}";
    }

    private static string ShortPath(string path) => path.Length <= 90 ? path : path[..45] + "..." + path[^40..];
}
