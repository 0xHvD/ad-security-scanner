namespace ADSecurityScanner.Core.Models;

/// <summary>What a Group Policy object delivers to the computers or users it applies to.</summary>
public enum GpoContentKind
{
    StartupScript,
    ShutdownScript,
    LogonScript,
    LogoffScript,

    /// <summary>A scheduled or immediate task of the Group Policy Preferences.</summary>
    ScheduledTask,

    /// <summary>A file that the Group Policy Preferences copy to the computer (Files.xml); the source is what matters.</summary>
    FileCopy,

    /// <summary>A package of the Software Installation policy.</summary>
    SoftwarePackage
}

/// <summary>Where the file that a GPO item points to lives.</summary>
public enum GpoPathLocation
{
    /// <summary>The path could not be resolved (relative path without a script folder, or empty).</summary>
    Unresolved,

    /// <summary>Inside the folder of the GPO in SYSVOL.</summary>
    GpoFolder,

    /// <summary>Elsewhere in SYSVOL or NETLOGON of the domain.</summary>
    Sysvol,

    /// <summary>A share of another server.</summary>
    Share,

    /// <summary>A local drive path of the computer that applies the policy.</summary>
    Local
}

/// <summary>
/// One script, task, file copy or software package that a GPO delivers. Only the facts that matter for the assessment are kept: where the
/// target lives, who may change it and whether the command line or the script carries a password. The password itself is never stored.
/// </summary>
public sealed record GpoContentItem
{
    public Guid GpoId { get; init; }

    public string GpoName { get; init; } = string.Empty;

    public GpoContentKind Kind { get; init; }

    /// <summary>The file of the GPO the item was read from (relative to the GPO folder), or "Software installation".</summary>
    public string Source { get; init; } = string.Empty;

    /// <summary>Name of the task or package; empty for scripts.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>The script, command, copy source or package file, as an absolute path where it could be resolved.</summary>
    public string Path { get; init; } = string.Empty;

    /// <summary>Command line parameters, with every value that looks like a password replaced by "***".</summary>
    public string Arguments { get; init; } = string.Empty;

    /// <summary>The account a task runs as; empty for other items.</summary>
    public string RunAs { get; init; } = string.Empty;

    public GpoPathLocation Location { get; init; }

    /// <summary>Host of a <see cref="GpoPathLocation.Share"/> path.</summary>
    public string Server { get; init; } = string.Empty;

    /// <summary>
    /// The file system ACL of <see cref="Path"/>; <c>null</c> when the target does not exist or its ACL could not be read, in which
    /// case nothing is known about who may change it.
    /// </summary>
    public FileSystemAclInfo? Acl { get; init; }

    /// <summary>Why the command line or the script content looks like it carries a password (never the value).</summary>
    public IReadOnlyList<string> CredentialHints { get; init; } = Array.Empty<string>();
}

/// <summary>The SYSVOL side of one GPO, for the hygiene check.</summary>
public sealed record GpoFolderInfo
{
    public Guid Id { get; init; }

    public string Name { get; init; } = string.Empty;

    /// <summary>versionNumber of the group policy container in Active Directory (computer version in the high word, user version in the low word).</summary>
    public long AdVersion { get; init; }

    /// <summary>Version of GPT.INI in SYSVOL; <c>null</c> when the file is missing or cannot be read.</summary>
    public long? SysvolVersion { get; init; }

    /// <summary>The GPO folder exists in SYSVOL.</summary>
    public bool FolderExists { get; init; }

    /// <summary>The folder holds at least one policy file (a template, a Registry.pol, preferences, scripts, an audit file...).</summary>
    public bool HasSettings { get; init; }

    /// <summary>The GPO folder could not be read; the other fields say nothing then.</summary>
    public bool Unreadable { get; init; }
}

/// <summary>Result of the SYSVOL scan for what the GPOs deliver and for the state of the GPO folders.</summary>
public sealed record GpoContentScanResult
{
    /// <summary>False when SYSVOL could not be scanned.</summary>
    public bool HasData { get; init; }

    public string Detail { get; init; } = string.Empty;

    public int FilesScanned { get; init; }

    public IReadOnlyList<GpoContentItem> Items { get; init; } = Array.Empty<GpoContentItem>();

    public IReadOnlyList<GpoFolderInfo> Gpos { get; init; } = Array.Empty<GpoFolderInfo>();

    /// <summary>Replication leftovers ("NtFrs-..." files and folders) as "GPO name: relative path".</summary>
    public IReadOnlyList<string> MorphedItems { get; init; } = Array.Empty<string>();

    /// <summary>Folders in SYSVOL\Policies whose name is a GUID that no group policy container in Active Directory has.</summary>
    public IReadOnlyList<string> OrphanedFolders { get; init; } = Array.Empty<string>();
}
