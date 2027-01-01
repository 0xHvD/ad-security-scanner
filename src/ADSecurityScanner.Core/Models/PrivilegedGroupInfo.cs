namespace ADSecurityScanner.Core.Models;

/// <summary>
/// A user account that is an (effective) member of a privileged group.
/// </summary>
public sealed record PrivilegedGroupMember
{
    public string SamAccountName { get; init; } = string.Empty;

    public bool Enabled { get; init; } = true;

    public DateTimeOffset? LastLogon { get; init; }

    public DateTimeOffset? PasswordLastSet { get; init; }

    /// <summary>Creation time of the account; a member that never logged on but was created recently is not "inactive".</summary>
    public DateTimeOffset? WhenCreated { get; init; }

    /// <summary>
    /// <c>true</c> when the account has a service principal name (service account).
    /// </summary>
    public bool IsServiceAccount { get; init; }

    public bool PasswordNeverExpires { get; init; }

    /// <summary>
    /// <c>true</c> when interactive logon needs a smart card (SMARTCARD_REQUIRED).
    /// </summary>
    public bool SmartCardRequired { get; init; }

    /// <summary>
    /// <c>true</c> unless the account is flagged "Account is sensitive and cannot be delegated".
    /// </summary>
    public bool CanBeDelegated { get; init; } = true;

    public bool IsProtectedUser { get; init; }

    public string? DistinguishedName { get; init; }
}

/// <summary>
/// A privileged or built-in operator group with its direct, nested and effective membership.
/// </summary>
public sealed record PrivilegedGroupInfo
{
    /// <summary>
    /// Locale independent well-known names, for example "Domain Admins", "Account Operators" or "DnsAdmins".
    /// </summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>
    /// Names of the direct members (users, computers, groups and foreign principals).
    /// </summary>
    public IReadOnlyList<string> DirectMembers { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Names of the groups that are direct members of this group.
    /// </summary>
    public IReadOnlyList<string> NestedGroups { get; init; } = Array.Empty<string>();

    /// <summary>
    /// All user accounts that belong to the group directly or through nesting.
    /// </summary>
    public IReadOnlyList<PrivilegedGroupMember> EffectiveUsers { get; init; } = Array.Empty<PrivilegedGroupMember>();

    /// <summary>
    /// <c>true</c> for groups that are listed in the report but are not privileged themselves (Cert Publishers,
    /// Replicator, RODC groups); the membership checks skip them.
    /// </summary>
    public bool IsInformational { get; init; }

    /// <summary>
    /// Number of direct members that are foreign security principals (accounts of other domains or forests).
    /// </summary>
    public int ExternalMemberCount { get; init; }

    /// <summary>
    /// Names of the direct members that are computer accounts (for example domain controllers in Cert Publishers).
    /// </summary>
    public IReadOnlyList<string> ComputerMembers { get; init; } = Array.Empty<string>();
}
