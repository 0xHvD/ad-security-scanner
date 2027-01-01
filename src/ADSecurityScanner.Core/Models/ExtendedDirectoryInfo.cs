namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Directory inventory that goes beyond the checks: organizational units, groups, schema history, DNS records,
/// printers and BitLocker recovery keys.
/// </summary>
public sealed record ExtendedDirectoryInfo
{
    /// <summary><c>false</c> when nothing could be collected.</summary>
    public bool HasData { get; init; }

    public IReadOnlyList<OrganizationalUnitInfo> OrganizationalUnits { get; init; } = Array.Empty<OrganizationalUnitInfo>();

    public IReadOnlyList<DirectoryGroupInfo> Groups { get; init; } = Array.Empty<DirectoryGroupInfo>();

    public IReadOnlyList<SchemaObjectInfo> SchemaObjects { get; init; } = Array.Empty<SchemaObjectInfo>();

    public IReadOnlyList<DnsRecordInfo> DnsRecords { get; init; } = Array.Empty<DnsRecordInfo>();

    public IReadOnlyList<PrinterInfo> Printers { get; init; } = Array.Empty<PrinterInfo>();

    public IReadOnlyList<BitLockerRecoveryInfo> BitLockerKeys { get; init; } = Array.Empty<BitLockerRecoveryInfo>();

    public IReadOnlyList<SiteLinkInfo> SiteLinks { get; init; } = Array.Empty<SiteLinkInfo>();

    public IReadOnlyList<AuthenticationSiloInfo> AuthenticationSilos { get; init; } = Array.Empty<AuthenticationSiloInfo>();

    public IReadOnlyList<AuthenticationPolicyInfo> AuthenticationPolicies { get; init; } = Array.Empty<AuthenticationPolicyInfo>();

    /// <summary>Parts that could not be read (for the hint in the report).</summary>
    public IReadOnlyList<string> Unreadable { get; init; } = Array.Empty<string>();
}

/// <summary>An organizational unit with its Group Policy links.</summary>
public sealed record OrganizationalUnitInfo
{
    public string Name { get; init; } = string.Empty;

    public string DistinguishedName { get; init; } = string.Empty;

    public int LinkedGpoCount { get; init; }

    /// <summary>gPOptions bit 1: policies of parent containers are not inherited.</summary>
    public bool BlocksInheritance { get; init; }

    public DateTimeOffset? WhenCreated { get; init; }
}

/// <summary>A group of the domain (not only the privileged ones).</summary>
public sealed record DirectoryGroupInfo
{
    public string Name { get; init; } = string.Empty;

    /// <summary>"Global", "Domain local", "Universal" or "Builtin local".</summary>
    public string Scope { get; init; } = string.Empty;

    public bool IsSecurity { get; init; } = true;

    public int MemberCount { get; init; }

    public bool IsAdminCount { get; init; }

    public string DistinguishedName { get; init; } = string.Empty;

    /// <summary>The objectSid; empty when it was not collected. Names of the built-in groups are localized, the relative id is not.</summary>
    public string Sid { get; init; } = string.Empty;

    /// <summary>
    /// <c>true</c> for Domain Guests, Domain Users, Domain Computers, Domain Controllers and Read-only Domain Controllers: their members belong
    /// through the primary group id, so the <c>member</c> attribute is empty although the group is not.
    /// </summary>
    public bool MembersViaPrimaryGroup =>
        Sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && long.TryParse(Sid[(Sid.LastIndexOf('-') + 1)..], out var rid) && rid is 513 or 514 or 515 or 516 or 521;

    /// <summary><c>true</c> for the groups that Windows creates itself: BUILTIN groups and domain groups with a relative id below 1000.</summary>
    public bool IsWellKnown =>
        Sid.StartsWith("S-1-5-32-", StringComparison.Ordinal)
        || (Sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && long.TryParse(Sid[(Sid.LastIndexOf('-') + 1)..], out var rid) && rid < 1000);
}

/// <summary>An object of the AD schema (attribute or class); recent changes show schema extensions.</summary>
public sealed record SchemaObjectInfo
{
    public string Name { get; init; } = string.Empty;

    /// <summary>"attributeSchema" or "classSchema".</summary>
    public string ObjectClass { get; init; } = string.Empty;

    public DateTimeOffset? WhenCreated { get; init; }

    public DateTimeOffset? WhenChanged { get; init; }
}

/// <summary>A record of an AD-integrated DNS zone.</summary>
public sealed record DnsRecordInfo
{
    public string Zone { get; init; } = string.Empty;

    public string Name { get; init; } = string.Empty;

    public string Type { get; init; } = string.Empty;

    /// <summary>Address for A and AAAA records, empty for the other types.</summary>
    public string? Data { get; init; }

    public bool Tombstoned { get; init; }
}

/// <summary>A printer published in the directory (printQueue).</summary>
public sealed record PrinterInfo
{
    public string Name { get; init; } = string.Empty;

    public string? Server { get; init; }

    public string? ShareName { get; init; }

    public string? DriverName { get; init; }

    public string? Location { get; init; }
}

/// <summary>BitLocker recovery passwords stored in AD for one computer.</summary>
public sealed record BitLockerRecoveryInfo
{
    public string ComputerName { get; init; } = string.Empty;

    public int KeyCount { get; init; }

    public DateTimeOffset? LastBackup { get; init; }
}

/// <summary>An inter-site replication link between AD sites.</summary>
public sealed record SiteLinkInfo
{
    public string Name { get; init; } = string.Empty;

    public int Cost { get; init; }

    /// <summary>Replication interval in minutes (default 180).</summary>
    public int IntervalMinutes { get; init; }

    /// <summary>Names of the sites the link connects.</summary>
    public IReadOnlyList<string> Sites { get; init; } = Array.Empty<string>();

    /// <summary>Change notification is enabled (options bit 1): replication starts immediately instead of waiting for the interval.</summary>
    public bool ChangeNotification { get; init; }
}

/// <summary>An authentication policy silo (msDS-AuthNPolicySilo).</summary>
public sealed record AuthenticationSiloInfo
{
    public string Name { get; init; } = string.Empty;

    /// <summary><c>false</c> in audit mode: violations are logged but not blocked.</summary>
    public bool Enforced { get; init; }

    /// <summary>Distinguished names of the member accounts.</summary>
    public IReadOnlyList<string> Members { get; init; } = Array.Empty<string>();
}

/// <summary>An authentication policy (msDS-AuthNPolicy).</summary>
public sealed record AuthenticationPolicyInfo
{
    public string Name { get; init; } = string.Empty;

    public bool Enforced { get; init; }

    /// <summary>Lifetime of the TGT in minutes; 0 when the default applies.</summary>
    public int UserTgtLifetimeMinutes { get; init; }
}
