namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Access mask bits of an Active Directory object ([MS-ADTS] 5.1.3.2, same values as the .NET ActiveDirectoryRights enum).
/// </summary>
[Flags]
public enum DirectoryAccessRights
{
    None = 0,
    CreateChild = 0x1,
    DeleteChild = 0x2,
    ListChildren = 0x4,
    Self = 0x8,
    ReadProperty = 0x10,
    WriteProperty = 0x20,
    DeleteTree = 0x40,
    ListObject = 0x80,
    ExtendedRight = 0x100,
    Delete = 0x10000,
    ReadControl = 0x20000,
    WriteDacl = 0x40000,
    WriteOwner = 0x80000,
    Synchronize = 0x100000,
    GenericRead = ReadControl | ListChildren | ReadProperty | ListObject,
    GenericWrite = ReadControl | Self | WriteProperty,
    GenericAll = CreateChild | DeleteChild | ListChildren | Self | ReadProperty | WriteProperty | DeleteTree | ListObject
                 | ExtendedRight | Delete | ReadControl | WriteDacl | WriteOwner
}

/// <summary>
/// Role of a directory object in the security model; it determines which principals are expected on its ACL.
/// </summary>
public enum DirectoryAclKind
{
    DomainRoot,
    AdminSdHolder,
    DomainControllersOu,
    PrivilegedGroup,
    GroupPolicyContainer,
    OrganizationalUnit,

    /// <summary>Certificate template (pKICertificateTemplate).</summary>
    CertificateTemplate,

    /// <summary>Public Key Services containers and enterprise CA objects.</summary>
    PublicKeyInfrastructure,

    /// <summary>Computer object of a domain controller.</summary>
    DomainControllerObject,

    /// <summary>AD-integrated DNS zone (dnsZone object in a DNS application partition or the System container).</summary>
    DnsZone,

    /// <summary>AD FS configuration and its distributed key manager (DKM) container in Program Data.</summary>
    FederationKey,

    /// <summary>The container System Management of Configuration Manager and the management points published in it.</summary>
    ConfigurationManager
}

/// <summary>
/// One access control entry of a directory object.
/// </summary>
public sealed record DirectoryAclEntry
{
    /// <summary>Resolved account name, or the SID when it cannot be resolved.</summary>
    public string Principal { get; init; } = string.Empty;

    public string PrincipalSid { get; init; } = string.Empty;

    public bool IsAllow { get; init; } = true;

    public DirectoryAccessRights Rights { get; init; }

    /// <summary>
    /// Property set, property or extended right the entry applies to; <c>null</c> means all.
    /// </summary>
    public Guid? ObjectType { get; init; }

    public bool IsInherited { get; init; }

    /// <summary>The entry applies only to descendants of the object, not to the object itself.</summary>
    public bool InheritOnly { get; init; }

    /// <summary>
    /// Schema class (schemaIDGUID) that restricts the inheritance of the entry: it is passed on only to descendants of that class.
    /// <c>null</c> means all descendants.
    /// </summary>
    public Guid? InheritedObjectType { get; init; }
}

/// <summary>
/// One auditing entry (SACL) of a directory object: which access by which principal is logged.
/// </summary>
public sealed record DirectoryAuditEntry
{
    public string Principal { get; init; } = string.Empty;

    public string PrincipalSid { get; init; } = string.Empty;

    /// <summary>Successful access is logged.</summary>
    public bool Success { get; init; }

    /// <summary>Failed access is logged.</summary>
    public bool Failure { get; init; }

    public DirectoryAccessRights Rights { get; init; }

    /// <summary>Property, property set or extended right the entry applies to; <c>null</c> means all.</summary>
    public Guid? ObjectType { get; init; }
}

/// <summary>
/// The security descriptor of a directory object (owner, DACL and, when it could be read, the SACL).
/// </summary>
public sealed record DirectoryObjectAcl
{
    public string DistinguishedName { get; init; } = string.Empty;

    public DirectoryAclKind Kind { get; init; }

    /// <summary>For a management point of Configuration Manager: the server it names (dNSHostName).</summary>
    public string? HostName { get; init; }

    public string OwnerSid { get; init; } = string.Empty;

    public string OwnerName { get; init; } = string.Empty;

    /// <summary>
    /// For organizational units: <c>true</c> when SDProp-protected (adminCount=1) objects live below the OU.
    /// </summary>
    public bool ContainsProtectedObjects { get; init; }

    public IReadOnlyList<DirectoryAclEntry> Entries { get; init; } = Array.Empty<DirectoryAclEntry>();

    /// <summary>
    /// <c>true</c> when the SACL was readable (it needs the security privilege); only then do <see cref="AuditEntries"/>
    /// say anything about auditing, an empty list means the object is not audited.
    /// </summary>
    public bool AuditCollected { get; init; }

    public IReadOnlyList<DirectoryAuditEntry> AuditEntries { get; init; } = Array.Empty<DirectoryAuditEntry>();
}

/// <summary>
/// One entry of a file system ACL.
/// </summary>
public sealed record FileSystemAclEntry
{
    public string Principal { get; init; } = string.Empty;

    public string PrincipalSid { get; init; } = string.Empty;

    public bool IsAllow { get; init; } = true;

    /// <summary>
    /// <c>true</c> when the entry allows creating, modifying or deleting files or changing the ACL.
    /// </summary>
    public bool CanWrite { get; init; }

    /// <summary>Human readable rights, for example "Modify" or "FullControl".</summary>
    public string Rights { get; init; } = string.Empty;
}

/// <summary>
/// ACL of a SYSVOL / NETLOGON folder.
/// </summary>
public sealed record FileSystemAclInfo
{
    public string Path { get; init; } = string.Empty;

    public IReadOnlyList<FileSystemAclEntry> Entries { get; init; } = Array.Empty<FileSystemAclEntry>();
}
