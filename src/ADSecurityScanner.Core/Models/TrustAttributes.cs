namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Trust attribute flags from Active Directory trustAttributes field.
/// </summary>
[Flags]
public enum TrustAttributes
{
    /// <summary>
    /// No special attributes.
    /// </summary>
    None = 0,

    /// <summary>
    /// Trust is non-transitive (direct trust only).
    /// </summary>
    NonTransitive = 0x00000001,

    /// <summary>
    /// Only Windows 2000 and later clients can use the trust (TRUST_ATTRIBUTE_UPLEVEL_ONLY).
    /// </summary>
    UplevelOnly = 0x00000002,

    /// <summary>
    /// SID filtering is enabled (quarantined domain).
    /// </summary>
    QuarantinedDomain = 0x00000004,

    /// <summary>
    /// Forest trust relationship.
    /// </summary>
    ForestTransitive = 0x00000008,

    /// <summary>
    /// Cross-organizational trust (selective authentication).
    /// </summary>
    CrossOrganization = 0x00000010,

    /// <summary>
    /// Within the same forest.
    /// </summary>
    WithinForest = 0x00000020,

    /// <summary>
    /// Treat as external trust for SID filtering.
    /// </summary>
    TreatAsExternal = 0x00000040,

    /// <summary>
    /// Uses RC4 encryption for trust passwords.
    /// </summary>
    UsesRc4Encryption = 0x00000080,

    /// <summary>
    /// Forest trust that disables TGT delegation (TRUST_ATTRIBUTE_CROSS_ORGANIZATION_NO_TGT_DELEGATION); it says nothing about selective authentication or SID filtering.
    /// </summary>
    CrossOrganizationNoTgtDelegation = 0x00000200,

    /// <summary>
    /// PIM (Privileged Identity Management) trust.
    /// </summary>
    PimTrust = 0x00000400,

    /// <summary>
    /// Forest trust that explicitly allows TGT delegation (TRUST_ATTRIBUTE_CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION).
    /// </summary>
    EnableTgtDelegation = 0x00000800,

    /// <summary>
    /// Obsolete parent/child trust flag (0x00400000); SID filtering is not applicable to it.
    /// </summary>
    ParentChildObsolete = 0x00400000,

    /// <summary>
    /// Obsolete tree-root trust flag (0x00800000); SID filtering is not applicable to it.
    /// </summary>
    TreeRootObsolete = 0x00800000
}
