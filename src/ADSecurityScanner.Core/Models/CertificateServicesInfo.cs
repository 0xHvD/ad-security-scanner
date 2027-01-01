namespace ADSecurityScanner.Core.Models;

/// <summary>
/// A certificate template (pKICertificateTemplate object in the Public Key Services container).
/// </summary>
public sealed record CertificateTemplateInfo
{
    public string Name { get; init; } = string.Empty;

    public string DisplayName { get; init; } = string.Empty;

    public string DistinguishedName { get; init; } = string.Empty;

    /// <summary>msPKI-Template-Schema-Version (1 = Windows 2000 templates, 2 = 2003, 3 = 2008, 4 = 2012).</summary>
    public int SchemaVersion { get; init; }

    /// <summary>msPKI-Certificate-Name-Flag ([MS-CRTD] 2.26, CT_FLAG_*).</summary>
    public uint NameFlags { get; init; }

    /// <summary>msPKI-Enrollment-Flag ([MS-CRTD] 2.26, CT_FLAG_*).</summary>
    public uint EnrollmentFlags { get; init; }

    /// <summary>msPKI-Private-Key-Flag ([MS-CRTD] 2.26, CT_FLAG_*).</summary>
    public uint PrivateKeyFlags { get; init; }

    /// <summary>msPKI-RA-Signature: number of authorized signatures a request must carry.</summary>
    public int RaSignatureCount { get; init; }

    /// <summary>
    /// msPKI-RA-Application-Policies: the application policy OIDs that the authorized signature of a request must carry. With
    /// the Certificate Request Agent OID the template accepts requests signed by an enrollment agent certificate (ESC3).
    /// </summary>
    public IReadOnlyList<string> RaApplicationPolicies { get; init; } = Array.Empty<string>();

    /// <summary>msPKI-Minimal-Key-Size in bits (0 when not set).</summary>
    public int MinimalKeySize { get; init; }

    /// <summary>pKIExpirationPeriod: how long an issued certificate is valid; <c>null</c> when it could not be read.</summary>
    public TimeSpan? ValidityPeriod { get; init; }

    /// <summary>
    /// Extended key usage OIDs of the issued certificate (pKIExtendedKeyUsage, or the application policies for newer
    /// templates). An empty list means "all purposes".
    /// </summary>
    public IReadOnlyList<string> ExtendedKeyUsages { get; init; } = Array.Empty<string>();

    /// <summary>Names of the certification authorities that publish (issue) the template.</summary>
    public IReadOnlyList<string> PublishedOn { get; init; } = Array.Empty<string>();

    /// <summary>Issuance policy OIDs the template adds to the certificate (msPKI-Certificate-Policy).</summary>
    public IReadOnlyList<string> IssuancePolicies { get; init; } = Array.Empty<string>();

    /// <summary>Owner and DACL of the template.</summary>
    public DirectoryObjectAcl? Acl { get; init; }
}

/// <summary>
/// An issuance policy (msPKI-Enterprise-Oid object). When it is linked to a group (msDS-OIDToGroupLink), a certificate with this
/// policy adds the holder to that group during authentication.
/// </summary>
public sealed record IssuancePolicyInfo
{
    public string Oid { get; init; } = string.Empty;

    public string DisplayName { get; init; } = string.Empty;

    /// <summary>Distinguished name of the linked group, <c>null</c> when the policy is not linked.</summary>
    public string? LinkedGroupDn { get; init; }

    /// <summary>English name of a well-known linked group, whatever the language of the domain.</summary>
    public string? WellKnownGroupName { get; init; }

    /// <summary>Name of the linked group: the well-known name, otherwise the CN of the DN.</summary>
    public string? LinkedGroupName => WellKnownGroupName ?? (LinkedGroupDn is null ? null : LinkedGroupDn.Split(',')[0].Replace("CN=", string.Empty, StringComparison.OrdinalIgnoreCase));
}

/// <summary>
/// An enterprise certification authority (pKIEnrollmentService object).
/// </summary>
public sealed record CertificationAuthorityInfo
{
    public string Name { get; init; } = string.Empty;

    public string DnsHostName { get; init; } = string.Empty;

    public string DistinguishedName { get; init; } = string.Empty;

    /// <summary>Names of the templates the CA offers for enrollment (certificateTemplates attribute).</summary>
    public IReadOnlyList<string> Templates { get; init; } = Array.Empty<string>();

    /// <summary>Owner and DACL of the enrollment service object.</summary>
    public DirectoryObjectAcl? Acl { get; init; }
}

/// <summary>
/// Everything the AD CS checks need: templates, enterprise CAs and the ACLs of the PKI containers.
/// </summary>
public sealed record CertificateServicesInfo
{
    public bool HasData { get; init; }

    public IReadOnlyList<CertificateTemplateInfo> Templates { get; init; } = Array.Empty<CertificateTemplateInfo>();

    public IReadOnlyList<CertificationAuthorityInfo> Authorities { get; init; } = Array.Empty<CertificationAuthorityInfo>();

    /// <summary>Issuance policies of the forest; those with a group link matter for ESC13.</summary>
    public IReadOnlyList<IssuancePolicyInfo> IssuancePolicies { get; init; } = Array.Empty<IssuancePolicyInfo>();

    /// <summary>ACLs of the Public Key Services, Certificate Templates, Enrollment Services and NTAuthCertificates objects.</summary>
    public IReadOnlyList<DirectoryObjectAcl> ContainerAcls { get; init; } = Array.Empty<DirectoryObjectAcl>();

    public string? Detail { get; init; }

    public static CertificateServicesInfo NoData(string detail) => new() { HasData = false, Detail = detail };
}
