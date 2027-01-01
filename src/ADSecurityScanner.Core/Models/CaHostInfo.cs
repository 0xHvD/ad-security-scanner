namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Rights in the security descriptor of a certification authority (the Security value of the CA configuration, shown as
/// "Security" in the CA console).
/// </summary>
[Flags]
public enum CaAccessRights
{
    None = 0,
    ManageCa = 0x1,
    ManageCertificates = 0x2,
    Auditor = 0x4,
    Operator = 0x8,
    Read = 0x100,
    Enroll = 0x200
}

public sealed record CaAccessEntry
{
    public string Principal { get; init; } = string.Empty;

    public string PrincipalSid { get; init; } = string.Empty;

    public bool IsAllow { get; init; } = true;

    public CaAccessRights Rights { get; init; }
}

/// <summary>
/// What answers on the web enrollment site (/certsrv) of a CA host.
/// </summary>
public sealed record CaWebEnrollmentInfo
{
    /// <summary>The site answers on plain HTTP (401, 200 or a page, not 404 and not a redirect to HTTPS).</summary>
    public bool HttpAvailable { get; init; }

    /// <summary>Authentication schemes offered on HTTP (WWW-Authenticate), for example "NTLM" or "Negotiate".</summary>
    public IReadOnlyList<string> HttpAuthSchemes { get; init; } = Array.Empty<string>();

    /// <summary>The site redirects HTTP requests to HTTPS.</summary>
    public bool HttpRedirectsToHttps { get; init; }

    public bool HttpsAvailable { get; init; }

    public IReadOnlyList<string> HttpsAuthSchemes { get; init; } = Array.Empty<string>();

    /// <summary>The site delivers content without asking for credentials.</summary>
    public bool AllowsAnonymous { get; init; }

    /// <summary>The protocols ("HTTP", "HTTPS") without a usable answer: a time-out or a failed connection. A refused connection is an answer: nothing listens there.</summary>
    public IReadOnlyList<string> NoAnswer { get; init; } = Array.Empty<string>();

    /// <summary>Either protocol answers, so the Certification Authority Web Enrollment role is installed.</summary>
    public bool IsInstalled => HttpAvailable || HttpsAvailable;
}

/// <summary>
/// Configuration of an enterprise CA that lives on the CA host and not in Active Directory: policy flags, interface flags,
/// key storage provider, the CA permissions and the web enrollment site.
/// </summary>
public sealed record CaHostInfo
{
    public string Name { get; init; } = string.Empty;

    public string Host { get; init; } = string.Empty;

    /// <summary>The CA host is also a domain controller.</summary>
    public bool IsDomainController { get; init; }

    /// <summary><c>true</c> when the CA registry could be read; <see cref="EditFlags"/> and the other registry values are only meaningful then.</summary>
    public bool HasRegistryData { get; init; }

    /// <summary>EditFlags of the policy module (EDITF_*).</summary>
    public uint? EditFlags { get; init; }

    /// <summary>InterfaceFlags of the CA (IF_*).</summary>
    public uint? InterfaceFlags { get; init; }

    /// <summary>
    /// OIDs of certificate extensions the CA does not add to any certificate (DisableExtensionList of the policy module); the
    /// security extension 1.3.6.1.4.1.311.25.2 in this list is ESC16. <c>null</c> when it could not be read.
    /// </summary>
    public IReadOnlyList<string>? DisabledExtensions { get; init; }

    /// <summary>AuditFilter of the CA: which groups of events it writes to the security log (0x7F = all); <c>null</c> when it is not set.</summary>
    public uint? AuditFilter { get; init; }

    /// <summary>Hash the CA signs new certificates with, in lower case ("sha256", "sha1"); empty when unknown.</summary>
    public string SignatureHash { get; init; } = string.Empty;

    /// <summary>Key storage provider of the CA signing key, for example "Microsoft Software Key Storage Provider".</summary>
    public string KeyProvider { get; init; } = string.Empty;

    /// <summary>The CA permissions.</summary>
    public IReadOnlyList<CaAccessEntry> Permissions { get; init; } = Array.Empty<CaAccessEntry>();

    public CaWebEnrollmentInfo? WebEnrollment { get; init; }

    /// <summary>Why a part could not be collected (remote registry not reachable, access denied).</summary>
    public string? Detail { get; init; }
}
