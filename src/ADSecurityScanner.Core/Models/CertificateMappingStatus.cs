namespace ADSecurityScanner.Core.Models;

/// <summary>
/// How a domain controller maps certificates to accounts: the KDC setting StrongCertificateBindingEnforcement and the Schannel
/// CertificateMappingMethods ([KB5014754]). Both decide whether weak mappings (ESC9, ESC10) work.
/// </summary>
public sealed record CertificateMappingStatus
{
    public string DomainController { get; init; } = string.Empty;

    /// <summary><c>true</c> when the registry of the controller could be read.</summary>
    public bool HasData { get; init; }

    /// <summary>
    /// StrongCertificateBindingEnforcement of the KDC: 0 disabled, 1 compatibility mode, 2 full enforcement. <c>null</c> when the value
    /// is not set (the default depends on the patch level: full enforcement since the February 2025 updates).
    /// </summary>
    public int? StrongCertificateBindingEnforcement { get; init; }

    /// <summary>CertificateMappingMethods of Schannel (bit 0x4 = UPN mapping, 0x1 = subject/issuer); <c>null</c> when not set.</summary>
    public uint? SchannelMappingMethods { get; init; }

    /// <summary>Windows build (CurrentBuildNumber), for example 20348; <c>null</c> when it could not be read.</summary>
    public int? Build { get; init; }

    /// <summary>Update revision of the build (UBR), for example 3207; <c>null</c> when it could not be read.</summary>
    public int? BuildRevision { get; init; }

    public string? Detail { get; init; }
}
