namespace ADSecurityScanner.Core.Models;

/// <summary>
/// A certification authority certificate published in Active Directory (root, intermediate or NTAuth store).
/// </summary>
public sealed record CaCertificateInfo
{
    /// <summary>Where the certificate was found: "Certification Authorities" (roots), "AIA" (intermediates) or "NTAuthCertificates".</summary>
    public string Store { get; init; } = string.Empty;

    public string Subject { get; init; } = string.Empty;

    public string Issuer { get; init; } = string.Empty;

    public string Thumbprint { get; init; } = string.Empty;

    public DateTimeOffset NotBefore { get; init; }

    public DateTimeOffset NotAfter { get; init; }

    /// <summary>Public key algorithm: "RSA", "ECC", "DSA" or the OID.</summary>
    public string KeyAlgorithm { get; init; } = string.Empty;

    /// <summary>Key size in bits (0 when unknown).</summary>
    public int KeySize { get; init; }

    /// <summary>RSA public exponent (0 for other key types).</summary>
    public long RsaExponent { get; init; }

    /// <summary>Hash of the signature algorithm in lower case ("sha256", "sha1", "md5", ...); empty when unknown.</summary>
    public string SignatureHash { get; init; } = string.Empty;

    public bool IsSelfSigned => string.Equals(Subject, Issuer, StringComparison.OrdinalIgnoreCase);
}
