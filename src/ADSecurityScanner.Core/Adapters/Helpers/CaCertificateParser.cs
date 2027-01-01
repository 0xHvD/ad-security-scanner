using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Reads the properties of a CA certificate that matter for its strength: key algorithm and size, RSA exponent, signature hash
/// and validity. Works on every platform; certificates that cannot be parsed are skipped by the caller.
/// </summary>
internal static class CaCertificateParser
{
    /// <summary>Signature algorithm OIDs mapped to the hash they use.</summary>
    private static readonly Dictionary<string, string> HashByOid = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.2"] = "md2",
        ["1.2.840.113549.1.1.3"] = "md4",
        ["1.2.840.113549.1.1.4"] = "md5",
        ["1.2.840.113549.1.1.5"] = "sha1",
        ["1.3.14.3.2.29"] = "sha1",
        ["1.2.840.113549.1.1.11"] = "sha256",
        ["1.2.840.113549.1.1.12"] = "sha384",
        ["1.2.840.113549.1.1.13"] = "sha512",
        ["1.2.840.10040.4.3"] = "sha1",      // DSA with SHA-1
        ["1.2.840.10045.4.1"] = "sha1",      // ECDSA with SHA-1
        ["1.2.840.10045.4.3.2"] = "sha256",
        ["1.2.840.10045.4.3.3"] = "sha384",
        ["1.2.840.10045.4.3.4"] = "sha512"
    };

    public static CaCertificateInfo Parse(byte[] raw, string store)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(raw);

        var algorithm = certificate.PublicKey.Oid.Value switch
        {
            "1.2.840.113549.1.1.1" => "RSA",
            "1.2.840.10045.2.1" => "ECC",
            "1.2.840.10040.4.1" => "DSA",
            var oid => oid ?? "unknown"
        };

        var keySize = 0;
        long exponent = 0;
        if (algorithm == "RSA")
        {
            using var rsa = certificate.GetRSAPublicKey();
            if (rsa is not null)
            {
                keySize = rsa.KeySize;
                var parameters = rsa.ExportParameters(false);
                exponent = parameters.Exponent is { Length: > 0 and <= 8 } bytes ? ToLong(bytes) : 0;
            }
        }
        else if (algorithm == "ECC")
        {
            using var ecdsa = certificate.GetECDsaPublicKey();
            keySize = ecdsa?.KeySize ?? 0;
        }
        else if (algorithm == "DSA")
        {
            using var dsa = certificate.GetDSAPublicKey();
            keySize = dsa?.KeySize ?? 0;
        }

        return new CaCertificateInfo
        {
            Store = store,
            Subject = certificate.Subject,
            Issuer = certificate.Issuer,
            Thumbprint = certificate.Thumbprint,
            NotBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero),
            NotAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero),
            KeyAlgorithm = algorithm,
            KeySize = keySize,
            RsaExponent = exponent,
            SignatureHash = HashByOid.TryGetValue(certificate.SignatureAlgorithm.Value ?? string.Empty, out var hash) ? hash : string.Empty
        };
    }

    /// <summary>
    /// The hash a CA signs new certificates with, from the CSP key of its configuration. A key storage provider (provider type 0) uses
    /// CNGHashAlgorithm; an older provider uses HashAlgorithm (ALG_ID). After a migration both exist and the unused one is outdated.
    /// </summary>
    public static string IssuingHash(uint? providerType, string? cngHashAlgorithm, uint? hashAlgorithm) =>
        providerType is null or 0
            ? (cngHashAlgorithm ?? string.Empty).Trim().Replace("-", string.Empty).ToLowerInvariant()
            : hashAlgorithm switch
            {
                0x8001 => "md2",
                0x8002 => "md4",
                0x8003 => "md5",
                0x8004 => "sha1",
                0x800C => "sha256",
                0x800D => "sha384",
                0x800E => "sha512",
                _ => string.Empty
            };

    /// <summary>pKIExpirationPeriod: a negative number of 100 ns intervals, little endian; <c>null</c> when the value has another form.</summary>
    public static TimeSpan? ValidityPeriod(byte[]? value) =>
        value is { Length: 8 } && System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(value) is < 0 and > long.MinValue and var ticks
            ? TimeSpan.FromTicks(-ticks)
            : null;

    private static long ToLong(byte[] bigEndian)
    {
        long value = 0;
        foreach (var b in bigEndian)
        {
            value = (value << 8) | b;
        }

        return value;
    }
}
