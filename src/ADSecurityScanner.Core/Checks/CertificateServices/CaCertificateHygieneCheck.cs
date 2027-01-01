using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// AD-1004 – CA certificates published in Active Directory that have expired or expire soon. Their keys and signatures are assessed by
/// AD-1003 and AD-1002.
/// </summary>
public sealed class CaCertificateHygieneCheck : IHealthCheck
{
    private static readonly TimeSpan ExpiresSoon = TimeSpan.FromDays(90);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1004",
        Title: "Expired or Expiring CA Certificates",
        Category: "PKI",
        Description: "Checks whether root, intermediate and NTAuth certificates in Active Directory have expired or expire within 90 days.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
        ExtendedDescription = "An expired CA certificate stops issuing and validating, usually unnoticed until services fail: smart card logon, LDAPS, VPN and Wi-Fi with certificates. Expired certificates that stay in Active Directory also hide which CAs the forest still trusts.",
        MitigationGuidance = "1. Renew the CA certificate with a new key at least 90 days before it expires.\n2. Remove expired and unused CA certificates from the Certification Authorities, AIA and NTAuthCertificates containers.\n3. Track the expiry of all CA certificates."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var certificates = await adapter.GetCaCertificatesAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Renew CA certificates in time with a new key and remove expired ones from Active Directory.",
            TechnicalBackground = "The certificates are parsed from the cACertificate attribute of the PKI containers in the Configuration partition. Certificates that have expired or expire within 90 days warn. AD-1003 and AD-1002 assess the keys and the signatures.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview"
        };

        if (certificates.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No CA certificates are published in Active Directory.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var warnings = new List<string>();

        foreach (var certificate in certificates.OrderBy(c => c.Subject, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Store))
        {
            var name = $"{certificate.Subject} ({certificate.Store})";

            if (certificate.NotAfter < now)
            {
                warnings.Add($"{name}: expired on {certificate.NotAfter:yyyy-MM-dd}");
            }
            else if (certificate.NotAfter - now < ExpiresSoon)
            {
                warnings.Add($"{name}: expires on {certificate.NotAfter:yyyy-MM-dd} ({(int)(certificate.NotAfter - now).TotalDays} days)");
            }
        }

        return result.Conclude(Array.Empty<string>(), warnings.Distinct().ToList(),
            certificates.Count == 1
                ? "The only published CA certificate is valid for more than 90 days."
                : $"The {certificates.Count} published CA certificates are valid for more than 90 days.",
            (_, w) => $"CA certificates that have expired or expire within 90 days: {w}.");
    }
}
