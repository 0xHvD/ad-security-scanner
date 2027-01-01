using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0611 – LDAPS on the domain controllers: every controller should answer on port 636 with a valid, trusted certificate that
/// matches its name and uses a strong key and signature. The endpoints are probed from the assessing host.
/// </summary>
public sealed class LdapsCertificateHealthCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "opens a TLS connection to every domain controller (LDAPS)";

    private static readonly string[] BrokenHashes = { "md2", "md4", "md5" };
    private static readonly TimeSpan ExpiresSoon = TimeSpan.FromDays(30);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0611",
        Title: "LDAPS Certificates on Domain Controllers",
        Category: "Infrastructure Security",
        Description: "Probes LDAPS (port 636) on every domain controller and checks availability and the certificate: validity, trust, name, key size and signature hash.",
        Severity: CheckSeverity.Medium)
    {
        // Scanner estimate: the risk pack entry for AD-0611 does not carry a CVSS score yet.
        CvssScore = 5.9m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var endpoints = (await adapter.GetTlsEndpointsAsync(cancellationToken)).Where(e => e.Role == "LDAPS").ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Enroll a domain controller (Kerberos Authentication or Domain Controller Authentication) certificate from the enterprise CA on every domain controller with a 3000-bit or stronger key and SHA-256, valid for the controller's DNS name, renew it before it expires and make sure the CA chain is trusted by clients. Then require LDAP signing and channel binding so that clear-text binds disappear.",
            TechnicalBackground = "The probe opens TLS connections to port 636 from the host that runs the assessment and records the certificate the server presents. Trust and name results reflect that host; a result that differs from a client's view usually points at a missing CA certificate on the assessing host. A controller that is not reachable on 636 either has no suitable certificate or the port is filtered.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/active-directory/enable-ldap-over-ssl-3rd-certification-authority"
        };

        if (endpoints.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No LDAPS endpoints were probed.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        var now = DateTimeOffset.UtcNow;
        var anyReachable = endpoints.Any(e => e.Reachable);

        foreach (var endpoint in endpoints.OrderBy(e => e.Host, StringComparer.OrdinalIgnoreCase))
        {
            if (!endpoint.Reachable)
            {
                var line = $"{endpoint.Host}: LDAPS not reachable on port 636 ({endpoint.Error ?? "no answer"})";
                (anyReachable ? failures : warnings).Add(line);
                continue;
            }

            if (endpoint.Certificate is not { } certificate)
            {
                failures.Add($"{endpoint.Host}: {endpoint.Error ?? "no TLS handshake completed on port 636"}");
                continue;
            }

            if (certificate.NotAfter < now)
            {
                failures.Add($"{endpoint.Host}: certificate expired on {certificate.NotAfter:yyyy-MM-dd}");
            }
            else if (certificate.NotAfter - now < ExpiresSoon)
            {
                warnings.Add($"{endpoint.Host}: certificate expires on {certificate.NotAfter:yyyy-MM-dd} ({(int)(certificate.NotAfter - now).TotalDays} days)");
            }

            if (certificate.IsSelfSigned)
            {
                warnings.Add($"{endpoint.Host}: self-signed certificate ({certificate.Subject}); clients cannot validate it against the enterprise CA");
            }
            else if (!endpoint.ChainTrusted)
            {
                warnings.Add($"{endpoint.Host}: certificate chain not trusted by the assessing host{(string.IsNullOrWhiteSpace(endpoint.ChainStatus) ? string.Empty : " (" + endpoint.ChainStatus + ")")}");
            }

            if (!endpoint.HostNameMatches)
            {
                warnings.Add($"{endpoint.Host}: the certificate does not match the host name (names: {(endpoint.DnsNames.Count == 0 ? certificate.Subject : string.Join(", ", endpoint.DnsNames))})");
            }

            if (certificate.KeyAlgorithm == "RSA" && certificate.KeySize is > 0 and < 2048)
            {
                failures.Add($"{endpoint.Host}: RSA key of {certificate.KeySize} bits");
            }
            else if (certificate.KeyAlgorithm == "RSA" && certificate.KeySize is >= 2048 and < 3000)
            {
                warnings.Add($"{endpoint.Host}: RSA key of {certificate.KeySize} bits (at least {3000} bits)");
            }

            if (BrokenHashes.Contains(certificate.SignatureHash))
            {
                failures.Add($"{endpoint.Host}: certificate signed with {certificate.SignatureHash.ToUpperInvariant()}");
            }
            else if (certificate.SignatureHash == "sha1")
            {
                warnings.Add($"{endpoint.Host}: certificate signed with SHA-1");
            }
        }

        return result.Conclude(failures, warnings,
            endpoints.Count == 1
                ? "The only domain controller answers on LDAPS with a valid, trusted certificate that matches the host name."
                : $"All {endpoints.Count} domain controllers answer on LDAPS with a valid, trusted certificate that matches the host name.",
            (f, w) => $"LDAPS availability or certificate failures: {f}; warnings: {w}; domain controllers checked: {endpoints.Count}.");
    }
}
