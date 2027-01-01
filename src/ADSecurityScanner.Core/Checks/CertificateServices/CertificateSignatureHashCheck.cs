using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// AD-1002 – outdated hash functions in signatures: the CA certificates in Active Directory and the hash the CAs sign new certificates
/// with. BSI TR-02102-1 (2026-01), chapter 4: SHA-1 must not be used as a secure hash function any more.
/// </summary>
public sealed class CertificateSignatureHashCheck : IHealthCheck
{
    private static readonly string[] BrokenHashes = { "md2", "md4", "md5" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1002",
        Title: "Outdated Signature Algorithms in the PKI (SHA-1, MD5)",
        Category: PkiCheckSupport.Category,
        Description: "Finds CA certificates with an MD2, MD4, MD5 or SHA-1 signature and CAs that sign new certificates with one of these hashes.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.4m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        ExtendedDescription = "The signature of a CA protects its certificates against forgery. For MD5 and SHA-1, two different certificates with the same hash can be created, so that a signature for the one is also valid for the other. The BSI says that SHA-1 should never be used as a secure hash function; it recommends SHA-256, SHA-384 and SHA-512 or SHA-3 (TR-02102-1, chapter 4).",
        MitigationGuidance = "1. Switch the CA to SHA-256 or better: certutil -setreg CA\\csp\\CNGHashAlgorithm SHA256, then restart the Certificate Services service. A CA with an older CSP has to move to a key storage provider first.\n2. Renew the certificate of the subordinate CA, so that it gets a SHA-256 signature.\n3. Issue certificates with a SHA-1 signature again and revoke the old ones.\n4. Replace a root certificate with SHA-1 at the next planned renewal.",
        ValidationSteps = "certutil -getreg CA\\csp\\CNGHashAlgorithm on the CA shows SHA256 or better. certutil -dump <file> shows the signature algorithm of a certificate.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var certificates = await adapter.GetCaCertificatesAsync(cancellationToken);
        // no active probe of its own: in passive mode the adapter returns no CA hosts and only the certificates are assessed
        var all = await adapter.GetCaHostsAsync(cancellationToken);
        var hosts = all.Where(h => h.SignatureHash.Length > 0).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Sign with SHA-256 or better: change the hash algorithm of the CAs and renew the CA certificates that carry an outdated signature.",
            TechnicalBackground = "The CA certificates are read from the PKI containers in the Configuration partition, the hash for new certificates from the CSP key of the CA configuration on the CA host. SHA-1 on a self-signed root only warns, because trust in a root comes from its place in the store and not from its signature.",
            BestPracticeReference = "https://www.bsi.bund.de/dok/TR-02102"
        };

        if (certificates.Count == 0 && hosts.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No CA certificates are published in Active Directory.";
            return result;
        }

        var failures = new List<string>();
        var warnings = PkiCheckSupport.NotAssessed(all, hosts).ToList();
        foreach (var host in hosts.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (host.SignatureHash == "sha1" || BrokenHashes.Contains(host.SignatureHash))
            {
                failures.Add($"{host.Name} on {host.Host}: signs new certificates with {Name(host.SignatureHash)}");
            }
        }

        foreach (var certificate in certificates.OrderBy(c => c.Subject, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Store))
        {
            var name = $"{certificate.Subject} ({certificate.Store})";
            if (BrokenHashes.Contains(certificate.SignatureHash) || (certificate.SignatureHash == "sha1" && !certificate.IsSelfSigned))
            {
                failures.Add($"{name}: signed with {Name(certificate.SignatureHash)}");
            }
            else if (certificate.SignatureHash == "sha1")
            {
                warnings.Add($"{name}: signed with SHA-1 (root)");
            }
            else if (certificate.SignatureHash.Length == 0)
            {
                warnings.Add($"{name}: the hash of the signature could not be determined");
            }
        }

        return result.Conclude(failures.Distinct().ToList(), warnings.Distinct().ToList(),
            hosts.Count > 0
                ? $"The CA certificates ({certificates.Count}) and the CAs ({hosts.Count}) use current signature algorithms."
                : $"The CA certificates ({certificates.Count}) use current signature algorithms. The hash the CAs sign new certificates with was not read.",
            (f, w) => $"Outdated signature algorithms: {f}; root certificates with SHA-1, signatures that could not be determined or CAs that were not read: {w}.");
    }

    private static string Name(string hash) => hash == "sha1" ? "SHA-1" : hash.ToUpperInvariant();
}
