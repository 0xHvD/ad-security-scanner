using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// AD-1003 – key lengths of the CA certificates and of the published templates. BSI TR-02102-1 (2026-01) recommends at least 3000 bits
/// for RSA and DSA and 250 bits for elliptic curves. RSA with 2048 to 2999 bits fails when the certificate is valid beyond 2030 and warns
/// otherwise; the year is the rule of this check, the guideline has no transition period any more.
/// </summary>
public sealed class CertificateKeyLengthCheck : IHealthCheck
{
    public const int MinimumRsa = 3000;
    private const int BrokenRsa = 2048;
    private const int MinimumCurve = 250;
    private static readonly DateTimeOffset LastDay = new(2030, 12, 31, 23, 59, 59, TimeSpan.Zero);

    /// <summary>Key sizes of elliptic curve templates (P-256, P-384, P-521) are not RSA sizes.</summary>
    private static readonly int[] EllipticCurveSizes = { 256, 384, 521 };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1003",
        Title: "Key Lengths Too Short (RSA Below 3000 Bits)",
        Category: PkiCheckSupport.Category,
        Description: "Checks the keys of the CA certificates and the minimum key size of the published templates against BSI TR-02102-1: RSA with at least 3000 bits, above all for certificates that are valid beyond 2030.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.4m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        ExtendedDescription = "Whoever computes the private key of a CA can issue certificates for every account. The BSI recommends at least 3000 bits for RSA and 250 bits for elliptic curves (TR-02102-1). RSA keys below 2048 bits are too weak today. Keys with 2048 to 2999 bits are too short as well; the longer such a certificate stays valid, the less certain its protection is. This check therefore fails them when they are valid beyond 2030.",
        MitigationGuidance = "1. Renew the CA certificates with a new key: RSA with 4096 bits (at least 3072), or P-256 and above.\n2. Raise the minimum key size of the templates to 3072 bits and issue the certificates again.\n3. Start with certificates that are valid beyond 2030 and with the CAs themselves.\n4. Check before the change that devices and smart cards support the longer keys.\n5. Plan the change to quantum-safe signatures: the BSI recommends RSA and ECDSA signatures only until the end of 2035.",
        ValidationSteps = "certutil -dump <file> shows the public key length of a certificate. In certtmpl.msc the tab Cryptography shows the minimum key size of a template.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var certificates = await adapter.GetCaCertificatesAsync(cancellationToken);
        var templates = (await adapter.GetCertificateServicesAsync(cancellationToken)).Templates.Where(AdcsAnalysis.IsPublished).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Renew CA certificates with short keys and raise the minimum key size of the templates to at least 3072 bits (RSA) or P-256. Begin with everything that is valid beyond 2030.",
            TechnicalBackground = "The CA certificates and the templates are read from the Configuration partition. RSA below 2048 bits, DSA and curves below 250 bits fail. RSA with 2048 to 2999 bits fails when the CA certificate, or a certificate that the template issues today, is valid beyond 31 December 2030, and warns otherwise. The CA can shorten the validity that a template asks for; this limit is not read.",
            BestPracticeReference = "https://www.bsi.bund.de/dok/TR-02102"
        };

        if (certificates.Count == 0 && templates.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No CA certificates and no certificate templates are published in Active Directory.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var failures = new List<string>();
        var warnings = new List<string>();
        var exponents = new List<string>();

        void Rsa(string name, int bits, DateTimeOffset? validUntil)
        {
            if (bits < BrokenRsa)
            {
                failures.Add($"{name}: RSA key of {bits} bits");
            }
            else if (bits < MinimumRsa && validUntil > LastDay)
            {
                failures.Add($"{name}: RSA key of {bits} bits, valid until {validUntil:yyyy-MM-dd} and so beyond 2030 (at least {MinimumRsa} bits)");
            }
            else if (bits < MinimumRsa)
            {
                warnings.Add($"{name}: RSA key of {bits} bits (at least {MinimumRsa} bits)");
            }
        }

        foreach (var certificate in certificates.OrderBy(c => c.Subject, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Store))
        {
            var name = $"{certificate.Subject} ({certificate.Store})";
            switch (certificate.KeyAlgorithm)
            {
                case "RSA" when certificate.KeySize > 0:
                    Rsa(name, certificate.KeySize, certificate.NotAfter);
                    break;
                case "DSA":
                    failures.Add($"{name}: DSA key");
                    break;
                case "ECC" when certificate.KeySize is > 0 and < MinimumCurve:
                    failures.Add($"{name}: elliptic curve key of {certificate.KeySize} bits");
                    break;
            }

            if (certificate.KeyAlgorithm == "RSA" && certificate.RsaExponent is > 0 and not 65537)
            {
                exponents.Add($"{name}: RSA public exponent {certificate.RsaExponent} instead of 65537");
            }
        }

        foreach (var template in templates.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (template.MinimalKeySize > 0 && !EllipticCurveSizes.Contains(template.MinimalKeySize))
            {
                Rsa($"Template {AdcsAnalysis.Describe(template)}", template.MinimalKeySize, now + template.ValidityPeriod);
            }
        }

        var unusual = exponents.Distinct().Count();
        return result.Conclude(failures.Distinct().ToList(), warnings.Concat(exponents).Distinct().ToList(),
            $"The CA certificates ({certificates.Count}) and the published templates ({templates.Count}) meet the key lengths of BSI TR-02102-1.",
            (f, w) => unusual == 0 ? $"Keys that are too short: {f + w}." : $"Keys that are too short: {f + w - unusual}; unusual RSA exponents: {unusual}.");
    }
}
