using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC9 – published authentication templates with CT_FLAG_NO_SECURITY_EXTENSION: their certificates do not carry the SID of the account,
/// so domain controllers have to map them by name.
/// </summary>
public sealed class TemplateSecurityExtensionCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC9",
        Title: "Authentication Templates Without the Security Extension (ESC9)",
        Category: PkiCheckSupport.Category,
        Description: "Finds published authentication templates that leave out the SID security extension (CT_FLAG_NO_SECURITY_EXTENSION).",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.1m,
        ExtendedDescription = "The security extension 1.3.6.1.4.1.311.25.2 ties a certificate to the SID of an account. A template with the flag CT_FLAG_NO_SECURITY_EXTENSION leaves it out. Whoever can change the UPN of another account can then request a certificate for that account and log on as somebody else, as long as the domain controllers accept weak mappings (ESC9).",
        MitigationGuidance = "1. Remove the flag from the template: certutil -dstemplate <template> msPKI-Enrollment-Flag -0x00080000.\n2. Issue the certificates of the template again.\n3. Set StrongCertificateBindingEnforcement to 2 on all domain controllers (see PKI-ESC10).",
        ValidationSteps = "certutil -dstemplate <template> msPKI-Enrollment-Flag must not show CT_FLAG_NO_SECURITY_EXTENSION (0x80000).",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the flag CT_FLAG_NO_SECURITY_EXTENSION from the templates, issue their certificates again and enforce strong certificate binding on the domain controllers.",
            TechnicalBackground = "The flag is bit 0x80000 of msPKI-Enrollment-Flag. Only published templates that allow authentication and that somebody outside Tier 0 may enroll in are reported.",
            BestPracticeReference = "https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16"
        };

        var (info, done) = await PkiCheckSupport.LoadAsync(adapter, result, cancellationToken);
        if (done is not null)
        {
            return done;
        }

        var published = info!.Templates.Where(AdcsAnalysis.IsPublished).ToList();
        var warnings = published
            .Where(t => (t.EnrollmentFlags & AdcsAnalysis.NoSecurityExtension) != 0 && AdcsAnalysis.IsAuthenticationCapable(t) && AdcsAnalysis.GetEnrollees(t).Count > 0)
            .OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .Select(t => $"{AdcsAnalysis.Describe(t)}: the security identifier extension is disabled, so domain controllers rely on weak certificate mapping")
            .ToList();

        return result.Conclude(Array.Empty<string>(), warnings,
            $"No published authentication template leaves out the security extension (templates read: {published.Count}).",
            (_, w) => $"Published authentication templates without the security extension: {w}.",
            warningRisk: 60);
    }
}
