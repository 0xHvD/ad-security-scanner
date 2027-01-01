using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC15 (EKUwu, CVE-2024-49019) – schema version 1 templates that let the requester supply the subject. On an unpatched CA the
/// requester can add application policies (for example client authentication) to the request even though the template does not allow it.
/// The patch level of the CA is not visible to the assessment.
/// </summary>
public sealed class VersionOneTemplateCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC15",
        Title: "Schema Version 1 Templates With Requester-Supplied Subject (ESC15)",
        Category: PkiCheckSupport.Category,
        Description: "Finds published version 1 templates that allow a requester-supplied subject and are open to low-privileged enrollees (EKUwu, CVE-2024-49019).",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.1m,
        ExtendedDescription = "Schema version 1 templates ignore the application policy of a request. Before the fix for CVE-2024-49019 (EKUwu), a requester could add the application policies Client Authentication or Certificate Request Agent to a request for a version 1 template that allows a requester-supplied subject and obtain a certificate that authenticates as any account (ESC15).",
        MitigationGuidance = "Install the November 2024 or later updates on all CAs, replace version 1 templates by version 2 or later, turn off Supply in the request and unpublish version 1 templates that are not needed.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Install the November 2024 (or later) updates on all certification authorities, replace version 1 templates by version 2 or later templates, disable \"Supply in the request\" and unpublish version 1 templates that are not needed (the built-in WebServer template is the usual candidate).",
            TechnicalBackground = "Version 1 templates ignore the application policy of the request. Before the fix for CVE-2024-49019, a requester could submit a request for a version 1 template with an arbitrary application policy, for example Client Authentication or Certificate Request Agent, and receive a certificate that authenticates as any account whose name was supplied in the request (ESC15). The CA patch level cannot be read by the assessment, so the finding marks the exposure and the patch must be verified.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts"
        };

        var (info, done) = await PkiCheckSupport.LoadAsync(adapter, result, cancellationToken);
        if (done is not null)
        {
            return done;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var template in info!.Templates.Where(t => AdcsAnalysis.IsPublished(t) && t.SchemaVersion == 1).OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (!AdcsAnalysis.SuppliesSubject(template) || AdcsAnalysis.HasIssuanceControl(template))
            {
                continue;
            }

            var enrollees = AdcsAnalysis.GetEnrollees(template);
            if (enrollees.Count == 0)
            {
                continue;
            }

            var line = $"{AdcsAnalysis.Describe(template)}: version 1 template with requester-supplied subject; enrollment by {AdcsAnalysis.FormatEnrollees(enrollees)}";
            (enrollees.Any(e => e.Class == PrincipalClass.Broad) ? failures : warnings).Add(line);
        }

        return result.Conclude(failures, warnings,
            "No published version 1 template combines a requester-supplied subject with open enrollment.",
            (f, w) => $"Published version 1 templates that are open to broad groups and allow a requester-supplied subject: {f}; templates open to delegated groups: {w}. Verify that the CAs have the CVE-2024-49019 fix.");
    }
}
