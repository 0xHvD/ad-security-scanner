using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// AD-1005 – published authentication templates with an exportable private key that broad groups can enroll in.
/// </summary>
public sealed class CertificateTemplateConfigurationCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-1005",
        Title: "Exportable Private Keys in Authentication Templates",
        Category: "PKI",
        Description: "Finds published authentication templates whose private key can be exported and that broad groups can enroll in.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var info = await adapter.GetCertificateServicesAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Disable \"Allow private key to be exported\" on authentication templates, limit enrollment to the groups that need the template and unpublish templates that are no longer needed.",
            TechnicalBackground = "A certificate is a long-lived credential. When its private key can be exported, anybody who enrolls, and malware in their session, can take the credential along and use it on another computer until it expires.",
            BestPracticeReference = "https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16"
        };

        if (!info.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The certificate templates could not be read.";
            result.AddFindingDetail(info.Detail ?? "No details available.");
            return result;
        }

        if (info.Authorities.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No enterprise certification authority is registered in Active Directory; AD CS is not in use.";
            return result;
        }

        var findings = new List<string>();
        var exportable = new List<(string Template, IReadOnlyList<TemplateEnrollee> Exporters)>();
        foreach (var template in info.Templates.Where(AdcsAnalysis.IsPublished).OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase))
        {
            var name = AdcsAnalysis.Describe(template);
            var enrollees = AdcsAnalysis.GetEnrollees(template);

            if ((template.PrivateKeyFlags & AdcsAnalysis.ExportableKey) != 0 && AdcsAnalysis.IsAuthenticationCapable(template)
                && enrollees.Any(e => e.Class == PrincipalClass.Broad))
            {
                findings.Add($"{name}: the private key of this authentication certificate can be exported by {AdcsAnalysis.FormatEnrollees(enrollees.Where(e => e.Class == PrincipalClass.Broad))}");
                exportable.Add((template.Name, enrollees.Where(e => e.Class == PrincipalClass.Broad).ToList()));
            }
        }

        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            var publishedCount = info.Templates.Count(AdcsAnalysis.IsPublished);
            result.Summary = publishedCount == 1
                ? "The only published template does not let broad groups export the key of an authentication certificate."
                : $"None of the {publishedCount} published templates lets broad groups export the key of an authentication certificate.";
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 60;
        result.Summary = findings.Count == 1
            ? "1 published authentication template allows the private key to be exported."
            : $"{findings.Count} published authentication templates allow the private key to be exported.";

        // the reviewed wording of the report for the common case: the only finding is one template with an exportable authentication key
        if (findings.Count == 1 && exportable.Count == 1)
        {
            static string Who(TemplateEnrollee e) => e.Sid switch
            {
                "S-1-5-11" => "the group Authenticated Users",
                "S-1-1-0" => "the group Everyone",
                _ => e.Name
            };

            result.TextValues["template"] = exportable[0].Template;
            result.TextValues["exporters"] = string.Join(" and ", exportable[0].Exporters.Select(Who));
        }
        return result;
    }
}
