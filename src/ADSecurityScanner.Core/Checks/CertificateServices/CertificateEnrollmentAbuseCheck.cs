using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC1, PKI-ESC2, PKI-ESC3 – published certificate templates that let low-privileged principals obtain a certificate for somebody
/// else: requester-supplied subject on an authentication template (ESC1), templates valid for any purpose (ESC2) and enrollment agent
/// templates (ESC3), each without manager approval or authorized signatures. One check per technique.
/// </summary>
public sealed class CertificateEnrollmentAbuseCheck : IHealthCheck
{
    private static readonly CheckDefinition Esc1 = new(
        Id: "PKI-ESC1",
        Title: "Requester-Supplied Subject on Authentication Templates (ESC1)",
        Category: "PKI",
        Description: "Finds published templates that allow authentication and let the requester name the subject, without issuance control, for principals outside Tier 0.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "The template lets the requester write the subject or the subject alternative name into the request, and the certificate is valid for client authentication. Whoever may enroll can therefore request a certificate in the name of a domain administrator and log on with it, without knowing a password (ESC1).",
        MitigationGuidance = "1. Set the subject name of the template to \"Build from this Active Directory information\".\n2. Where the requester has to supply the name, require the approval of a CA certificate manager.\n3. Limit Enroll and Autoenroll to the group that needs the template and unpublish it when nobody uses it.\n4. Review issued certificates whose subject differs from the requester.",
        ValidationSteps = "Open the template in certtmpl.msc and check the tabs Subject Name, Extensions (application policies), Issuance Requirements and Security."
    };

    private static readonly CheckDefinition Esc2 = new(
        Id: "PKI-ESC2",
        Title: "Templates Valid for Any Purpose (ESC2)",
        Category: "PKI",
        Description: "Finds published templates without a restriction of the key usage (Any Purpose or no EKU), without issuance control, for principals outside Tier 0.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "The template has the usage Any Purpose or no extended key usage at all. The certificate can then be used for everything: to log on, to sign code, or as an enrollment agent certificate that requests certificates for other users (ESC2).",
        MitigationGuidance = "1. Enter only the application policies that the certificate needs and remove Any Purpose.\n2. Limit Enroll and Autoenroll to the group that needs the template.\n3. Require the approval of a CA certificate manager for certificates of a subordinate CA.\n4. Unpublish the template when nobody uses it.",
        ValidationSteps = "Open the template in certtmpl.msc, tab Extensions: the application policies must be neither empty nor Any Purpose."
    };

    private static readonly CheckDefinition Esc3 = new(
        Id: "PKI-ESC3",
        Title: "Enrollment Agent Templates Open for Enrollment (ESC3)",
        Category: "PKI",
        Description: "Finds published templates that issue enrollment agent certificates or accept requests signed by an enrollment agent, for principals outside Tier 0.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "An enrollment agent certificate (Certificate Request Agent) allows requesting certificates on behalf of other users. Whoever obtains one and finds a template that accepts requests signed by an agent can request a certificate for a domain administrator (ESC3).",
        MitigationGuidance = "1. Allow enrollment for enrollment agent templates only to a small Tier 0 group.\n2. Restrict the enrollment agents on the CA (tab Enrollment Agents): which agent, which template, which users.\n3. Require the approval of a CA certificate manager for enrollment agent certificates.\n4. Unpublish the templates when smart cards are not issued on behalf of others.",
        ValidationSteps = "Open the CA console > Properties > Enrollment Agents and check that the agents are restricted. In certtmpl.msc check who may enroll for templates with the application policy Certificate Request Agent."
    };

    private readonly int _technique;

    public CertificateEnrollmentAbuseCheck(int technique)
    {
        _technique = technique;
        Definition = (technique switch
        {
            1 => Esc1,
            2 => Esc2,
            3 => Esc3,
            _ => throw new ArgumentOutOfRangeException(nameof(technique))
        }) with
        {
            CvssScore = 9.9m,
            CvssVector = "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            TierImpact = "Tier 0",
            MitreAttackTechniques = new[] { "T1649" },
            AdditionalReferences = new[] { "https://posts.specterops.io/certified-pre-owned-d95910965cd2" }
        };
    }

    public CheckDefinition Definition { get; }

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var info = await adapter.GetCertificateServicesAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = _technique switch
            {
                1 => "Build the subject from Active Directory instead of \"Supply in the request\", or require the approval of a CA certificate manager. Remove Enroll and Autoenroll from broad groups and unpublish templates that are not used.",
                2 => "Restrict the templates to the application policies they need and remove Any Purpose. Limit enrollment to the group that needs the template and unpublish templates that are not used.",
                _ => "Limit enrollment agent templates to a small Tier 0 group, restrict the enrollment agents on the CA and unpublish templates that are not used."
            },
            TechnicalBackground = "Only published templates without issuance control (manager approval or authorized signatures) are reported. Broad groups fail; delegated groups outside Tier 0 warn, because only you can say whether they belong to Tier 0.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts"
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

        var failures = new List<string>();
        var warnings = new List<string>();

        // enrollment agent templates that somebody may enroll in: the other half of the second ESC3 variant
        var agentsAvailable = info.Templates.Any(t => AdcsAnalysis.IsPublished(t) && AdcsAnalysis.IsEnrollmentAgent(t) && AdcsAnalysis.GetEnrollees(t).Count > 0);

        foreach (var template in info.Templates.Where(AdcsAnalysis.IsPublished).OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (AdcsAnalysis.HasIssuanceControl(template))
            {
                continue;
            }

            var signedByAgent = agentsAvailable && AdcsAnalysis.IsAuthenticationCapable(template) && AdcsAnalysis.RequiresEnrollmentAgentSignature(template);
            var weakness = _technique switch
            {
                3 when signedByAgent => "ESC3: the template accepts requests signed with an enrollment agent certificate, so a holder of one can request authentication certificates for other identities",
                3 when AdcsAnalysis.IsEnrollmentAgent(template) => "ESC3: the template issues enrollment agent certificates",
                1 when !signedByAgent && AdcsAnalysis.IsAuthenticationCapable(template) && AdcsAnalysis.SuppliesSubject(template) => "ESC1: the requester supplies the subject and the certificate allows authentication",
                2 when !signedByAgent && AdcsAnalysis.HasNoUsageRestriction(template) => "ESC2: the certificate is valid for any purpose",
                _ => null
            };

            if (weakness is null)
            {
                continue;
            }

            var enrollees = AdcsAnalysis.GetEnrollees(template);
            if (enrollees.Count == 0)
            {
                continue;
            }

            var line = $"{AdcsAnalysis.Describe(template)}: {weakness}; enrollment by {AdcsAnalysis.FormatEnrollees(enrollees)}";
            (enrollees.Any(e => e.Class == PrincipalClass.Broad) ? failures : warnings).Add(line);
        }

        var findings = failures.Concat(warnings).ToList();
        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            var publishedCount = info.Templates.Count(AdcsAnalysis.IsPublished);
            result.Summary = publishedCount == 1
                ? $"The only published template is not open to ESC{_technique}."
                : $"None of the {publishedCount} published templates is open to ESC{_technique}.";
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 99) : 65;
        result.Summary = (failures.Count, warnings.Count) switch
        {
            (0, 1) => "1 published template allows delegated groups to request certificates for other identities; verify that these groups belong to Tier 0.",
            (0, var w) => $"{w} published templates allow delegated groups to request certificates for other identities; verify that these groups belong to Tier 0.",
            (var f, var w) => $"Published templates that allow requesting certificates for other identities: {f} open to broad groups, {w} open to delegated groups."
        };
        return result;
    }
}
