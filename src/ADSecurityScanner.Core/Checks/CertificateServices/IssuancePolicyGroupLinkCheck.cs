using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC13 – issuance policies linked to a group. A certificate that carries such a policy adds the holder to the linked group at
/// logon. A published authentication template with the policy, open to low-privileged enrollees and without approval, hands out the
/// group membership (ESC13).
/// </summary>
public sealed class IssuancePolicyGroupLinkCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC13",
        Title: "Issuance Policy Linked to a Group Is Open for Enrollment (ESC13)",
        Category: PkiCheckSupport.Category,
        Description: "Finds published authentication templates whose issuance policy is linked to a group (msDS-OIDToGroupLink) and that low-privileged principals may enroll in.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.1m,
        ExtendedDescription = "An issuance policy OID can be linked to a universal group (msDS-OIDToGroupLink). A certificate that carries the policy adds the group to the token of the holder at logon. If a published authentication template adds such a policy and low-privileged principals may enroll, they obtain the rights of the group without being members (ESC13). Links to privileged groups are the most critical.",
        MitigationGuidance = "Remove group links from policies that are not intended to grant membership, never link a policy to a privileged group, limit enrollment in templates with linked policies, require manager approval for them and monitor certificate requests for these templates.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the group link (msDS-OIDToGroupLink) from issuance policies that are not meant to grant membership, never link a policy to a privileged group, restrict enrollment in templates with linked policies to the intended principals and require manager approval or authorized signatures for them.",
            TechnicalBackground = "When a certificate with an issuance policy OID that is linked to a universal group is used for Kerberos or Schannel authentication, the domain controller adds that group to the access token. A template that adds such a policy, allows authentication and is open for enrollment therefore lets any enrollee obtain the group's rights without being a member (ESC13).",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts"
        };

        var (info, done) = await PkiCheckSupport.LoadAsync(adapter, result, cancellationToken);
        if (done is not null)
        {
            return done;
        }

        var linked = info!.IssuancePolicies
            .Where(p => !string.IsNullOrWhiteSpace(p.LinkedGroupDn) && !string.IsNullOrWhiteSpace(p.Oid))
            .GroupBy(p => p.Oid, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);   // an OID is unique in a forest, but a copy in the container must not abort the check

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var template in info.Templates.Where(AdcsAnalysis.IsPublished).OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase))
        {
            var policy = template.IssuancePolicies.Select(oid => linked.GetValueOrDefault(oid)).FirstOrDefault(p => p is not null);
            if (policy is null || !AdcsAnalysis.IsAuthenticationCapable(template) || AdcsAnalysis.HasIssuanceControl(template))
            {
                continue;
            }

            var enrollees = AdcsAnalysis.GetEnrollees(template);
            if (enrollees.Count == 0)
            {
                continue;
            }

            var privileged = PkiCheckSupport.IsPrivilegedGroup(policy.LinkedGroupName);
            var line = $"{AdcsAnalysis.Describe(template)}: policy '{policy.DisplayName}' ({policy.Oid}) is linked to {(privileged ? "the privileged group " : "the group ")}{policy.LinkedGroupName}; enrollment by {AdcsAnalysis.FormatEnrollees(enrollees)}";
            (privileged || enrollees.Any(e => e.Class == PrincipalClass.Broad) ? failures : warnings).Add(line);
        }

        var withLink = linked.Count;
        return result.Conclude(failures, warnings,
            withLink == 0
                ? "No issuance policy is linked to a group."
                : withLink == 1
                    ? "1 issuance policy is linked to a group, but no published authentication template with such a policy is open for enrollment."
                    : $"{withLink} issuance policies are linked to a group, but no published authentication template with such a policy is open for enrollment.",
            (f, w) => $"Published templates that hand out a privileged or broadly enrollable group link: {f}; templates open to delegated groups: {w}.");
    }
}
