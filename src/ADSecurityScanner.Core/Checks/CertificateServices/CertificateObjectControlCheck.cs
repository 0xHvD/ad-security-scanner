using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC4, PKI-ESC5 – principals outside Tier 0 that control certificate templates (ESC4) or the CA objects and the containers of the
/// PKI (ESC5). One check per technique.
/// </summary>
public sealed class CertificateObjectControlCheck : IHealthCheck
{
    private static readonly CheckDefinition Esc4 = new(
        Id: "PKI-ESC4",
        Title: "Certificate Templates Can Be Modified Outside Tier 0 (ESC4)",
        Category: "PKI",
        Description: "Detects principals outside Tier 0 that own certificate templates or can write to them.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "Whoever can write to a certificate template can change its settings: allow the requester to name the subject, add client authentication and give themselves the right to enroll. The template then issues certificates for any account (ESC4). The settings can be put back afterwards, so the change is easy to miss.",
        MitigationGuidance = "1. Remove Write, WriteDacl, WriteOwner and Full Control on the templates from every principal outside Tier 0.\n2. Set the owner of the templates to Enterprise Admins.\n3. Manage templates only with Tier 0 accounts.\n4. Watch for changes to templates (events 4899 and 4900 on the CA, 5136 on the domain controllers).",
        ValidationSteps = "Open the template in certtmpl.msc, tab Security > Advanced: only Tier 0 groups may hold write rights and ownership."
    };

    private static readonly CheckDefinition Esc5 = new(
        Id: "PKI-ESC5",
        Title: "PKI Objects in Active Directory Can Be Modified Outside Tier 0 (ESC5)",
        Category: "PKI",
        Description: "Detects principals outside Tier 0 that control the enterprise CA objects or the Public Key Services containers.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "The enterprise CA objects, the container Public Key Services and the object NTAuthCertificates decide which CAs and templates the forest trusts. Whoever controls them can publish an unsafe template or add a CA certificate of their own to NTAuthCertificates and then log on as any account (ESC5).",
        MitigationGuidance = "1. Remove write rights on the containers below CN=Public Key Services,CN=Services,CN=Configuration from every principal outside Tier 0.\n2. Set the owner of the objects to Enterprise Admins.\n3. Check inherited rights on CN=Services and CN=Configuration as well.\n4. Treat the computer objects and the local administrators of the CA servers as Tier 0.",
        ValidationSteps = "Open ADSI Edit on the Configuration partition and check Security > Advanced on CN=Public Key Services and the objects below it. Only Tier 0 groups and Cert Publishers may hold write rights."
    };

    private readonly bool _templates;

    public CertificateObjectControlCheck(int technique)
    {
        _templates = technique == 4;
        Definition = (technique switch
        {
            4 => Esc4,
            5 => Esc5,
            _ => throw new ArgumentOutOfRangeException(nameof(technique))
        }) with
        {
            CvssScore = 9.9m,
            CvssVector = "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            TierImpact = "Tier 0",
            MitreAttackTechniques = new[] { "T1649", "T1222.001" },
            AdditionalReferences = new[] { "https://posts.specterops.io/certified-pre-owned-d95910965cd2" }
        };
    }

    public CheckDefinition Definition { get; }

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var info = await adapter.GetCertificateServicesAsync(cancellationToken);
        var known = AclAnalysis.KnownDomains(await adapter.GetDomainInfoAsync(cancellationToken));
        var result = new CheckResult(Definition)
        {
            Remediation = _templates
                ? "Allow only Enterprise Admins (or a small Tier 0 PKI administration group) to write to certificate templates. Remove write, WriteDacl and WriteOwner rights and ownership from every other principal."
                : "Allow only Enterprise Admins (or a small Tier 0 PKI administration group) to write to the enterprise CA objects and the Public Key Services containers. Remove write, WriteDacl and WriteOwner rights and ownership from every other principal.",
            TechnicalBackground = "Whoever can modify a certificate template can turn it into an authentication template with a requester-supplied subject and issue a certificate for any account (ESC4). Control over the CA objects or the PKI containers allows publishing rogue templates or trusting a rogue CA through NTAuthCertificates (ESC5). The result is the same as a Domain Admin compromise.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts"
        };

        if (!info.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The certificate services objects could not be read.";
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

        // Control that an object inherits is reported where it comes from: on the container that carries the entry. It is reported on the
        // inheriting object only when no collected ancestor carries it (the parent could not be read), so that it is never hidden.
        var collected = new List<(DirectoryObjectAcl Acl, string Label, bool Published)>();
        foreach (var template in info.Templates.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (template.Acl is not null)
            {
                collected.Add((template.Acl, $"Template {AdcsAnalysis.Describe(template)}", AdcsAnalysis.IsPublished(template)));
            }
        }

        foreach (var authority in info.Authorities)
        {
            if (authority.Acl is not null)
            {
                collected.Add((authority.Acl, $"CA object {authority.Name}", true));
            }
        }

        foreach (var container in info.ContainerAcls)
        {
            collected.Add((container, $"PKI object {CheckHelpers.SplitDn(container.DistinguishedName).FirstOrDefault()}", true));
        }

        var analysed = collected
            .Select(c => AclAnalysis.FindExcessiveControl(c.Acl, includeChildManagement: false, knownDomains: known).ToList())
            .ToList();
        var explicitControl = analysed
            .Select(findings => findings.Where(f => !f.Inherited).Select(f => f.Principal).ToHashSet(StringComparer.OrdinalIgnoreCase))
            .ToList();
        bool CarriedByCollectedAncestor(int index, string principal) =>
            Enumerable.Range(0, collected.Count).Any(other => other != index
                                                              && collected[index].Acl.DistinguishedName.EndsWith("," + collected[other].Acl.DistinguishedName, StringComparison.OrdinalIgnoreCase)
                                                              && explicitControl[other].Contains(principal));

        var inheritedControl = new Dictionary<string, (AclFinding Finding, bool Critical, bool Carried, int Objects)>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < collected.Count; index++)
        {
            var (acl, label, published) = collected[index];
            if (acl.Kind == DirectoryAclKind.CertificateTemplate != _templates)
            {
                continue;   // the other technique reports it; it stays collected, because it can explain inherited control
            }

            foreach (var finding in analysed[index])
            {
                // a modifiable template that no CA publishes cannot be used for enrollment yet
                var critical = finding.Class == PrincipalClass.Broad && published;
                var broad = finding.Class == PrincipalClass.Broad ? " (broad group)" : string.Empty;
                if (finding.Inherited)
                {
                    // PKI-ESC5 reports the container; a template that inherits from it can be modified all the same, so PKI-ESC4 must not pass
                    var carried = CarriedByCollectedAncestor(index, finding.Principal);
                    if (!carried || _templates)
                    {
                        var key = $"{finding.Principal}|{finding.Reason}|{critical}|{carried}";
                        inheritedControl[key] = inheritedControl.TryGetValue(key, out var seen) ? seen with { Objects = seen.Objects + 1 } : (finding, critical, carried, 1);
                    }

                    continue;
                }

                var line = $"{label}: {finding.Principal}{broad} {finding.Reason}";
                (critical ? failures : warnings).Add(published ? line : $"{line} (template is not published)");
            }
        }

        foreach (var (finding, critical, carried, objects) in inheritedControl.Values)
        {
            var broad = finding.Class == PrincipalClass.Broad ? " (broad group)" : string.Empty;
            if (carried)
            {
                (critical ? failures : warnings).Add($"Certificate templates ({objects}): {finding.Principal}{broad} {finding.Reason} [inherited from a container, see PKI-ESC5]");
                continue;
            }

            (critical ? failures : warnings).Add(objects == 1
                ? $"1 PKI object: {finding.Principal}{broad} {finding.Reason} [inherited from a parent object that was not read]"
                : $"{objects} PKI objects: {finding.Principal}{broad} {finding.Reason} [inherited from a parent object that was not read]");
        }

        var findings = failures.Concat(warnings).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = _templates
                ? $"Only Tier 0 principals can modify the certificate templates ({info.Templates.Count})."
                : $"Only Tier 0 principals can modify the PKI containers and the CA objects ({info.Authorities.Count}).";
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 99) : 70;
        result.Summary = failures.Count > 0
            ? $"{findings.Count} entries give broad groups control over PKI objects."
            : $"{findings.Count} entries give delegated principals control over PKI objects; verify that they belong to Tier 0.";
        return result;
    }
}
