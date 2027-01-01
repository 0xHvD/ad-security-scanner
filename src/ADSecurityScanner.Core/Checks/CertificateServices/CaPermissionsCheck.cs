using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC7 – CA permissions. ManageCA changes the CA configuration (including the settings behind ESC6) and ManageCertificates
/// approves pending requests and can re-issue denied ones; both belong to the administrators of the PKI and nobody else (ESC7).
/// </summary>
public sealed class CaPermissionsCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "reads the CA permissions of the certification authorities through the remote registry";

    private static readonly HashSet<string> Expected = new(StringComparer.OrdinalIgnoreCase) { "S-1-5-32-544", "S-1-5-18" };

    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC7",
        Title: "CA Management Rights Held by Non-Administrators (ESC7)",
        Category: "PKI",
        Description: "Reads the CA permissions of every enterprise CA and flags ManageCA and ManageCertificates (Issue and Manage Certificates) granted to principals other than the PKI administrators (ESC7).",
        Severity: CheckSeverity.Critical)
    {
        CvssScore = 9.9m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        ExtendedDescription = "The CA permissions are separate from the permissions on the CA object in Active Directory. A principal with ManageCA can change the CA configuration, for example set EDITF_ATTRIBUTESUBJECTALTNAME2, publish templates or add certificate managers; a principal with ManageCertificates can approve pending requests and, together with a template that requires manager approval or a subordinate CA template, obtain certificates that authenticate as any account. Either right on a non-Tier-0 principal is a path to Tier 0 (ESC7).",
        MitigationGuidance = "1. Remove ManageCA and ManageCertificates from every principal except the PKI administrators (Administrators, Domain Admins, Enterprise Admins and dedicated PKI admin groups that are themselves Tier 0).\n2. Prefer role separation with dedicated, Tier 0 PKI administrator and certificate manager groups.\n3. Review issued and pending requests for certificates that carry other subjects.\n4. Monitor changes to the CA configuration (events 4882, 4890, 4896).",
        ValidationSteps = "Open the CA console > Properties > Security, or run certutil -config \"<CA host>\\<CA name>\" -getreg CA\\Security (PowerShell: (Get-CertificationAuthority).Security) and list the principals with Manage CA and Issue and Manage Certificates.",
        TierImpact = "Tier 0",
        MitreAttackTechniques = new[] { "T1649", "T1098" },
        AdditionalReferences = new[] { "https://posts.specterops.io/certified-pre-owned-d95910965cd2" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var all = await adapter.GetCaHostsAsync(cancellationToken);
        var hosts = all.Where(h => h.Permissions.Count > 0).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove ManageCA and ManageCertificates from every principal that is not a Tier 0 PKI administrator.",
            TechnicalBackground = "The CA permissions are the Security value of the CA configuration in the registry of the CA host (the Security tab of the CA properties). Rights 0x1 (ManageCA) and 0x2 (ManageCertificates) are checked for allow entries; Domain Admins, Enterprise Admins, Administrators and SYSTEM are expected holders.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/certification-authority-role-based-administration"
        };

        if (hosts.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The CA permissions could not be read.";
            return result;
        }

        var failures = new List<string>();
        foreach (var host in hosts.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var entry in host.Permissions.Where(e => e.IsAllow && (e.Rights & (CaAccessRights.ManageCa | CaAccessRights.ManageCertificates)) != 0))
            {
                if (Expected.Contains(entry.PrincipalSid) || (AclAnalysis.TryGetDomainRid(entry.PrincipalSid, out var rid) && rid is 512 or 519))
                {
                    continue;
                }

                var rights = new List<string>();
                if ((entry.Rights & CaAccessRights.ManageCa) != 0)
                {
                    rights.Add("ManageCA");
                }

                if ((entry.Rights & CaAccessRights.ManageCertificates) != 0)
                {
                    rights.Add("ManageCertificates");
                }

                var broad = AclAnalysis.Classify(entry.PrincipalSid) == PrincipalClass.Broad ? " (broad group)" : string.Empty;
                failures.Add($"{host.Name}: {entry.Principal}{broad} holds {string.Join(" and ", rights)} (ESC7)");
            }
        }

        return result.Conclude(failures, PkiCheckSupport.NotAssessed(all, hosts).ToList(),
            hosts.Count == 1
                ? "Only PKI administrators hold ManageCA or ManageCertificates on the CA."
                : $"Only PKI administrators hold ManageCA or ManageCertificates on the {hosts.Count} CAs.",
            (f, w) => w > 0
                ? $"Principals that are not administrators and hold CA management rights: {f}; CAs that could not be assessed: {w}."
                : f == 1
                ? "1 principal that is not an administrator holds CA management rights."
                : $"{f} principals that are not administrators hold CA management rights.");
    }
}
