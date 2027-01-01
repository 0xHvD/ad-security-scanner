using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0622 – AD-integrated DNS zones are directory objects, so changes to their records are directory changes. They are only
/// logged when Directory Service Changes is audited and the zones carry a SACL; without both, a record added for a relay or
/// takeover leaves no trace.
/// </summary>
public sealed class DnsChangeAuditingCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0622",
        Title: "AD-Integrated DNS Zones Without Change Auditing",
        Category: "Logging",
        Description: "Checks that Directory Service Changes is audited on the domain controllers and that the AD-integrated DNS zones have a SACL that logs record changes.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var zones = (await adapter.GetDirectoryAclsAsync(cancellationToken)).Where(a => a.Kind == DirectoryAclKind.DnsZone).ToList();

        var result = new CheckResult(Definition)
        {
            Remediation = "Enable Directory Service Changes (success) on the domain controllers and add a SACL to each AD-integrated DNS zone that logs successful writes, creation and deletion of child objects by Everyone, inherited to descendants. Alert on events 5136, 5137 and 5141 for dnsNode objects that were not created by the DHCP or DNS service accounts.",
            TechnicalBackground = "DNS records in an AD-integrated zone are dnsNode objects. Their creation, change and deletion produces events 5137, 5136 and 5141 only when the zone has a matching SACL entry and the Directory Service Changes subcategory is audited. The SACL is read with the security privilege.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations"
        };

        if (zones.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The DNS data of the domain was not collected in this run.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        if (policy.HasData && !AuditPolicy.DirectoryChangesAudited(policy))
        {
            failures.Add("Directory Service Changes is not audited for success on the domain controllers: DNS record changes are not logged");
        }

        var readable = zones.Where(z => z.AuditCollected).ToList();
        foreach (var zone in readable.Where(z => !AuditPolicy.LogsChanges(z)))
        {
            failures.Add($"DNS zone {ZoneName(zone.DistinguishedName)} has {(zone.AuditEntries.Count == 0 ? "no auditing entry" : "no auditing entry that logs changes by everyone")}: record changes are not logged");
        }

        if (readable.Count == 0 && !policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Neither the audit policy nor the SACLs of the DNS zones could be read.";
            return result;
        }

        if (readable.Count == 0)
        {
            warnings.Add("The SACLs of the DNS zones could not be read (the security privilege is required): only the audit policy was assessed");
        }

        return result.Conclude(failures, warnings,
            readable.Count == 1
                ? "DNS record changes are logged for the only AD-integrated zone."
                : $"DNS record changes are logged for the {readable.Count} AD-integrated zones.",
            (f, w) => f switch
            {
                0 => "The SACLs of the DNS zones could not be checked.",
                1 => "DNS record changes are not logged (1 gap).",
                _ => $"DNS record changes are not logged ({f} gaps)."
            });
    }

    private static string ZoneName(string distinguishedName)
    {
        var first = CheckHelpers.ShortDn(distinguishedName);
        return first.StartsWith("DC=", StringComparison.OrdinalIgnoreCase) ? first[3..] : first;
    }
}
