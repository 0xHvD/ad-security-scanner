using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0615 — audits DNS zone dynamic update, transfer, and ACL posture.
/// </summary>
public sealed class DnsZoneSecurityCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0615",
        Title: "DNS Zone Security",
        Category: "Infrastructure Security",
        Description: "Detects AD-integrated DNS zones that allow non-secure updates, unrestricted transfers, or broad write ACLs.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var status = await adapter.GetDnsZoneSecurityStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Configure AD-integrated zones for secure dynamic updates, restrict zone transfers to specific servers, and remove broad write permissions from zone ACLs.",
            TechnicalBackground = "DNS manipulation enables traffic redirection, credential interception, and persistence. AD zones must be locked down.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/networking/dns/deploy/dns-deploy-secure-dns"
        };

        if (!status.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The DNS data of the domain was not collected in this run.";
            if (!string.IsNullOrWhiteSpace(status.Detail))
            {
                result.AddFindingDetail(status.Detail);
            }
            return result;
        }

        if (status.Zones.Count == 0)
        {
            return result.NoData("DNS zones");
        }

        var insecureZones = status.Zones
            .Where(z => z.SecureUpdatesOnly == false || z.TransfersRestricted == false || z.HasBroadWriteAcl == true)
            .ToList();

        foreach (var zone in insecureZones.Take(15))
        {
            var issues = new List<string>();
            if (zone.SecureUpdatesOnly == false)
            {
                issues.Add("non-secure updates");
            }

            if (zone.TransfersRestricted == false)
            {
                issues.Add("open zone transfers");
            }

            if (zone.HasBroadWriteAcl == true)
            {
                issues.Add("broad ACLs");
            }

            var issueText = string.Join(", ", issues);
            var detail = $"{zone.ZoneName}: {issueText}";
            if (!string.IsNullOrWhiteSpace(zone.Detail))
            {
                detail += $" ({zone.Detail})";
            }

            result.AddFindingDetail(detail);
        }

        if (insecureZones.Count > 15)
        {
            result.AddFindingDetail($"... {insecureZones.Count - 15} additional zones with issues");
        }

        var unknown = new List<string>();
        if (status.Zones.Any(z => z.SecureUpdatesOnly is null))
        {
            unknown.Add("dynamic updates");
        }

        if (status.Zones.Any(z => z.TransfersRestricted is null))
        {
            unknown.Add("zone transfers");   // configured on each DNS server
        }

        if (status.Zones.Any(z => z.HasBroadWriteAcl is null))
        {
            unknown.Add("permissions");
        }

        if (unknown.Count > 0)
        {
            result.Assessment = CheckAssessment.Partial;
            result.AddFindingDetail($"Not assessed for every zone, because the directory does not show it: {string.Join(", ", unknown)}");
        }

        if (insecureZones.Count == 0 && unknown.Count > 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "No weakness was found in the settings of the DNS zones that the directory shows.";
            return result;
        }

        if (insecureZones.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "DNS zones enforce secure updates, restricted transfers, and least-privilege ACLs.";
            return result;
        }

        result.AffectedCount = insecureZones.Count;
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = 90;
        result.Summary = insecureZones.Count == 1
            ? "1 DNS zone allows non-secure updates or open zone transfers or has weak ACLs."
            : $"{insecureZones.Count} DNS zones allow non-secure updates, open zone transfers or have weak ACLs.";

        return result;
    }
}

