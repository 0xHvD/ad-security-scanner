using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0616 – the names WPAD and ISATAP in the domain zone. If no record exists, any authenticated user can register the name
/// through dynamic update and become the proxy auto-configuration or IPv6 transition server of the clients; a record that points to a
/// host that is not meant as a proxy has the same effect.
/// </summary>
public sealed class WpadIsatapDnsCheck : IHealthCheck
{
    private static readonly string[] Names = { "wpad", "isatap" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0616",
        Title: "WPAD and ISATAP Names Not Reserved in DNS",
        Category: "Infrastructure Security",
        Description: "Looks for wpad and isatap records in the domain's DNS zone: names without a record can be claimed by any user, records to real hosts are a hijack target.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        MitreAttackTechniques = new[] { "T1557" },
        ExtendedDescription = "Clients look up wpad.<domain> to find a proxy configuration and isatap.<domain> for IPv6 tunnelling. If the name does not exist, an authenticated user can create it through dynamic DNS update and point it to a machine under their control, which allows them to intercept and relay the authentication of every client that asks (WPAD attacks). The DNS global query block list protects only against names that do not live in the zone.",
        MitigationGuidance = "Create static records for wpad and isatap that point to 127.0.0.1 (or to the real proxy under change control), remove the ability of Authenticated Users to create records in the zone where possible, keep the global query block list enabled and disable the WinHTTP auto-proxy service on servers."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Add static wpad and isatap records pointing to 127.0.0.1 (or to the approved proxy) in the domain zone and keep the DNS global query block list enabled.",
            TechnicalBackground = "The records are read from the AD-integrated zone of the domain (dnsNode objects). Records that exist in other zones or are served by non-AD DNS servers are not visible. A tombstoned record counts as absent.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/networking/dns/dns-security"
        };

        var domain = (await adapter.GetDomainInfoAsync(cancellationToken)).DomainName;
        var extended = await adapter.GetExtendedDirectoryInfoAsync(cancellationToken);
        var zoneRecords = extended.DnsRecords
            .Where(r => string.Equals(r.Zone, domain, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (!extended.HasData || zoneRecords.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The DNS data of the domain was not collected in this run.";
            return result;
        }

        var warnings = new List<string>();
        foreach (var name in Names)
        {
            var records = zoneRecords.Where(r => string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase) && !r.Tombstoned).ToList();
            if (records.Count == 0)
            {
                warnings.Add($"{name}.{domain}: no record exists, any authenticated user can register this name");
                continue;
            }

            foreach (var record in records.Where(r => r.Type != "TOMBSTONE" && !IsLoopback(r.Data)))
            {
                // CNAME and other records carry a name instead of an address: the target is not decoded, so only the record type is shown
                var target = record.Data is null ? $"a target that is not shown ({record.Type})" : record.Data;
                warnings.Add($"{name}.{domain}: {record.Type} record points to {target}; verify that this host is meant to serve {name.ToUpperInvariant()}");
            }
        }

        return result.Conclude(Array.Empty<string>(), warnings,
            "wpad and isatap are reserved with records that point to the loopback address.",
            (_, w) => w == 1 ? "1 issue with the WPAD/ISATAP names in the domain zone." : $"{w} issues with the WPAD/ISATAP names in the domain zone.", warningRisk: 50);
    }

    private static bool IsLoopback(string? address) =>
        address is not null && (address.StartsWith("127.", StringComparison.Ordinal) || address == "::1");
}
