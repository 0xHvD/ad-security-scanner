using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0612 – protocol versions accepted by LDAPS on the domain controllers and by the HTTPS site of the CA web enrollment:
/// TLS 1.0 and 1.1 are deprecated (RFC 8996) and should be refused, TLS 1.2 or newer must be available.
/// </summary>
public sealed class TlsProtocolStrengthCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "tries TLS handshakes with different protocol versions against the domain controllers";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0612",
        Title: "Legacy TLS Versions on LDAPS and Certificate Services Endpoints",
        Category: "Infrastructure Security",
        Description: "Probes LDAPS on the domain controllers and the HTTPS endpoint of the CA web enrollment for the TLS versions they accept.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var reachable = (await adapter.GetTlsEndpointsAsync(cancellationToken)).Where(e => e.Reachable).ToList();
        var endpoints = reachable.Where(e => e.Protocols.Any(p => p.Result == TlsProtocolResult.Accepted)).ToList();

        var result = new CheckResult(Definition)
        {
            Remediation = "Disable TLS 1.0 and TLS 1.1 (and SSL 3.0) in the SCHANNEL protocol settings of the domain controllers and CA hosts (Group Policy or registry under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols), keep TLS 1.2 enabled and test dependent clients first with the Schannel logging events.",
            TechnicalBackground = "Each endpoint is contacted once per protocol version, offering only that version; a completed handshake means the server accepts it. A version that the assessing host cannot offer is reported as not tested and never counted as a finding. A refusal by the local TLS stack looks like a refusal by the server, so a protocol that appears refused should be confirmed on the server when it matters.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/tls/tls-registry-settings"
        };

        if (endpoints.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No TLS endpoint completed a handshake, so no protocol versions are known.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        // the port answered but no version completed a handshake (broken certificate, client-certificate demand, local stack): not assessable
        foreach (var endpoint in reachable.Except(endpoints).OrderBy(e => e.Host, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add($"{endpoint.Host}:{endpoint.Port} ({endpoint.Role}): reachable, but no TLS handshake completed, so its protocol versions are unknown");
        }

        foreach (var endpoint in endpoints.OrderBy(e => e.Role).ThenBy(e => e.Host, StringComparer.OrdinalIgnoreCase))
        {
            var name = $"{endpoint.Host}:{endpoint.Port} ({endpoint.Role})";
            var legacy = new[] { "TLS 1.0", "TLS 1.1" }.Where(endpoint.Accepts).ToList();
            if (legacy.Count > 0)
            {
                failures.Add($"{name}: accepts {string.Join(" and ", legacy)}");
            }

            if (!endpoint.Accepts("TLS 1.2") && !endpoint.Accepts("TLS 1.3"))
            {
                failures.Add($"{name}: offers neither TLS 1.2 nor TLS 1.3");
            }

            var untested = new[] { "TLS 1.0", "TLS 1.1" }
                .Where(p => endpoint.Protocols.Any(x => x.Protocol == p && x.Result == TlsProtocolResult.NotTested)).ToList();
            if (untested.Count == 2)
            {
                warnings.Add($"{name}: TLS 1.0 and 1.1 could not be tested from the assessing host");
            }
        }

        // the reviewed wording of the report: every finding is "accepts TLS 1.0 and TLS 1.1", grouped by role
        var legacyBoth = endpoints.Where(e => e.Accepts("TLS 1.0") && e.Accepts("TLS 1.1")).ToList();
        var allSame = warnings.Count == 0 && failures.Count == legacyBoth.Count && legacyBoth.Count > 0
                      && legacyBoth.All(e => e.Accepts("TLS 1.2") || e.Accepts("TLS 1.3"));
        string ShortHost(string host) => host.Split('.')[0];
        var groups = string.Join("; ", legacyBoth.GroupBy(e => e.Role).OrderBy(g => g.Key == "LDAPS" ? 1 : 0)
            .Select(g => $"{g.Key} on {string.Join(" and ", g.Select(e => ShortHost(e.Host)))}"));
        return result.Conclude(failures, warnings,
            endpoints.Count == 1
                ? "The only probed endpoint does not accept TLS 1.0 or 1.1 (protocol versions the assessing host cannot offer are reported separately)."
                : $"None of the {endpoints.Count} probed endpoints accepts TLS 1.0 or 1.1 (protocol versions the assessing host cannot offer are reported separately).",
            (f, w) => allSame
                ? legacyBoth.Count == 1
                    ? $"1 endpoint accepts the legacy TLS versions 1.0 and 1.1: {groups}."
                    : $"{legacyBoth.Count} endpoints accept the legacy TLS versions 1.0 and 1.1: {groups}."
                : $"Probed endpoints: {endpoints.Count}; findings with legacy or missing TLS versions: {f}; warnings: {w}.");
    }
}
