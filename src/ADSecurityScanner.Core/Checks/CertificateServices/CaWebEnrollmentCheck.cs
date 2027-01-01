using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC8 – the CA web enrollment site (/certsrv) authenticates with NTLM or Kerberos and issues certificates. Served over plain
/// HTTP, or over HTTPS without Extended Protection for Authentication, it is a target for NTLM relay: a coerced domain controller
/// or admin authentication becomes a certificate for that account (ESC8).
/// </summary>
public sealed class CaWebEnrollmentCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "sends HTTP requests to the web enrollment pages of the certification authorities";

    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC8",
        Title: "CA Web Enrollment Reachable Over HTTP or Without Extended Protection (ESC8)",
        Category: "PKI",
        Description: "Requests the /certsrv web enrollment site of every CA host without credentials and flags HTTP service, anonymous access and NTLM or Negotiate over HTTPS that needs Extended Protection for Authentication (ESC8).",
        Severity: CheckSeverity.Critical)
    {
        CvssScore = 8.6m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
        ExtendedDescription = "The web enrollment role (and the enrollment web services) accept NTLM authentication. An attacker who can coerce a machine such as a domain controller to authenticate to a host under their control (PetitPotam, PrinterBug and similar) can relay that authentication to the HTTP endpoint of the CA, request a certificate for the machine account and use it to log on as the domain controller or to perform DCSync (ESC8). Plain HTTP offers no protection at all; HTTPS only helps when Extended Protection for Authentication is required in IIS, because channel binding is what makes a relayed authentication fail.",
        MitigationGuidance = "1. Remove the Certification Authority Web Enrollment role and the enrollment web services when they are not needed.\n2. Otherwise disable HTTP on the site (require SSL) and publish it over HTTPS only.\n3. Enable Extended Protection for Authentication with the setting Required in IIS for the CertSrv application and disable NTLM where Kerberos suffices.\n4. Reduce the coercion paths: disable the Print Spooler on domain controllers and apply the RPC filter and patch guidance for MS-EFSRPC.",
        ValidationSteps = "Open http://<CA host>/certsrv/ from a workstation: a login prompt or page means HTTP is served. In IIS Manager check Authentication > Windows Authentication > Advanced Settings > Extended Protection on the CertSrv application.",
        TierImpact = "Tier 0",
        MitreAttackTechniques = new[] { "T1557", "T1649" },
        AdditionalReferences = new[] { "https://support.microsoft.com/topic/kb5005413-mitigating-ntlm-relay-attacks-on-active-directory-certificate-services-ad-cs-3612b773-4043-4aa9-b23d-b87910cd3429" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var all = await adapter.GetCaHostsAsync(cancellationToken);
        var hosts = all.Where(h => h.WebEnrollment is not null).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove web enrollment or serve it only over HTTPS with Extended Protection for Authentication set to Required.",
            TechnicalBackground = "The site is requested without credentials on http://<host>/certsrv/ and https://<host>/certsrv/. A 401 answer lists the authentication schemes; a redirect from HTTP to HTTPS, a 403 or a 404 mean the protocol is not served. Whether Extended Protection is required cannot be seen without credentials, so HTTPS with NTLM or Negotiate is reported as a warning to verify.",
            BestPracticeReference = "https://support.microsoft.com/topic/kb5005413-mitigating-ntlm-relay-attacks-on-active-directory-certificate-services-ad-cs-3612b773-4043-4aa9-b23d-b87910cd3429"
        };

        if (hosts.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The CA web enrollment sites could not be probed.";
            return result;
        }

        var failures = new List<string>();
        var warnings = PkiCheckSupport.NotAssessed(all, hosts).ToList();
        foreach (var host in hosts.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            var web = host.WebEnrollment!;
            var name = $"{host.Name} on {host.Host}";
            if (web.AllowsAnonymous)
            {
                failures.Add($"{name}: /certsrv answers without asking for credentials");
            }

            if (web.NoAnswer.Count > 0)
            {
                warnings.Add($"{name}: no answer over {string.Join(", ", web.NoAnswer)}; whether web enrollment runs there is unknown");
            }

            if (web.HttpAvailable)
            {
                var schemes = web.HttpAuthSchemes.Count == 0 ? "no authentication scheme advertised" : string.Join(", ", web.HttpAuthSchemes);
                failures.Add($"{name}: web enrollment is served over plain HTTP ({schemes}): NTLM relay target (ESC8)");
            }

            if (web.HttpsAvailable && web.HttpsAuthSchemes.Any(s => s.Equals("NTLM", StringComparison.OrdinalIgnoreCase) || s.Equals("Negotiate", StringComparison.OrdinalIgnoreCase)))
            {
                warnings.Add($"{name}: web enrollment over HTTPS offers {string.Join(", ", web.HttpsAuthSchemes)}; verify that Extended Protection for Authentication is set to Required");
            }
        }

        var installed = hosts.Count(h => h.WebEnrollment!.IsInstalled);
        return result.Conclude(failures, warnings,
            installed == 0
                ? hosts.Count == 1 ? "The CA does not run a web enrollment site." : $"None of the {hosts.Count} CA hosts runs the web enrollment site."
                : installed == 1
                    ? "The web enrollment of the CA host is not served over HTTP and does not accept anonymous requests."
                    : $"The web enrollment of the {installed} CA hosts is not served over HTTP and does not accept anonymous requests.",
            (f, w) => $"Web enrollment exposures: {f}; sites whose Extended Protection needs to be verified or that did not answer: {w}.");
    }
}
