using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// AD-1006 – protection of the CA signing key. A CA key in the Microsoft software provider can be exported by anyone who is
/// administrator on the CA host (DPAPI), and from there any certificate can be forged offline. A hardware provider (HSM, TPM) keeps the
/// key unexportable. A CA that is also a domain controller merges the two Tier 0 systems.
/// </summary>
public sealed class CaKeyProtectionCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "reads the CA key configuration through the remote registry";

    private static readonly string[] SoftwareProviders =
    {
        "Microsoft Software Key Storage Provider", "Microsoft Strong Cryptographic Provider", "Microsoft Enhanced Cryptographic Provider",
        "Microsoft Base Cryptographic Provider", "Microsoft Enhanced RSA and AES Cryptographic Provider", "Microsoft RSA SChannel Cryptographic Provider"
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1006",
        Title: "CA Signing Key Not Protected by Hardware",
        Category: "PKI",
        Description: "Reads the key storage provider of every CA and flags software keys and CAs that run on a domain controller.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var allHosts = await adapter.GetCaHostsAsync(cancellationToken);
        var hosts = allHosts.Where(h => (h.HasRegistryData && !string.IsNullOrWhiteSpace(h.KeyProvider)) || h.IsDomainController).ToList();
        var unreadable = allHosts.Except(hosts).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Move the CA signing key to a hardware security module or a TPM-backed provider (Microsoft Platform Crypto Provider, Smart Card Key Storage Provider or the HSM vendor's provider), run the CA on a dedicated Tier 0 server and not on a domain controller, and keep the CA certificate and key backups offline and encrypted.",
            TechnicalBackground = "The provider name is read from the CSP configuration of the CA (HKLM\\SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\<CA>\\CSP\\Provider). The Microsoft software providers store the key in the machine key container, where a local administrator can export it. Providers of other vendors and the Platform Crypto Provider are assumed to be hardware backed; confirm that the key is marked non-exportable on the device. Backups of the CA are not visible to the assessment and must be reviewed separately.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview"
        };

        if (hosts.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The key storage provider of the CAs could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        var softwareKeys = new List<(string Name, string Provider)>();
        foreach (var host in hosts.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            var name = $"{host.Name} on {host.Host}";
            if (host.IsDomainController)
            {
                failures.Add($"{name}: the CA runs on a domain controller, so a compromise of either is a compromise of both");
            }

            if (!string.IsNullOrWhiteSpace(host.KeyProvider) && SoftwareProviders.Any(p => host.KeyProvider.StartsWith(p, StringComparison.OrdinalIgnoreCase)))   // the legacy CSPs carry a " v1.0" suffix
            {
                warnings.Add($"{name}: the CA signing key is stored in software ({host.KeyProvider}); a local administrator can export it");
                softwareKeys.Add((host.Name, host.KeyProvider));
            }
        }

        foreach (var host in unreadable.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add($"{host.Name} on {host.Host}: the key storage provider could not be read (remote registry), the signing key was not assessed");
        }

        return result.Conclude(failures, warnings,
            hosts.Count == 1
                ? "The signing key of the CA is not in a Microsoft software provider and the CA does not run on a domain controller."
                : $"The signing keys of the {hosts.Count} CAs are not in a Microsoft software provider and no CA runs on a domain controller.",
            (f, w) => (f, w, softwareKeys.Count) switch
            {
                (0, 1, 1) => $"The CA {softwareKeys[0].Name} uses a software signing key ({softwareKeys[0].Provider}). No CA runs on a domain controller.",
                _ => $"CAs on a domain controller: {f}; CAs with a software signing key: {w}."
            }, warningRisk: 50);
    }
}
