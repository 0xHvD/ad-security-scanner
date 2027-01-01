using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC12 – CA keys in a YubiHSM through the YubiHSM Key Storage Provider. The authentication key of that provider is stored in the
/// registry of the CA host, so shell access to the host gives access to the signing key (ESC12). Only the provider can be seen from
/// the assessment; the registry value itself is not read.
/// </summary>
public sealed class HsmKeyStorageCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "reads the key storage provider of the certification authorities through the remote registry";

    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC12",
        Title: "CA Key Protected by a Registry-Authenticated HSM Provider (ESC12)",
        Category: PkiCheckSupport.Category,
        Description: "Flags CAs whose signing key lives in a YubiHSM through the YubiHSM Key Storage Provider, whose credentials are stored on the CA host.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        ExtendedDescription = "The YubiHSM Key Storage Provider reads the authentication key of the HSM from the registry of the CA host. Anybody with a shell on the host can use the HSM to sign certificates with the CA key although the key cannot be exported (ESC12). The assessment sees the provider only; the registry value is not read.",
        MitigationGuidance = "Restrict interactive and remote access to the CA host to PKI administrators, treat the host as Tier 0, prefer network HSMs with per-use authentication and review who can read HKLM\\SOFTWARE\\Yubico\\YubiHSM.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Keep the HSM connector and its authentication key off the CA host where possible (network HSM with per-use authentication), restrict interactive and remote shell access to the CA host to the PKI administrators, and treat the CA host as Tier 0.",
            TechnicalBackground = "The YubiHSM KSP reads the authentication key of the HSM from HKLM\\SOFTWARE\\Yubico\\YubiHSM\\AuthKeysetPassword. An attacker with a shell on the CA host can use this key to sign certificates with the CA key even though the key itself is not exportable. The assessment only sees the provider name; whether the registry value is protected must be verified on the host.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview"
        };

        var (info, done) = await PkiCheckSupport.LoadAsync(adapter, result, cancellationToken);
        if (done is not null)
        {
            return done;
        }

        var all = await adapter.GetCaHostsAsync(cancellationToken);
        var hosts = all.Where(h => h.HasRegistryData && !string.IsNullOrWhiteSpace(h.KeyProvider)).ToList();
        if (hosts.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The key storage provider of the CAs could not be read.";
            return result;
        }

        var warnings = hosts
            .Where(h => h.KeyProvider.Contains("YubiHSM", StringComparison.OrdinalIgnoreCase))
            .Select(h => $"{h.Name} on {h.Host}: the signing key is in a YubiHSM ({h.KeyProvider}); its authentication key is stored on the CA host (ESC12)")
            .ToList();

        var notAssessed = PkiCheckSupport.NotAssessed(all, hosts).ToList();
        var affected = warnings.Count;
        return result.Conclude(Array.Empty<string>(), warnings.Concat(notAssessed).ToList(),
            hosts.Count == 1 ? "The CA does not use the YubiHSM Key Storage Provider." : $"None of the {hosts.Count} CAs uses the YubiHSM Key Storage Provider.",
            (_, w) => notAssessed.Count > 0
                ? $"CAs with the YubiHSM provider: {affected}; CAs that could not be assessed: {notAssessed.Count}."
                : w == 1
                ? "1 CA uses the YubiHSM provider; verify who has shell access to the CA host."
                : $"{w} CAs use the YubiHSM provider; verify who has shell access to the CA hosts.", warningRisk: 50);
    }
}
