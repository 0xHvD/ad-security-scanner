using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC16 – the security extension (SID mapping, OID 1.3.6.1.4.1.311.25.2) is disabled for the whole CA through the
/// DisableExtensionList of the policy module. Every certificate of this CA then behaves like an ESC9 certificate.
/// </summary>
public sealed class CaSecurityExtensionDisabledCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "reads the policy module settings of the certification authorities through the remote registry";

    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC16",
        Title: "CA Does Not Add the Security Extension to Certificates (ESC16)",
        Category: PkiCheckSupport.Category,
        Description: "Reads the DisableExtensionList of every CA and flags the SID security extension 1.3.6.1.4.1.311.25.2 in it.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.1m,
        ExtendedDescription = "When 1.3.6.1.4.1.311.25.2 is in the DisableExtensionList of a CA policy module, none of its certificates carries the SID security extension. Domain controllers then have to map the certificates by name, which is abusable by anybody who can change a UPN or DNS name (ESC16, the CA-wide variant of ESC9).",
        MitigationGuidance = "Remove the OID from the DisableExtensionList, restart the CA service, re-issue certificates that were issued without the extension and enforce strong certificate binding on the domain controllers.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove 1.3.6.1.4.1.311.25.2 from the DisableExtensionList of the CA policy module (certutil -setreg policy\\DisableExtensionList), restart the certification authority service and re-issue the certificates that were issued without the extension. Enforce strong certificate binding on the domain controllers.",
            TechnicalBackground = "The security extension carries the SID of the account a certificate was issued for. Without it the domain controller has to map the certificate by name, which an attacker who can change the UPN or DNS name of one account can abuse to authenticate as another (ESC16, equivalent to ESC9 for every template of the CA). The list is read from HKLM\\SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\<CA>\\PolicyModules\\CertificateAuthority_MicrosoftDefault.Policy\\DisableExtensionList.",
            BestPracticeReference = "https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16"
        };

        var (info, done) = await PkiCheckSupport.LoadAsync(adapter, result, cancellationToken);
        if (done is not null)
        {
            return done;
        }

        var all = await adapter.GetCaHostsAsync(cancellationToken);
        var readable = all.Where(h => h.DisabledExtensions is not null).ToList();
        if (readable.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The policy module settings of the CAs could not be read (remote registry).";
            return result;
        }

        var failures = readable
            .Where(h => h.DisabledExtensions!.Contains(PkiCheckSupport.SecurityExtensionOid, StringComparer.Ordinal))
            .OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase)
            .Select(h => $"{h.Name} on {h.Host}: the security extension {PkiCheckSupport.SecurityExtensionOid} is disabled for all certificates (ESC16)")
            .ToList();
        var warnings = all.Except(readable)
            .OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase)
            .Select(h => $"{h.Name} on {h.Host}: the DisableExtensionList could not be read, the CA was not assessed")
            .ToList();

        return result.Conclude(failures, warnings,
            readable.Count == 1 ? "The only readable CA does not disable the security extension." : $"None of the {readable.Count} readable CAs disables the security extension.",
            (f, w) => $"CAs that do not add the security extension to certificates: {f}; CAs that could not be assessed: {w}.");
    }
}
