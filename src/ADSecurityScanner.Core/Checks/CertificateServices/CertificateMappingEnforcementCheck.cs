using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC10 – weak certificate mapping on the domain controllers. With StrongCertificateBindingEnforcement below 2 (KDC) or the UPN
/// mapping method enabled (Schannel), a certificate whose subject was influenced by the requester can be mapped to another account
/// (ESC10); the same weakness is what makes templates without the security extension abusable (ESC9).
/// </summary>
public sealed class CertificateMappingEnforcementCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "reads the KDC and Schannel certificate mapping settings through the remote registry";

    private const uint UpnMapping = 0x4;

    /// <summary>
    /// Revision of the February 2025 updates by Windows Server build. Since then a missing StrongCertificateBindingEnforcement means full
    /// enforcement (KB5014754). Windows Server 2012 and 2012 R2 are left out: Microsoft does not list the revision of their updates.
    /// </summary>
    private static readonly Dictionary<int, int> February2025Revisions = new()
    {
        [14393] = 7785,   // Windows Server 2016, KB5052006
        [17763] = 6893,   // Windows Server 2019, KB5052000
        [20348] = 3207,   // Windows Server 2022, KB5051979
        [25398] = 1425,   // Windows Server, version 23H2, KB5051980
        [26100] = 3194    // Windows Server 2025, KB5051987
    };

    /// <summary>Whether the controller enforces strong mapping when the value is not set; <c>null</c> when the patch level does not tell.</summary>
    private static bool? EnforcesByDefault(CertificateMappingStatus dc) =>
        dc.Build > February2025Revisions.Keys.Max() ? true
        : dc.Build is { } build && dc.BuildRevision is { } revision && February2025Revisions.TryGetValue(build, out var required) ? revision >= required
        : null;

    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC10",
        Title: "Domain Controllers Accept Weak Certificate Mapping (ESC10)",
        Category: PkiCheckSupport.Category,
        Description: "Reads StrongCertificateBindingEnforcement (KDC) and CertificateMappingMethods (Schannel) on every domain controller.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.5m,
        ExtendedDescription = "Certificate based authentication maps a certificate to an account by name unless the certificate carries the SID security extension. Domain controllers in compatibility mode or with the UPN mapping method still accept those weak mappings. An attacker who can change the UPN of one account can request a certificate for it and then authenticate as another account (ESC10); the same weakness makes certificates without the security extension abusable (ESC9).",
        MitigationGuidance = "Set StrongCertificateBindingEnforcement=2 on all domain controllers, remove the UPN bit (0x4) from the Schannel CertificateMappingMethods value, make sure all CAs add the security extension and re-issue certificates that were created without it. Verify with Event IDs 39 to 41 of the Kerberos-Key-Distribution-Center log.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Set StrongCertificateBindingEnforcement to 2 (full enforcement) on all domain controllers, remove the UPN mapping bit (0x4) from CertificateMappingMethods and make sure every certification authority adds the security extension (see ESC9 and ESC16).",
            TechnicalBackground = "Certificate based logon maps a certificate to an account by name unless the certificate carries the SID security extension. With compatibility mode (1) or disabled enforcement (0) the KDC accepts weak mappings; Schannel with the UPN method does the same for LDAPS and other TLS logons. An attacker who can change the UPN of one account (GenericWrite) can then request a certificate for it and authenticate as another account (ESC10, case 1 and 2).",
            BestPracticeReference = "https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16"
        };

        var (info, done) = await PkiCheckSupport.LoadAsync(adapter, result, cancellationToken);
        if (done is not null)
        {
            return done;
        }

        var all = await adapter.GetCertificateMappingStatusAsync(cancellationToken);
        var readable = all.Where(m => m.HasData).ToList();
        if (readable.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The certificate mapping settings of the domain controllers could not be read (remote registry).";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        var unset = 0;
        foreach (var dc in readable.OrderBy(m => m.DomainController, StringComparer.OrdinalIgnoreCase))
        {
            switch (dc.StrongCertificateBindingEnforcement)
            {
                case 0:
                    failures.Add($"{dc.DomainController}: StrongCertificateBindingEnforcement is 0, strong certificate mapping is disabled (ESC10)");
                    break;
                case 1:
                    warnings.Add($"{dc.DomainController}: StrongCertificateBindingEnforcement is 1 (compatibility mode), weak mappings are still accepted");
                    break;
                case null when EnforcesByDefault(dc) is not true:
                    unset++;
                    warnings.Add(EnforcesByDefault(dc) is false
                        ? $"{dc.DomainController}: StrongCertificateBindingEnforcement is not set and build {dc.Build}.{dc.BuildRevision} is older than the February 2025 updates, weak mappings are still accepted"
                        : $"{dc.DomainController}: StrongCertificateBindingEnforcement is not set and the patch level could not be determined; full enforcement is the default only since the February 2025 updates");
                    break;
            }

            if (dc.SchannelMappingMethods is { } methods && (methods & UpnMapping) != 0)
            {
                warnings.Add($"{dc.DomainController}: Schannel CertificateMappingMethods 0x{methods:X} allows UPN mapping (ESC10, case 2)");
            }
        }

        var otherWarnings = warnings.Count;
        var unreadable = all.Where(m => !m.HasData).OrderBy(m => m.DomainController, StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var dc in unreadable)
        {
            warnings.Add($"{dc.DomainController}: the certificate mapping settings could not be read, the controller was not assessed");
        }

        if (unreadable.Count > 0)
        {
            result.Assessment = CheckAssessment.Partial;   // a controller that could not be read is not assessed, it is no finding
        }

        string Short(string host) => host.Split('.')[0];
        return result.Conclude(failures, warnings,
            readable.Count == 1
                ? "The only readable domain controller enforces strong certificate mapping."
                : $"All {readable.Count} readable domain controllers enforce strong certificate mapping.",
            (f, _) => (f, otherWarnings, unreadable.Count) switch
            {
                (0, 0, 1) => $"The certificate mapping settings of {Short(unreadable[0].DomainController)} could not be read; the controller was not assessed. No disabled strong certificate mapping was found on the assessed controllers.",
                (0, 0, var u) => $"The certificate mapping settings of {u} domain controllers could not be read ({string.Join(", ", unreadable.Select(d => Short(d.DomainController)))}); they were not assessed. No disabled strong certificate mapping was found on the assessed controllers.",
                _ => $"Domain controllers with strong certificate mapping disabled: {f}; with compatibility mode or UPN mapping: {otherWarnings - unset}; value not set and February 2025 updates not confirmed: {unset}; not readable: {unreadable.Count}."
            });
    }
}
