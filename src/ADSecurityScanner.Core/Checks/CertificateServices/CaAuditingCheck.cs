using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// AD-1001 – the audit filter of the CAs. Without it a CA does not log requests, issued certificates and changes of its configuration, and
/// the abuse of ESC1 to ESC16 leaves no trace on the CA.
/// </summary>
public sealed class CaAuditingCheck : IHealthCheck, IRequiresActiveProbe
{
    /// <summary>The seven groups of events on the tab Auditing of the CA.</summary>
    public const uint AllEvents = 0x7F;

    public string ProbeDescription => "reads the audit filter of the certification authorities through the remote registry";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1001",
        Title: "CA Auditing Is Not Complete (DETECT)",
        Category: PkiCheckSupport.Category,
        Description: "Reads the AuditFilter of every enterprise CA and flags CAs that do not log all groups of events.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.3m,
        CvssVector = "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        ExtendedDescription = "A CA writes certificate requests, issued certificates and changes of its configuration to the security log only when its audit filter is set. It is off after the installation. Without these events the abuse of certificate templates (ESC1 to ESC16) cannot be detected or investigated.",
        MitigationGuidance = "1. Switch on all events: certutil -config \"<CA host>\\<CA name>\" -setreg CA\\AuditFilter 127, then restart the Certificate Services service.\n2. Set the audit policy \"Audit Certification Services\" (Object Access) to success and failure on the CA servers.\n3. Send the events to the SIEM, above all 4886 and 4887 (request, issue), 4882 and 4890 to 4892 (permissions, configuration), 4899 and 4900 (templates).\n4. Raise an alert when the requester and the subject of a certificate differ.",
        ValidationSteps = "certutil -config \"<CA host>\\<CA name>\" -getreg CA\\AuditFilter shows 127 (0x7f). auditpol /get /subcategory:\"Certification Services\" on the CA server shows success and failure.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Set the AuditFilter of every CA to 127, switch on the audit policy \"Audit Certification Services\" on the CA servers and evaluate the events centrally.",
            TechnicalBackground = "The value AuditFilter is read from the CA configuration in the registry of the CA host. The CA only writes the events when the audit policy \"Audit Certification Services\" is active on the server as well; this policy is not read.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview"
        };

        var (_, done) = await PkiCheckSupport.LoadAsync(adapter, result, cancellationToken);
        if (done is not null)
        {
            return done;
        }

        var hosts = await adapter.GetCaHostsAsync(cancellationToken);
        var readable = hosts.Where(h => h.HasRegistryData).OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase).ToList();
        if (readable.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The configuration of the CA hosts could not be read (no CA, or the Remote Registry service is not reachable).";
            return result;
        }

        // a missing value means the same as 0: the CA logs nothing
        var failures = readable.Where(h => ((h.AuditFilter ?? 0) & AllEvents) == 0)
            .Select(h => $"{h.Name} on {h.Host}: auditing is off (AuditFilter is 0 or not set)")
            .ToList();
        var warnings = readable.Where(h => ((h.AuditFilter ?? 0) & AllEvents) is not 0 and not AllEvents)
            .Select(h => $"{h.Name} on {h.Host}: auditing is not complete (AuditFilter 0x{h.AuditFilter:X2}, expected 0x7F)")
            .Concat(hosts.Where(h => !h.HasRegistryData).Select(h => $"{h.Name} on {h.Host}: the AuditFilter could not be read, the CA was not assessed"))
            .ToList();

        return result.Conclude(failures, warnings,
            $"Every CA logs all groups of events (CAs read: {readable.Count}).",
            (f, w) => $"CAs without auditing: {f}; CAs with incomplete auditing or without an assessment: {w}.");
    }
}
