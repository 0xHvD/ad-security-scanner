using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC6, PKI-ESC11 – how a CA handles certificate requests: names chosen by the requester (EDITF_ATTRIBUTESUBJECTALTNAME2, ESC6) and
/// RPC requests without encryption (missing IF_ENFORCEENCRYPTICERTREQUEST, ESC11). One check per technique.
/// </summary>
public sealed class CaRequestHandlingCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "reads the request handling flags of the certification authorities through the remote registry";

    public const uint AttributeSubjectAltName2 = 0x00040000;
    public const uint EnforceEncryptedCertificateRequest = 0x00000200;

    private static readonly CheckDefinition Esc6 = new(
        Id: "PKI-ESC6",
        Title: "CA Accepts Names Chosen by the Requester (ESC6)",
        Category: "PKI",
        Description: "Reads the EditFlags of every enterprise CA and flags EDITF_ATTRIBUTESUBJECTALTNAME2.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "With EDITF_ATTRIBUTESUBJECTALTNAME2 set on the CA, a request for any template that allows authentication may carry a subject alternative name chosen by the requester. A low-privileged user can therefore request a certificate for a Domain Admin and use it to log on, which turns every enrollable template into an escalation path (ESC6).",
        MitigationGuidance = "1. Clear the flag with certutil -config \"<CA host>\\<CA name>\" -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 and restart the Certificate Services service.\n2. Review certificates issued with a subject alternative name that differs from the requester.",
        ValidationSteps = "certutil -config \"<CA host>\\<CA name>\" -getreg policy\\EditFlags shows the value; the flag EDITF_ATTRIBUTESUBJECTALTNAME2 must be absent.",
        MitreAttackTechniques = new[] { "T1649" },
        AdditionalReferences = new[] { "https://posts.specterops.io/certified-pre-owned-d95910965cd2" }
    };

    private static readonly CheckDefinition Esc11 = new(
        Id: "PKI-ESC11",
        Title: "CA Accepts Unencrypted RPC Requests (ESC11)",
        Category: "PKI",
        Description: "Reads the InterfaceFlags of every enterprise CA and flags a missing encryption requirement for RPC certificate requests.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "The flag IF_ENFORCEENCRYPTICERTREQUEST makes the CA refuse certificate requests that are not encrypted on the RPC interface. When it is missing, a relayed NTLM authentication can be used to request a certificate for the relayed account, for example for a domain controller (ESC11).",
        MitigationGuidance = "1. Enforce encryption with certutil -config \"<CA host>\\<CA name>\" -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST and restart the Certificate Services service.\n2. Check that enrollment clients still work (Windows Server 2012 R2 and newer support the encrypted interface).",
        ValidationSteps = "certutil -config \"<CA host>\\<CA name>\" -getreg CA\\InterfaceFlags shows the value; the flag IF_ENFORCEENCRYPTICERTREQUEST must be present.",
        MitreAttackTechniques = new[] { "T1649", "T1557" },
        AdditionalReferences = new[] { "https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/" }
    };

    private readonly bool _names;

    public CaRequestHandlingCheck(int technique)
    {
        _names = technique == 6;
        Definition = (technique switch
        {
            6 => Esc6,
            11 => Esc11,
            _ => throw new ArgumentOutOfRangeException(nameof(technique))
        }) with { CvssScore = 9.6m, CvssVector = "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N", TierImpact = "Tier 0" };
    }

    public CheckDefinition Definition { get; }

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var all = await adapter.GetCaHostsAsync(cancellationToken);
        var hosts = all.Where(h => h.HasRegistryData).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = _names
                ? "Remove EDITF_ATTRIBUTESUBJECTALTNAME2 from the policy EditFlags, then restart Certificate Services."
                : "Set IF_ENFORCEENCRYPTICERTREQUEST in the CA InterfaceFlags, then restart Certificate Services.",
            TechnicalBackground = "The values are read from the CA configuration in the registry of the CA host (HKLM\\SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration), which needs the Remote Registry service on the CA host. EDITF_ATTRIBUTESUBJECTALTNAME2 is 0x00040000 in EditFlags, IF_ENFORCEENCRYPTICERTREQUEST is 0x00000200 in InterfaceFlags.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts"
        };

        if (hosts.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The configuration of the CA hosts could not be read (no CA, or the Remote Registry service is not reachable).";
            return result;
        }

        var failures = new List<string>();
        var warnings = PkiCheckSupport.NotAssessed(all, hosts).ToList();
        foreach (var host in hosts.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            var name = $"{host.Name} on {host.Host}";
            if (_names && host.EditFlags is { } edit)
            {
                if ((edit & AttributeSubjectAltName2) != 0)
                {
                    failures.Add($"{name}: EDITF_ATTRIBUTESUBJECTALTNAME2 is set (EditFlags 0x{edit:X8}): requesters can name any account in a certificate request (ESC6)");
                }
            }
            else if (_names)
            {
                warnings.Add($"{name}: EditFlags could not be read");
            }

            if (!_names && host.InterfaceFlags is { } flags)
            {
                if ((flags & EnforceEncryptedCertificateRequest) == 0)
                {
                    failures.Add($"{name}: RPC certificate requests do not have to be encrypted (InterfaceFlags 0x{flags:X8} lacks IF_ENFORCEENCRYPTICERTREQUEST): NTLM relay target (ESC11)");
                }
            }
            else if (!_names)
            {
                warnings.Add($"{name}: InterfaceFlags could not be read");
            }
        }

        return result.Conclude(failures, warnings,
            _names
                ? $"No CA accepts names chosen by the requester (CAs read: {hosts.Count})."
                : $"Every CA requires encrypted RPC requests (CAs read: {hosts.Count}).",
            (f, w) => $"CA settings that allow certificate request abuse: {f}; values that could not be read: {w}.");
    }
}
