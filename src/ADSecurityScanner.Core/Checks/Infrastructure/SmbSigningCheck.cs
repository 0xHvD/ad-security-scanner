using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>AD-0607 – SMB signing required on domain controllers and domain members.</summary>
public sealed class SmbSigningCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0607",
        Title: "SMB Signing Not Required",
        Category: "Infrastructure Security",
        Description: "Checks that Group Policy requires SMB signing for the SMB server of domain controllers and members and for the SMB client.",
        Severity: CheckSeverity.Critical)
    {
        ExtendedDescription = "SMB signing protects each message with a signature, so that nobody can change it or relay the session. The protection is reliable only when a side requires signing and not only offers it.",
        MitigationGuidance = "Require signing on the domain controllers first, then on servers and clients. Look for devices without SMB signing (older NAS devices, scanners) with a pilot group, and update, replace or isolate them.",
        DetectionGuidance = "The value RequireSecuritySignature of LanmanServer and LanmanWorkstation is read from the Group Policies that apply to the domain controllers and to the domain.",
        ValidationSteps = "Run Get-SmbServerConfiguration and Get-SmbClientConfiguration. RequireSecuritySignature must be True.",
        RiskAndImpact = "An attacker in the network can relay the logon of a user or computer to another system and act there with its rights (NTLM relay), or change files and policies in transit. With the logon of an administrator this leads to the takeover of servers."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var smb = await adapter.GetSmbSigningStatusAsync(cancellationToken);
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set 'Microsoft network server/client: Digitally sign communications (always)' for domain controllers, servers and clients. Test with older NAS devices and SMB clients first.",
            TechnicalBackground = "Without required SMB signing an attacker in the network path can relay captured authentication to servers and domain controllers and act with the victim's rights.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/storage/file-server/smb-signing-overview"
        };

        if (!smb.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The SMB signing posture could not be determined.";
            return result;
        }

        if (!string.IsNullOrWhiteSpace(smb.Detail))
        {
            result.AddFindingDetail(smb.Detail);
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        if (!smb.ServerSigningRequired)
        {
            failures.Add("SMB server signing is not required on DCs.");
        }

        if (!smb.ClientSigningRequired)
        {
            failures.Add("SMB client signing is not required for domain members.");
        }

        if (policy.HasData)
        {
            var members = policy.ForDomain(PolicyHive.Machine, PolicyKeys.LanmanServer, "RequireSecuritySignature");
            switch (PolicyValues.Number(members))
            {
                case 1:
                    break;
                case null:
                    warnings.Add("SMB server signing on domain members: not required by Group Policy (the operating-system default does not guarantee signing)");
                    break;
                default:
                    failures.Add($"SMB server signing on domain members: {PolicyValues.Describe("RequireSecuritySignature", members)} (signing is explicitly not required)");
                    break;
            }
        }
        else
        {
            result.AddFindingDetail("Not assessed: SMB server signing on domain members.");
            result.Assessment = CheckAssessment.Partial;
        }

        return result.Conclude(failures, warnings, "SMB signing is required on the assessed systems.", (f, w) => $"SMB signing settings: {f} insecure, {w} not enforced.", warningRisk: 60);
    }
}
