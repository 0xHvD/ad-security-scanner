using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0910 – Remote Desktop session settings pushed by Group Policy: network level authentication, security layer, encryption
/// level, and whether Remote Desktop is switched on for the domain controllers.
/// </summary>
public sealed class RdpSessionPolicyCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0910",
        Title: "Remote Desktop Session Policy Weakens Authentication",
        Category: "Group Policy",
        Description: "Finds Group Policy settings that disable network level authentication, lower the RDP security layer or encryption, or enable Remote Desktop on domain controllers.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        ExtendedDescription = "Remote Desktop is the usual way administrators reach servers, and therefore the usual way attackers move between them. Network level authentication makes the client prove its identity before a session exists; without it, a pre-authentication screen is exposed to anyone who can reach the port. The native RDP security layer and low encryption levels allow interception of the session and of typed credentials.",
        MitigationGuidance = "1. Require network level authentication (*Require user authentication for remote connections*).\n2. Set *Require use of specific security layer* to SSL (TLS) and *Set client connection encryption level* to High.\n3. Do not enable Remote Desktop on domain controllers through Group Policy; manage them from Tier 0 administration hosts and allow RDP only from those."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the GPO settings that disable network level authentication or lower the security layer and encryption level, and keep Remote Desktop switched off on domain controllers unless a Tier 0 jump host needs it.",
            TechnicalBackground = "The checks look at settings that Group Policy enforces. A value that no GPO sets leaves the operating system default in place, which on current Windows versions already requires network level authentication and negotiates TLS.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.TerminalServices, "UserAuthentication").Where(v => v.Value.Number == 0))
        {
            failures.Add($"Network level authentication is disabled by {PolicyValues.Source(value)}");
        }

        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.TerminalServices, "SecurityLayer"))
        {
            if (value.Value.Number == 0)
            {
                failures.Add($"The native RDP security layer is forced by {PolicyValues.Source(value)}");
            }
            else if (value.Value.Number == 1)
            {
                warnings.Add($"The RDP security layer is set to \"Negotiate\" instead of TLS by {PolicyValues.Source(value)}");
            }
        }

        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.TerminalServices, "MinEncryptionLevel").Where(v => v.Value.Number is >= 1 and < 3))
        {
            warnings.Add($"The RDP encryption level is {(value.Value.Number == 1 ? "Low" : "Client Compatible")} instead of High via {PolicyValues.Source(value)}");
        }

        var dcDeny = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.TerminalServices, "fDenyTSConnections");
        if (dcDeny?.Value.Number == 0)
        {
            warnings.Add($"Remote Desktop connections are allowed on domain controllers by {PolicyValues.Source(dcDeny)}");
        }

        return result.Conclude(failures, warnings,
            "No Group Policy weakens Remote Desktop authentication or encryption, and Remote Desktop is not enabled on domain controllers by policy.",
            (f, w) => $"Settings that weaken Remote Desktop authentication: {f}; settings to review: {w}.");
    }
}
