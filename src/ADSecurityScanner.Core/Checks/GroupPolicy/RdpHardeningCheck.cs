using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-1104 — evaluates RDP hardening posture on Tier 0/1 assets.
/// </summary>
public sealed class RdpHardeningCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-1104",
        Title: "RDP Hardening on Administrative Targets",
        Category: "Group Policy",
        Description: "Verifies RDP is disabled on Tier 0, requires NLA + secure settings elsewhere, and is restricted to privileged workstations.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var status = await adapter.GetRdpSecurityStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Disable RDP on Domain Controllers, require Network Level Authentication (NLA) and secured RPC traffic for any remaining Tier 0/1 hosts, enforce Remote Credential Guard from PAWs, and scope RDP logon rights to dedicated admin groups.",
            TechnicalBackground = "Misconfigured RDP on Tier 0/1 systems enables attackers to obtain privileged interactive access, bypass tiering controls, and harvest credentials.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/identity-protection/remote-credential-guard"
        };

        if (!status.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "RDP security data was not collected from the adapter.";
            if (!string.IsNullOrWhiteSpace(status.Detail))
            {
                result.AddFindingDetail(status.Detail);
            }

            return result;
        }

        var issues = new List<string>();
        var parts = new List<string>();
        var tierZeroViolations = false;

        if (status.TierZeroRdpEnabled)
        {
            tierZeroViolations = true;
            issues.Add("RDP is enabled on Tier 0 systems (Domain Controllers / identity hosts).");
            parts.Add("RDP is enabled on Tier 0 systems");
        }

        if (!status.NlaRequiredOnTierZero)
        {
            tierZeroViolations = true;
            issues.Add("Tier 0 systems do not enforce Network Level Authentication (NLA).");
            parts.Add("Tier 0 systems do not enforce Network Level Authentication (NLA)");
        }

        if (!status.NlaRequiredEverywhere)
        {
            issues.Add("NLA is not enforced globally, leaving servers exposed to downgrade and credential theft.");
            parts.Add("Network Level Authentication (NLA) is not enforced on all servers");
        }

        if (status.TierOneBroadRdp)
        {
            issues.Add("Tier 1 servers allow RDP from broad sources or principals, violating tiering rules.");
            parts.Add("Tier 1 servers allow RDP from broad sources or principals");
        }

        if (!status.EncryptedRpcRequired)
        {
            issues.Add("RDP secure RPC traffic is not enforced (fEncryptRPCTraffic disabled).");
            parts.Add("the secured RDP RPC traffic is not enforced (fEncryptRPCTraffic)");
        }

        if (!status.PromptForPassword)
        {
            issues.Add("\"Always prompt for password upon connection\" is not enforced, which increases the risk of cached credentials.");
            parts.Add("\"Always prompt for password upon connection\" is not enforced");
        }

        if (!status.RemoteCredentialGuardRequired)
        {
            issues.Add("Remote Credential Guard or equivalent credential protection is not mandated for admin RDP sessions.");
            parts.Add("Remote Credential Guard is not enforced for administrative sessions");
        }

        if (status.BroadRdpPrincipals.Count > 0)
        {
            foreach (var principal in status.BroadRdpPrincipals.Take(10))
            {
                result.AddFindingDetail($"Broad RDP logon rights granted to: {principal}");
            }

            if (status.BroadRdpPrincipals.Count > 10)
            {
                result.AddFindingDetail($"... {status.BroadRdpPrincipals.Count - 10} additional principals truncated");
            }
        }

        if (!string.IsNullOrWhiteSpace(status.Detail))
        {
            result.AddFindingDetail(status.Detail);
        }

        if (issues.Count == 0 && status.BroadRdpPrincipals.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "RDP is restricted per tiering guidance with NLA and secure RPC enforced.";
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        var fail = tierZeroViolations || status.TierOneBroadRdp;
        result.Outcome = fail ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = fail ? 90 : 65;
        if (status.BroadRdpPrincipals.Count > 0)
        {
            parts.Add("broad principals hold RDP logon rights");
        }

        result.Summary = parts.Count == 0
            ? "The RDP configuration on administrative targets deviates from the hardening requirements."
            : $"The RDP configuration on administrative targets deviates from the hardening requirements: {string.Join("; ", parts)}.";

        return result;
    }
}

