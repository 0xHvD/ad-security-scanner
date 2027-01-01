using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0903 — validates Hardened UNC Paths and SMB signing posture.
/// </summary>
public sealed class HardenedUncPathsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0903",
        Title: "Hardened UNC Paths & SMB Signing",
        Category: "Group Policy",
        Description: "Ensures SYSVOL/NETLOGON enforce Hardened UNC Paths and SMB signing is required on clients and servers.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var status = await adapter.GetUncHardeningStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Configure Hardened UNC Paths for \\\\*\\SYSVOL and \\\\*\\NETLOGON with mutual auth/integrity, and require SMB signing on both DCs and domain members.",
            TechnicalBackground = "Without UNC hardening and SMB signing, attackers can tamper with SYSVOL/NETLOGON traffic, coerce authentication, and bypass policy integrity.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/networking/overview-server-message-block-signing"
        };

        if (!status.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "UNC hardening data was not provided by the adapter.";
            if (!string.IsNullOrWhiteSpace(status.Detail))
            {
                result.AddFindingDetail(status.Detail);
            }

            return result;
        }

        var issues = new List<string>();
        var critical = false;

        if (!status.SysvolHardened)
        {
            critical = true;
            issues.Add("Hardened UNC Path policy is not enforced for \\\\*\\SYSVOL.");
        }

        if (!status.NetlogonHardened)
        {
            critical = true;
            issues.Add("Hardened UNC Path policy is not enforced for \\\\*\\NETLOGON.");
        }

        if (!status.ServerSmbSigningRequired)
        {
            critical = true;
            issues.Add("SMB signing is not required on domain controllers hosting SYSVOL/NETLOGON.");
        }

        if (!status.ClientSmbSigningRequired)
        {
            issues.Add("Domain members do not require SMB signing when connecting to SYSVOL/NETLOGON.");
        }

        // the detail of the adapter repeats the missing paths: shown only when no path is reported on its own
        if (!string.IsNullOrWhiteSpace(status.Detail) && status.SysvolHardened && status.NetlogonHardened)
        {
            result.AddFindingDetail(status.Detail);
        }

        if (issues.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "SYSVOL/NETLOGON enforce hardened UNC paths and SMB signing.";
            return result;
        }

        foreach (var issue in issues)
        {
            result.AddFindingDetail(issue);
        }

        result.Outcome = critical ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = critical ? 90 : 60;
        var parts = new List<string>();
        var paths = new[] { status.SysvolHardened ? null : "\\\\*\\SYSVOL", status.NetlogonHardened ? null : "\\\\*\\NETLOGON" }.Where(p => p is not null).ToList();
        if (paths.Count > 0)
        {
            parts.Add($"hardened UNC paths are not configured by Group Policy for {string.Join(" and ", paths)}");
        }

        if (!status.ServerSmbSigningRequired)
        {
            parts.Add("SMB signing is not required on the domain controllers");
        }

        if (!status.ClientSmbSigningRequired)
        {
            parts.Add("domain members do not require SMB signing");
        }

        var text = string.Join("; ", parts) + ".";
        result.Summary = char.ToUpperInvariant(text[0]) + text[1..];

        return result;
    }
}
