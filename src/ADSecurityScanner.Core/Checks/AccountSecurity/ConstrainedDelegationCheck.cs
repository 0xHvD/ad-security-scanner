using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0702 – detects high-risk constrained or resource-based constrained delegation configurations.
/// </summary>
public sealed class ConstrainedDelegationCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0702",
        Title: "Constrained & Resource-Based Delegation Exposure",
        Category: "Account Security",
        Description: "Flags accounts with constrained delegation entries (msDS-AllowedToDelegateTo) or resource-based constrained delegation for review.",
        Severity: CheckSeverity.Critical)
    {

        CvssScore = 9.9m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        MitreAttackTechniques = new[] { "T1558", "T1550.003" },
        ExtendedDescription = @"Constrained delegation (KCD) and resource-based constrained delegation (RBCD) are designed to limit delegation to specific services. Misconfiguration creates stealthy control paths:

- Over-broad `msDS-AllowedToDelegateTo` entries can permit impersonation to high-value SPNs.
- Incorrect RBCD configuration (`msDS-AllowedToActOnBehalfOfOtherIdentity`) can allow a low-privileged principal to act on behalf of users to sensitive services, including Tier 0 services, enabling privilege escalation and lateral movement.

Common root causes:
- Delegation configured without strict service scoping.
- RBCD set by teams without understanding the security descriptor semantics.
- Computer object ACLs allowing unintended principals to edit delegation configuration.",
        DetectionGuidance = @"Required directory attributes/data:
- `msDS-AllowedToDelegateTo` (KCD target SPNs on the delegating principal)
- `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD security descriptor on the resource service account/computer)
- Principal ACLs on computer/service accounts (who can set/modify delegation)
- Tier classification of target SPNs/services

PowerShell detection:
```powershell
# KCD: find objects with msDS-AllowedToDelegateTo populated
Get-ADObject -LDAPFilter ""(msDS-AllowedToDelegateTo=*)"" -Properties msDS-AllowedToDelegateTo |
  Select-Object DistinguishedName, ObjectClass, @{n=""AllowedToDelegateTo"";e={$_.msDS-AllowedToDelegateTo}}

# RBCD: inspect msDS-AllowedToActOnBehalfOfOtherIdentity (security descriptor)
Get-ADComputer -Filter * -Properties msDS-AllowedToActOnBehalfOfOtherIdentity |
  Where-Object { $_.'msDS-AllowedToActOnBehalfOfOtherIdentity' } |
  Select-Object Name, DistinguishedName
```",
        RiskAndImpact = @"Security impact: Impersonation to services as arbitrary users; lateral movement; privilege escalation; persistence via delegated paths.

Tier implications:
- Tier 0: Delegation paths to Tier 0 SPNs (or Tier 0 management interfaces) are high-risk and can become forest compromise paths.
- Tier 1/2: Enables lateral movement across server fleets and often leads to Tier 0 via service impersonation or credential theft.

Business impact: Compromise of critical services, identity systems, and administrative infrastructure.",
        ValidationSteps = @"- Confirm that delegation lists and RBCD ACEs contain only approved principals and target SPNs.
- Test application flows requiring delegation (double-hop scenarios) under least privilege.
- Re-run detection queries; confirm no delegation paths to Tier 0 SPNs exist.",
        AdditionalReferences = new[]
        {
            "https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview",
            "https://learn.microsoft.com/windows/win32/adschema/a-msds-allowedtodelegateto",
            "https://learn.microsoft.com/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity",
            "https://learn.microsoft.com/powershell/scripting/security/remoting/ps-remoting-second-hop",
            "https://attack.mitre.org/techniques/T1558/",
            "https://attack.mitre.org/techniques/T1550/003/"
        }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Audit all constrained delegation entries to ensure only required SPNs are present, enforce service isolation, and prefer resource-based delegation with strict ACLs. Remove obsolete delegation targets and monitor for unauthorized writes to msDS-AllowedToActOnBehalfOfOtherIdentity.",
            TechnicalBackground = "Misconfigured constrained delegation can allow attackers to impersonate arbitrary users to specific services. Resource-based delegation entries on Tier 0 assets can grant persistent backdoors.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/kerberos/service-for-user-and-resource-based-constrained-delegation-overview"
        };

        if (users.Count == 0)
        {
            return result.NoData("account data");
        }

        var flagged = users
            .Where(u => u.Enabled && (u.DelegationTargets.Count > 0 || u.HasResourceBasedDelegation))
            .OrderByDescending(u => u.DelegationTargets.Count)
            .ThenBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (flagged.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No user account has constrained or resource-based delegation configured.";
            return result;
        }

        result.ListAllObjects(flagged.Select(a => a.SamAccountName));
        foreach (var account in flagged.Take(20))
        {
            var detail = $"{account.SamAccountName}";
            if (account.DelegationTargets.Count > 0)
            {
                var targets = account.DelegationTargets.Take(3).ToArray();
                detail += $" DelegationTargets: {string.Join(", ", targets)}";
                if (account.DelegationTargets.Count > 3)
                {
                    detail += ", ...";
                }
            }

            if (account.HasResourceBasedDelegation)
            {
                detail += " [Resource-based delegation]";
            }

            if (account.TrustedToAuthForDelegation)
            {
                detail += " [Protocol transition enabled]";
            }

            result.AddFindingDetail(detail);
        }

        if (flagged.Count > 20)
        {
            result.AddFindingDetail($"... {flagged.Count - 20} additional delegation principals truncated");
        }

        // CVSS 9.9 * 10 = 99 base risk
        result.AffectedCount = flagged.Count;
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = (int)(Definition.CvssScore * 10);
        result.Summary = flagged.Count == 1
            ? "1 user account has constrained or resource-based delegation configured. Review the need and tighten the scope."
            : $"{flagged.Count} user accounts have constrained or resource-based delegation configured. Review the need and tighten the scope.";
        return result;
    }
}
