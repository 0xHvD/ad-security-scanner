using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0902 — detects GPOs that grant broad principals local administrator rights.
/// </summary>
public sealed class LocalAdminAbuseViaGpoCheck : IHealthCheck
{
    private static bool IsTierZeroPrincipal(string member)
    {
        var name = member[(member.LastIndexOf('\\') + 1)..].Trim();
        return PolicyAccounts.IsDomainGroup(member, 512) || PolicyAccounts.IsDomainGroup(member, 519) || PolicyAccounts.IsDomainGroup(member, 518)
               || name.Equals("Administrators", StringComparison.OrdinalIgnoreCase)
               || name.Equals("Domain Controllers", StringComparison.OrdinalIgnoreCase)
               || name.Contains("tier0", StringComparison.OrdinalIgnoreCase)
               || name.Contains("tier 0", StringComparison.OrdinalIgnoreCase);
    }

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0902",
        Title: "Local Admin Abuse via GPO",
        Category: "Group Policy",
        Description: "Identifies GPO-driven local Administrators membership that grants broad groups or cross-tier users elevated rights.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var gpos = await adapter.GetGroupPolicyObjectsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Replace broad local administrator assignments with tier-scoped admin groups, enforce deterministic membership via Restricted Groups, and ensure helpdesk groups do not span tiers. Deploy Windows LAPS so local admin creds remain unique.",
            TechnicalBackground = "GPOs that add large user groups (for example Domain Users) to local Administrators or RDP groups enable attackers to compromise any member and immediately gain local admin rights across many systems.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/restricted-groups"
        };

        if (gpos.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group policy metadata was not available from the adapter.";
            return result;
        }

        var findings = new List<(GroupPolicyObject gpo, LocalGroupPolicyAction action, string member, bool crossTier)>();

        foreach (var gpo in gpos)
        {
            foreach (var action in gpo.LocalGroupActions)
            {
                // a hardening item that removes a member is the opposite of an assignment
                if (!action.AffectsLocalAdministrators || action.Members.Count == 0 || action.ActionType == LocalGroupActionType.Remove)
                {
                    continue;
                }

                foreach (var member in action.Members)
                {
                    var isBroad = PolicyAccounts.IsBroad(member);

                    // on Tier 0 only a principal that is not itself Tier 0 crosses the boundary
                    var crossTier = action.TargetTier switch
                    {
                        AdministrativeTier.Tier0 => !IsTierZeroPrincipal(member),
                        AdministrativeTier.Tier1 => member.Contains("tier2", StringComparison.OrdinalIgnoreCase),
                        _ => false
                    };

                    if (isBroad || crossTier)
                    {
                        findings.Add((gpo, action, member, crossTier));
                    }
                }
            }
        }

        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "No GPO-driven local administrator assignments for broad groups were found.";
            return result;
        }

        result.AffectedCount = findings.Count;
        foreach (var finding in findings.Take(25))
        {
            var tier = finding.action.TargetTier == AdministrativeTier.Unknown
                ? "Unknown tier"
                : finding.action.TargetTier.ToString();
            var scope = string.IsNullOrWhiteSpace(finding.action.Scope) ? "unspecified scope" : finding.action.Scope;
            var reason = finding.crossTier ? "cross-tier assignment" : "broad principal";
            var detail =
                $"{finding.gpo.Name} → {finding.action.GroupName} ({tier}, {scope}) adds {finding.member} ({reason})";
            result.AddFindingDetail(detail);
        }

        if (findings.Count > 25)
        {
            result.AddFindingDetail($"... {findings.Count - 25} additional assignments truncated");
        }

        var tierZeroExposure = findings.Any(f => f.action.TargetTier == AdministrativeTier.Tier0);
        var tierOneExposure = findings.Any(f => f.action.TargetTier == AdministrativeTier.Tier1);
        result.Outcome = tierZeroExposure || tierOneExposure ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = tierZeroExposure ? 95 : tierOneExposure ? 85 : 65;
        result.Summary = tierZeroExposure
            ? $"{findings.Count} local administrator assignments include Tier 0 systems."
            : tierOneExposure
                ? $"{findings.Count} local administrator assignments expose Tier 1 servers."
                : $"{findings.Count} local administrator assignments grant broad Tier 2 access.";

        return result;
    }
}

