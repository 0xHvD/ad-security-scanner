using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0701 – detects accounts configured for unconstrained Kerberos delegation.
/// </summary>
public sealed class UnconstrainedDelegationCheck : IHealthCheck
{
    private static readonly string[] TierZeroGroups =
    {
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Administrators"
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0701",
        Title: "Unconstrained Kerberos Delegation Enabled (TRUSTED_FOR_DELEGATION)",
        Category: "Account Security",
        Description: "Identifies accounts trusted for unconstrained delegation (TRUSTED_FOR_DELEGATION), which allow attackers to harvest delegated tickets if compromised.",
        Severity: CheckSeverity.High)
    {

        CvssScore = 8.5m,
        CvssVector = "AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",
        MitreAttackTechniques = new[] { "T1558", "T1550.003" },
        ExtendedDescription = @"Unconstrained delegation allows a service or computer to obtain and reuse delegated Kerberos credentials broadly. When an account is trusted for delegation (unconstrained), it can receive a client's delegated credentials and potentially use them to access other services. If an attacker compromises a system/service configured for unconstrained delegation, they can harvest delegated tickets (including high-privilege tickets) and pivot rapidly.

Common root causes:
- Legacy application patterns (multi-tier apps) configured before constrained delegation existed.
- Convenience configurations for 'double hop' scenarios without proper tier boundaries.
- Poor tier segmentation where Tier 0 identities authenticate to unconstrained delegation hosts.",
        DetectionGuidance = @"Required directory attributes/data:
- userAccountControl (flag TRUSTED_FOR_DELEGATION = 524288)
- Object type (computer vs user/service account)
- Tier classification of the delegated host and principals authenticating to it

LDAP filters:
Computers: (&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))
Users: (&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=524288))",
        RiskAndImpact = @"Security impact: Ticket theft, credential replay (Pass-the-Ticket), lateral movement, potential privilege escalation.

Tier implications:
- Tier 0: Unconstrained delegation on or accessed by Tier 0 is a critical path to forest compromise.
- Tier 1/2: Enables lateral movement; can escalate to Tier 0 via credential harvesting.

Business impact: Full domain compromise, data breach, service disruption, ransomware propagation.",
        ValidationSteps = @"1. Enumerate all accounts with TRUSTED_FOR_DELEGATION flag
2. Identify which Tier 0 accounts authenticate to these systems
3. Remove unconstrained delegation where not absolutely required
4. Migrate to constrained or resource-based constrained delegation
5. Verify Tier 0 accounts cannot be delegated (Account is sensitive flag)
6. Monitor delegation-related Kerberos events",
        AdditionalReferences = new[]
        {
            "https://attack.mitre.org/techniques/T1558/",
            "https://attack.mitre.org/techniques/T1550/003/",
            "https://learn.microsoft.com/windows-server/security/kerberos/kerberos-delegation-overview"
        }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUsersWithNestedGroupsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Remove unconstrained delegation from service accounts. Where delegation is required, use constrained delegation or resource-based constrained delegation with minimal scope. Harden Tier 0 accounts by prohibiting delegation.",
            TechnicalBackground = "Unconstrained delegation lets a service reuse delegated credentials for any service. If such a service is compromised, attackers can steal Kerberos tickets (including Tier 0) leading to full domain compromise.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview"
        };

        if (users.Count == 0)
        {
            return result.NoData("account data");
        }

        var flagged = users
            .Where(u => u.Enabled && u.TrustedForDelegation)
            .OrderByDescending(IsTierZero)
            .ThenBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (flagged.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No user account with unconstrained delegation was found.";
            return result;
        }

        result.ListAllObjects(flagged.Select(a => a.SamAccountName));
        foreach (var account in flagged.Take(20))
        {
            var detail = $"{account.SamAccountName} (SPNs: {FormatSpns(account)})";
            if (IsTierZero(account))
            {
                detail += " [Tier 0 exposure]";
            }

            result.AddFindingDetail(detail);
        }

        if (flagged.Count > 20)
        {
            result.AddFindingDetail($"... {flagged.Count - 20} additional accounts truncated");
        }

        var tierZeroExposure = flagged.Any(IsTierZero);
        result.AffectedCount = flagged.Count;
        result.Outcome = tierZeroExposure ? CheckOutcome.Fail : CheckOutcome.Warning;
        // CVSS 8.5 * 10 = 85 for Tier 0, reduced to 70 for Tier 1/2
        result.RiskScore = tierZeroExposure ? (int)(Definition.CvssScore * 10) : 70;
        result.Summary = tierZeroExposure
            ? flagged.Count == 1 ? "1 user account allows unconstrained delegation and exposes Tier 0." : $"{flagged.Count} user accounts allow unconstrained delegation, including Tier 0 exposure."
            : flagged.Count == 1 ? "1 user account allows unconstrained delegation." : $"{flagged.Count} user accounts allow unconstrained delegation.";
        return result;
    }

    private static bool IsTierZero(UserAccountInfo account) =>
        account.GroupMembership.Any(group =>
            TierZeroGroups.Contains(CheckHelpers.GroupName(group), StringComparer.OrdinalIgnoreCase));

    private static string FormatSpns(UserAccountInfo account)
    {
        if (account.ServicePrincipalNames.Count == 0)
        {
            return "none";
        }

        var items = account.ServicePrincipalNames.Take(2).ToArray();
        return items.Length == account.ServicePrincipalNames.Count
            ? string.Join(", ", items)
            : $"{string.Join(", ", items)}, ...";
    }
}
