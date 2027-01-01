using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0305 – groups nested in privileged groups hide who is effectively privileged and push Tier 0 control to whoever
/// manages the nested group.
/// </summary>
public sealed class PrivilegedGroupNestingCheck : IHealthCheck
{
    /// <summary>Nesting in these groups gives Tier 0 control without any further step.</summary>
    private static readonly string[] TierZeroGroups = { "Domain Admins", "Enterprise Admins", "Schema Admins" };

    /// <summary>The built-in Administrators group contains these groups by design.</summary>
    private static readonly string[] DefaultAdministratorsNesting = { "Domain Admins", "Enterprise Admins" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0305",
        Title: "Nested Groups in Privileged Groups",
        Category: "Privileged Access",
        Description: "Detects groups that are members of privileged groups (Domain/Enterprise/Schema Admins, Administrators, operator groups, DnsAdmins).",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var groups = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Replace nested groups by direct, individually approved members, or reduce the nested group to a Tier 0 group whose owners and managers are Tier 0 as well. Review membership regularly.",
            TechnicalBackground = "Whoever can change the membership of a nested group controls the privileged group indirectly. Nesting also makes reviews incomplete because the effective membership is not visible in the privileged group itself.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models"
        };

        if (groups.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No privileged group data was returned by the adapter.";
            return result;
        }

        var tierZero = new List<string>();
        var other = new List<string>();
        var pairs = new List<(string Group, string Nested)>();
        foreach (var group in groups.Where(g => !g.IsInformational).OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var nested in group.NestedGroups)
            {
                if (string.Equals(group.Name, "Administrators", StringComparison.OrdinalIgnoreCase)
                    && DefaultAdministratorsNesting.Contains(nested, StringComparer.OrdinalIgnoreCase))
                {
                    continue;
                }

                var line = $"{group.Name} contains group {nested}";
                pairs.Add((group.Name, nested));
                (TierZeroGroups.Contains(group.Name, StringComparer.OrdinalIgnoreCase) || string.Equals(group.Name, "Administrators", StringComparison.OrdinalIgnoreCase)
                    ? tierZero
                    : other).Add(line);
            }
        }

        if (tierZero.Count == 0 && other.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No unexpected group nesting in privileged groups.";
            return result;
        }

        result.AddDetails(tierZero.Concat(other).ToList());
        result.Outcome = tierZero.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = tierZero.Count > 0 ? CheckHelpers.CvssRisk(Definition, 85) : 55;
        result.Summary = pairs.Count == 1
            ? $"The group {pairs[0].Nested} is a member of the group {pairs[0].Group}."
            : tierZero.Count == 1
                ? $"1 nested group in Tier 0 groups and {other.Count} in other privileged groups."
                : $"{tierZero.Count} nested groups in Tier 0 groups and {other.Count} in other privileged groups.";
        return result;
    }
}
