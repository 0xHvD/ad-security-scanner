using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0302 – Account, Server and Print Operators should be empty. Their historic delegation rights (creating accounts,
/// logging on to and administering domain controllers, loading drivers) are broader than any modern tiering model needs.
/// </summary>
public sealed class OperatorGroupsMembershipCheck : IHealthCheck
{
    private static readonly string[] OperatorGroups = { "Account Operators", "Server Operators", "Print Operators" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0302",
        Title: "Built-in Operator Groups Populated",
        Category: "Privileged Access",
        Description: "Detects members (including nested members) in the Account Operators, Server Operators and Print Operators groups.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var groups = (await adapter.GetPrivilegedGroupsAsync(cancellationToken)).Find(OperatorGroups).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Empty the operator groups and delegate the individual tasks (reset passwords, manage printers, service control) with scoped permissions instead. Keep a member only with a documented justification and compensating monitoring.",
            TechnicalBackground = "Account Operators can modify most user and group objects, Server Operators can log on locally to domain controllers, change services and back up/restore files, and Print Operators can load drivers on domain controllers. Each of these paths leads to Tier 0.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory"
        };

        if (groups.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No operator group data was returned by the adapter.";
            return result;
        }

        var details = groups
            .Where(g => g.EffectiveUsers.Count > 0 || g.DirectMembers.Count > 0)
            .SelectMany(g => g.EffectiveUsers.Select(u => $"{g.Name}: {u.SamAccountName}")
                .Concat(CheckHelpers.OtherMembers(g).Select(m => $"{g.Name}: {m}"))
                .Concat(g.NestedGroups.Select(n => $"{g.Name}: {n} (nested group)")))
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (details.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The Account, Server and Print Operators groups are empty.";
            return result;
        }

        result.AddDetails(details);
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 91);
        result.Summary = details.Count == 1 ? "1 member in built-in operator groups." : $"{details.Count} members in built-in operator groups.";
        return result;
    }
}
