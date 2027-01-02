using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainController;

/// <summary>
/// Implements AD-0603 - validates whether domain controllers have healthy replication status.
/// </summary>
public sealed class DcReplicationStatusCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "queries the replication neighbours of every domain controller over RPC";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0603",
        Title: "Domain Controller Replication Status",
        Category: "Domain Controller Health",
        Description: "Ensures that Active Directory replication has no outstanding errors.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var replicationStates = await adapter.GetDomainControllerReplicationStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Review the replication partners for affected domain controllers using repadmin /showrepl. Resolve connectivity, DNS, or authentication issues, then force replication.",
            TechnicalBackground = "Active Directory relies on multi-master replication. Persistent replication failures lead to divergent directory data and operational instability.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/replication/monitor-active-directory-replication"
        };

        if (replicationStates.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No domain controllers were returned by the directory adapter.";
            return result;
        }

        var unknown = replicationStates.Where(dc => !dc.IsKnown).ToList();
        foreach (var controller in unknown)
        {
            result.AddFindingDetail($"{controller.Name}: {controller.Detail ?? "the replication state could not be read"}");
        }

        if (unknown.Count == replicationStates.Count)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The replication state could not be read from any domain controller.";
            return result;
        }

        if (unknown.Count > 0)
        {
            result.Assessment = CheckAssessment.Partial;
        }

        var unhealthyControllers = replicationStates.Where(dc => dc.IsKnown && dc.HasReplicationErrors).ToList();

        if (unhealthyControllers.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = unknown.Count == 0
                ? "All domain controllers report healthy replication."
                : $"No replication errors on the domain controllers that could be read ({replicationStates.Count - unknown.Count} of {replicationStates.Count}).";
            return result;
        }

        foreach (var controller in unhealthyControllers)
        {
            var detail = $"{controller.Name}: replication error detected ({controller.Detail ?? "no additional details"}).";
            result.AddFindingDetail(detail);
        }

        // more than half of the controllers failing is an outage of the replication topology, fewer is a degraded one
        var majority = unhealthyControllers.Count * 2 > replicationStates.Count - unknown.Count;
        result.AffectedCount = unhealthyControllers.Count;
        result.Outcome = majority ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = majority ? 95 : 70;
        result.Summary = unhealthyControllers.Count == replicationStates.Count
            ? "Replication failures detected on all domain controllers."
            : $"Replication issues found on {unhealthyControllers.Count} of {replicationStates.Count} domain controllers.";

        return result;
    }
}
