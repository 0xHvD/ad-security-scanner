using System.Globalization;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainController;

/// <summary>AD-0627 – domain controllers that were not restarted for a long time. A monthly Windows update takes effect only after a restart.</summary>
public sealed class DcRestartCheck : IHealthCheck, IRequiresActiveProbe
{
    /// <summary>One monthly update cycle (at most 35 days between two releases) and about ten days to install it.</summary>
    internal const int WarningDays = 45;

    /// <summary>One quarter and about ten days: even with hotpatching, Microsoft plans a baseline update with a restart every three months.</summary>
    internal const int FailureDays = 100;

    public string ProbeDescription => "reads the last restart of the domain controllers over WMI";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0627",
        Title: "Domain Controllers Not Restarted for a Long Time",
        Category: "Domain Controller Health",
        Description: "Reads the last restart of every domain controller and reports those that have been running for more than 45 days.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.3m,
        MitreAttackTechniques = new[] { "T1210", "T1068" },
        ExtendedDescription = "Windows replaces files that are in use only during a restart. A domain controller that has not been restarted since an update was installed still runs the old, vulnerable code. A long uptime is therefore a sign of missing or ineffective updates.",
        MitigationGuidance = "Set up a monthly maintenance window for the domain controllers after the Microsoft release day. Restart them one after the other, and check replication and the logon services before the next one."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Restart the listed domain controllers one after the other in a maintenance window and include the restart in the monthly update process.",
            TechnicalBackground = "The last restart is LastBootUpTime of the WMI class Win32_OperatingSystem. More than 45 days is a warning (one monthly update cycle and about ten days to install it), more than 100 days is a finding (one quarter and about ten days).",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/get-started/hotpatch"
        };

        var all = await adapter.GetDomainControllerMaintenanceAsync(cancellationToken);
        var readable = all.Where(d => d is { IsKnown: true, LastRestart: not null }).ToList();
        if (readable.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The last restart of the domain controllers could not be read (WMI).";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var dc in readable.OrderBy(d => d.LastRestart))
        {
            var days = (int)(DateTimeOffset.UtcNow - dc.LastRestart!.Value).TotalDays;
            if (days > WarningDays)
            {
                (days > FailureDays ? failures : warnings).Add($"{dc.Name}: last restart on {dc.LastRestart.Value.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}, {days} days ago");
            }
        }

        var old = failures.Count + warnings.Count;
        foreach (var dc in all.Except(readable).OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add($"{dc.Name}: the last restart could not be read, the controller was not assessed");
            result.Assessment = CheckAssessment.Partial;
        }

        return result.Conclude(failures, warnings, "All domain controllers were restarted within the last 45 days.",
            (_, _) => $"Domain controllers without a restart for more than 45 days: {old}; not readable: {all.Count - readable.Count}.");
    }
}
