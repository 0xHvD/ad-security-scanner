using System.Globalization;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainController;

/// <summary>AD-0628 – domain controllers without the current monthly Windows updates, measured by the day of the last installation.</summary>
public sealed class DcUpdateCheck : IHealthCheck, IRequiresActiveProbe
{
    /// <summary>Time to test and install a monthly update before it counts as missing.</summary>
    internal const int GraceDays = 14;

    public string ProbeDescription => "reads the installed updates of the domain controllers over WMI";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0628",
        Title: "Current Updates Missing on Domain Controllers",
        Category: "Domain Controller Health",
        Description: "Compares the last update installation of every domain controller with the monthly release days of Microsoft.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.1m,
        MitreAttackTechniques = new[] { "T1210", "T1068" },
        ExtendedDescription = "Microsoft publishes the security updates on the second Tuesday of each month. From that day on, attackers can compare the old and the new files and build an attack on the closed vulnerabilities. A domain controller without these updates puts the whole domain at risk.",
        MitigationGuidance = "Install the monthly cumulative update on all domain controllers within 14 days after its release, first on one controller and then on the others. Monitor the installation centrally and restart the controllers afterwards."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Install the current cumulative update on the listed domain controllers, restart them and find out why the update process did not reach them.",
            TechnicalBackground = "The installed updates come from the WMI class Win32_QuickFixEngineering. An update counts as missing when nothing was installed since a release day (second Tuesday of the month) that is at least 14 days ago. One missed release day is a warning, two or more are a finding.",
            BestPracticeReference = "https://learn.microsoft.com/windows/deployment/update/release-cycle"
        };

        var all = await adapter.GetDomainControllerMaintenanceAsync(cancellationToken);
        var readable = all.Where(d => d is { IsKnown: true, LastUpdate: not null }).ToList();
        if (readable.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The installed updates of the domain controllers could not be read (WMI).";
            return result;
        }

        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var dc in readable.OrderBy(d => d.LastUpdate))
        {
            var missed = MissedReleases(dc.LastUpdate!.Value, today);
            if (missed > 0)
            {
                (missed > 1 ? failures : warnings).Add(
                    $"{dc.Name}: last update on {dc.LastUpdate.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)} ({string.Join(", ", dc.Updates)}), monthly releases missed since then: {missed}");
            }
        }

        var old = failures.Count + warnings.Count;
        foreach (var dc in all.Except(readable).OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add($"{dc.Name}: the installed updates could not be read, the controller was not assessed");
            result.Assessment = CheckAssessment.Partial;
        }

        return result.Conclude(failures, warnings, "All domain controllers have installed updates since the last monthly release that is due.",
            (_, _) => $"Domain controllers without current updates: {old}; not readable: {all.Count - readable.Count}.");
    }

    /// <summary>The release days after the last installation that are at least <see cref="GraceDays"/> days ago.</summary>
    internal static int MissedReleases(DateOnly lastUpdate, DateOnly today)
    {
        var missed = 0;
        for (var month = new DateOnly(lastUpdate.Year, lastUpdate.Month, 1); month <= today; month = month.AddMonths(1))
        {
            var release = month.AddDays(((int)DayOfWeek.Tuesday - (int)month.DayOfWeek + 7) % 7 + 7);
            if (release > lastUpdate && release.AddDays(GraceDays) <= today)
            {
                missed++;
            }
        }

        return missed;
    }
}
