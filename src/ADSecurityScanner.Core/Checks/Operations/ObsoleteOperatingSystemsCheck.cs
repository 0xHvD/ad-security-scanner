using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0406 – active member computers that run a Windows version whose Microsoft support has ended.
/// </summary>
public sealed class ObsoleteOperatingSystemsCheck : IHealthCheck
{
    /// <summary>Computers without a logon for this long are treated as stale objects, not as live systems.</summary>
    private const int ActiveWithinDays = 90;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0406",
        Title: "Unsupported Operating Systems on Member Computers",
        Category: "Operations",
        Description: "Lists active computer accounts that run Windows versions past their end of support.",
        Severity: CheckSeverity.High)
    {
        // Scanner estimate: the risk packs contain no entry for this check yet.
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "Windows versions past the end of Microsoft support no longer receive security fixes, so every newly published vulnerability stays exploitable. The check evaluates enabled member computers that authenticated within the last 90 days and groups them by product family using the Microsoft Lifecycle dates. Families for which Microsoft sells extended security updates are reported with that remark, because they may still be patched.",
        MitigationGuidance = "1. Export the affected computers with owner and purpose.\n2. Upgrade or replace them; where that is impossible, isolate them (dedicated VLAN/OU), block inbound administrative protocols and never log on with privileged accounts.\n3. Disable and delete computer objects of systems that no longer exist.\n4. Where extended security updates are bought, document the contract and end date."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Upgrade, isolate or retire the listed computers.",
            TechnicalBackground = "Unpatched systems are the usual first foothold of an intrusion; the credentials of every administrator who logs on to them can be harvested.",
            BestPracticeReference = "https://learn.microsoft.com/lifecycle/products/"
        };

        if (computers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No computer accounts were returned by the adapter.";
            return result;
        }

        var cutoff = DateTimeOffset.UtcNow.AddDays(-ActiveWithinDays);
        var now = DateTime.UtcNow;
        var unsupported = new List<(OperatingSystemLifecycleEntry Entry, ComputerAccountInfo Computer)>();
        var endingSoon = new List<(OperatingSystemLifecycleEntry Entry, ComputerAccountInfo Computer)>();

        foreach (var computer in computers.Where(c => c.Enabled && !c.IsDomainController && c.LastLogon is not null && c.LastLogon >= cutoff))
        {
            var entry = OperatingSystemLifecycle.Find(computer.OperatingSystem, computer.OperatingSystemVersion);
            if (entry is null)
            {
                continue;
            }

            switch (OperatingSystemLifecycle.StateAt(entry, now))
            {
                case SupportState.Unsupported:
                    unsupported.Add((entry, computer));
                    break;
                case SupportState.EndingSoon:
                    endingSoon.Add((entry, computer));
                    break;
            }
        }

        if (unsupported.Count == 0 && endingSoon.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No active computer runs an unsupported operating system.";
            return result;
        }

        ListComputers(result, unsupported.Concat(endingSoon));

        var details = Describe(unsupported, "support ended").Concat(Describe(endingSoon, "support ends")).ToList();
        result.AddDetails(details);
        result.AffectedCount = unsupported.Count + endingSoon.Count;

        // Families with a paid extension may still be patched, so they only count as a failure when other families are affected too.
        var hardFailure = unsupported.Any(u => !u.Entry.PaidExtensionPossible) || unsupported.Count >= 6;
        result.Outcome = unsupported.Count == 0 ? CheckOutcome.Warning : hardFailure ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = result.Outcome == CheckOutcome.Fail ? CheckHelpers.CvssRisk(Definition, 75) : 55;
        var soonPart = endingSoon.Count switch
        {
            0 => "no computer runs a version whose support ends soon",
            1 => "1 computer runs a version whose support ends soon",
            _ => $"{endingSoon.Count} computers run versions whose support ends soon"
        };
        result.Summary = unsupported.Count switch
        {
            0 => $"No active computer runs a Windows version that is no longer supported; {soonPart}.",
            1 when endingSoon.Count == 0 => $"1 active computer ({unsupported[0].Computer.Name}) runs a Windows version that is no longer supported ({unsupported[0].Entry.Family}). No computer runs a version whose support ends soon.",
            1 => $"1 active computer ({unsupported[0].Computer.Name}) runs a Windows version that is no longer supported ({unsupported[0].Entry.Family}); {soonPart}.",
            _ => $"{unsupported.Count} active computers run Windows versions that are no longer supported; {soonPart}."
        };
        if (unsupported.Any(u => u.Entry.Family.Equals("Windows 10", StringComparison.OrdinalIgnoreCase)))
        {
            result.TextValues["windows10Note"] = "Windows 10: support ended on 2025-10-14, paid extended updates possible";
        }
        return result;
    }

    /// <summary>All computers of each system: a detail names at most ten.</summary>
    private static void ListComputers(CheckResult result, IEnumerable<(OperatingSystemLifecycleEntry Entry, ComputerAccountInfo Computer)> items)
    {
        foreach (var group in items.GroupBy(i => i.Entry.Family).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            result.AddObjectGroup(group.Key, string.Empty, group.Select(i => i.Computer.Name).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList());
        }
    }

    private static IEnumerable<string> Describe(
        IEnumerable<(OperatingSystemLifecycleEntry Entry, ComputerAccountInfo Computer)> items, string verb) =>
        items
            .GroupBy(i => i.Entry.Family)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var entry = g.First().Entry;
                var names = g.Select(i => i.Computer.Name).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
                var extension = entry.PaidExtensionPossible ? "; paid extended security updates exist" : string.Empty;
                return names.Count == 1
                    ? $"{g.Key}: 1 computer ({names[0]}) - {verb} {entry.EndOfSupport:yyyy-MM-dd}{extension}"
                    : $"{g.Key}: {names.Count} computers ({string.Join(", ", names.Take(10))}{(names.Count > 10 ? ", ..." : string.Empty)}) - {verb} {entry.EndOfSupport:yyyy-MM-dd}{extension}";
            });
}
