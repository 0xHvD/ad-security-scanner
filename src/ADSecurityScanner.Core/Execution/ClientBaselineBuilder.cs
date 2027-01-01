using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>A Windows 11 feature update and the build number of its operating system.</summary>
public sealed record WindowsBuild(int Build, string Release);

/// <summary>
/// Evaluates a workstation baseline (the CIS Windows 11 Benchmark) for the Windows 11 computers of the domain. The policy that applies
/// to a computer depends on the OU it is in, so every build is evaluated for each OU that holds computers of that build and the
/// results are merged: a setting is only compliant when it is compliant in every OU.
/// </summary>
public static partial class ClientBaselineBuilder
{
    /// <summary>The Windows 11 releases covered, by build number (<c>operatingSystemVersion</c> "10.0 (22631)").</summary>
    public static IReadOnlyList<WindowsBuild> Windows11Builds { get; } = new WindowsBuild[]
    {
        new(22621, "22H2"), new(22631, "23H2"), new(26100, "24H2"), new(26200, "25H2"), new(26300, "26H2")
    };

    /// <summary>First build of Windows 11 (21H2). Windows 11 computers can report "Windows 10" as operating system in older schemas.</summary>
    private const int FirstWindows11Build = 22000;

    [GeneratedRegex(@"\((\d{4,6})\)")]
    private static partial Regex BuildPattern();

    public static int? BuildOf(ComputerAccountInfo computer) =>
        computer.OperatingSystemVersion is { } version && BuildPattern().Match(version) is { Success: true } m && int.TryParse(m.Groups[1].Value, out var build) ? build : null;

    public static bool IsWindows11(ComputerAccountInfo computer) =>
        computer.Enabled && !computer.IsDomainController && !computer.IsReplicationConflict
        && computer.OperatingSystem is { } os && os.StartsWith("Windows", StringComparison.OrdinalIgnoreCase) && !os.Contains("Server", StringComparison.OrdinalIgnoreCase)
        && (os.Contains("Windows 11", StringComparison.OrdinalIgnoreCase) || BuildOf(computer) >= FirstWindows11Build);

    /// <summary>Windows 11 computers whose build is not one of <see cref="Windows11Builds"/> (for example 21H2): no baseline is assessed for them.</summary>
    public static int CountUncovered(IEnumerable<ComputerAccountInfo> computers) =>
        computers.Count(c => IsWindows11(c) && !Windows11Builds.Any(b => b.Build == BuildOf(c)));

    /// <summary>One report per Windows 11 build that has computers; empty when there are none.</summary>
    public static IReadOnlyList<BaselineReport> Build(BaselineBenchmark benchmark, PolicySettingsSnapshot policy, DomainInfo domain, IEnumerable<ComputerAccountInfo> computers,
        ADSecurityScanner.Core.Exceptions.RiskExceptionList? exceptions = null)
    {
        var windows11 = computers.Where(IsWindows11).ToList();
        var reports = new List<BaselineReport>();
        foreach (var build in Windows11Builds.OrderByDescending(b => b.Build))
        {
            var members = windows11.Where(c => BuildOf(c) == build.Build).ToList();
            if (members.Count == 0)
            {
                continue;
            }

            var targets = members
                .GroupBy(c => ContainerOf(c.DistinguishedName, policy.DomainDn), StringComparer.OrdinalIgnoreCase)
                .Select(g => new BaselineTarget(g.Key, g.Count()))
                .OrderByDescending(t => t.ComputerCount).ThenBy(t => t.ContainerDn, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var perTarget = targets.Select(t => (Target: t, Report: BaselineEvaluator.Evaluate(benchmark, policy, domain, policy.ChainTo(t.ContainerDn), exceptions))).ToList();
            reports.Add(Merge(benchmark, perTarget, $"Windows 11 {build.Release}", $"{benchmark.Id}-{build.Release.ToLowerInvariant()}", policy));
        }

        return reports;
    }

    /// <summary>The container of a computer: its distinguished name without the first element.</summary>
    internal static string ContainerOf(string? distinguishedName, string fallback)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName))
        {
            return fallback;
        }

        var comma = distinguishedName.IndexOf(',');
        return comma < 0 ? fallback : distinguishedName[(comma + 1)..];
    }

    private static BaselineReport Merge(BaselineBenchmark benchmark, List<(BaselineTarget Target, BaselineReport Report)> perTarget, string label, string id, PolicySettingsSnapshot policy)
    {
        var results = new List<BaselineResult>();
        for (var i = 0; i < benchmark.Settings.Count; i++)
        {
            var all = perTarget.Select(x => (x.Target, Result: x.Report.Results[i])).ToList();
            var worstRank = all.Min(x => Rank(x.Result.Status));
            var worst = all.Where(x => Rank(x.Result.Status) == worstRank).ToList();
            var first = worst[0].Result;
            // when OUs differ, say how many are not as good
            var note = all.Count > 1 && all.Any(x => x.Result.Status != first.Status || x.Result.Actual != first.Actual)
                ? $" ({worst.Count} of {all.Count} OUs, for example {ShortName(worst[0].Target.ContainerDn)})"
                : string.Empty;
            results.Add(first with { Actual = first.Actual + note });
        }

        return new BaselineReport
        {
            BenchmarkId = id,
            Benchmark = benchmark.Name,
            Label = label,
            Targets = perTarget.Select(x => x.Target).ToList(),
            Source = benchmark.Source,
            Results = results,
            UnreadableGpoCount = policy.UnreadableGpoCount
        };
    }

    private static int Rank(BaselineStatus status) => status switch
    {
        BaselineStatus.Deviates => 0,
        BaselineStatus.NotConfigured => 1,
        BaselineStatus.NotAssessable => 2,
        BaselineStatus.Accepted => 3,
        BaselineStatus.DefaultCompliant => 4,
        _ => 5
    };

    /// <summary>"OU=Clients,OU=Berlin,DC=x,DC=y" becomes "Berlin/Clients".</summary>
    public static string ShortName(string distinguishedName)
    {
        var parts = distinguishedName.Split(',').Where(p => p.StartsWith("OU=", StringComparison.OrdinalIgnoreCase) || p.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            .Select(p => p[3..]).Reverse().ToList();
        return parts.Count == 0 ? distinguishedName : string.Join('/', parts);
    }
}
