using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Scoring;

namespace ADSecurityScanner.Core.History;

/// <summary>What happened to a check between the runs, seen from the current run.</summary>
public enum TrendState
{
    /// <summary>Open now; no earlier run assessed this check (it is new in the tool, or earlier runs could not assess it).</summary>
    NewCheck,

    /// <summary>Open now; it was fine in the previous run.</summary>
    New,

    /// <summary>Open now and in the previous run.</summary>
    Persistent,

    /// <summary>Open now; it had been fixed before and came back.</summary>
    Regressed,

    /// <summary>Fine now; it was open in the previous run.</summary>
    Resolved,

    /// <summary>Now an accepted risk (exceptions file); it was open in the previous run or is accepted since before.</summary>
    Accepted,

    /// <summary>Fine now and in the previous run, or not assessable now.</summary>
    Unchanged
}

/// <summary>
/// The history of one check. <c>OpenSince</c> is the completion time of the first run of the current streak of open runs (<c>null</c> when
/// the check is not open); <c>SinceIsLowerBound</c> says that the streak reaches back to the oldest run that assessed the check, so it may
/// have been open longer; <c>RunsOpen</c> counts the consecutive open runs including the current one; <c>DaysOpen</c> is the number of
/// calendar days from <c>OpenSince</c> to the current run; <c>SlaDays</c> is the target time to fix for the severity
/// (<see cref="TimelineMethod.SlaDays"/>); <c>Overdue</c> means that <c>DaysOpen</c> exceeds it.
/// </summary>
public sealed record FindingTrend(string Id, TrendState State, DateTimeOffset? OpenSince, bool SinceIsLowerBound, int RunsOpen, int DaysOpen, int? SlaDays, bool Overdue);

/// <summary>One run on the timeline, rated by the current scoring model. <c>RawIndex</c> is the weighted index before the critical cap.</summary>
public sealed record TimelinePoint(DateTimeOffset At, int Index, int RawIndex, int? RecordedIndex, int OpenFindings, int CriticalFailures, int Assessed, bool IsCurrent, IReadOnlyDictionary<string, int?> AreaIndex);

/// <summary>
/// Change from the previous run to the current one. <c>IndexNow</c> and <c>IndexBefore</c> are the indices of the two runs over the
/// <c>CommonChecks</c> that both runs assessed; the lists hold check ids by what happened to them (<see cref="TrendState"/>).
/// </summary>
public sealed record TimelineChange(
    RunSnapshot Previous,
    int IndexNow,
    int IndexBefore,
    int CommonChecks,
    IReadOnlyList<string> New,
    IReadOnlyList<string> Regressed,
    IReadOnlyList<string> Resolved,
    IReadOnlyList<string> Persistent,
    IReadOnlyList<string> NewChecks)
{
    public int IndexChange => IndexNow - IndexBefore;
}

/// <summary>The fixed rules of the timeline (docs/TIMELINE.md).</summary>
public static class TimelineMethod
{
    /// <summary>
    /// Target time to fix a failed check, by severity: critical 14 days, high 30, medium 90, low 180. A warning gets twice as long.
    /// The targets are defaults that follow common vulnerability-management practice; they are not a standard.
    /// </summary>
    public static int SlaDays(CheckSeverity severity, CheckOutcome outcome) =>
        (severity switch { CheckSeverity.Critical => 14, CheckSeverity.High => 30, CheckSeverity.Medium => 90, _ => 180 }) * (outcome == CheckOutcome.Warning ? 2 : 1);

    /// <summary>Upper limits in days of the age groups of the open findings; everything above the last one is the final group.</summary>
    public static readonly int[] AgeLimits = { 30, 90 };
}

/// <summary>
/// The assessments over time. The current run and the earlier runs read from their findings files form a series; every run is re-scored
/// with the current scoring model and every check is followed from run to run. See docs/TIMELINE.md for the rules.
/// </summary>
public sealed class Timeline
{
    private Timeline(
        IReadOnlyList<RunSnapshot> runs,
        IReadOnlyList<TimelinePoint> points,
        IReadOnlyDictionary<string, FindingTrend> trends,
        TimelineChange? change,
        IReadOnlyList<int> fixTimes,
        IReadOnlyList<string> notes)
    {
        Runs = runs;
        Points = points;
        Trends = trends;
        Change = change;
        FixTimes = fixTimes;
        Notes = notes;
    }

    /// <summary>All runs of the series, oldest first; the current run is the last one.</summary>
    public IReadOnlyList<RunSnapshot> Runs { get; }

    public IReadOnlyList<TimelinePoint> Points { get; }

    /// <summary>The trend of every check that the current run assessed, by check id.</summary>
    public IReadOnlyDictionary<string, FindingTrend> Trends { get; }

    /// <summary><c>null</c> when there is no earlier run.</summary>
    public TimelineChange? Change { get; }

    /// <summary>Days between the first open run and the first fine run, for every fix that the runs show completely.</summary>
    public IReadOnlyList<int> FixTimes { get; }

    /// <summary>Files that were left out and why.</summary>
    public IReadOnlyList<string> Notes { get; }

    public bool HasHistory => Runs.Count > 1;

    public int? MedianDaysToFix => FixTimes.Count == 0 ? null : Median(FixTimes);

    public int Overdue => Trends.Values.Count(t => t.Overdue);

    /// <summary>Open checks by age: up to 30 days, 31 to 90 days, more than 90 days.</summary>
    public IReadOnlyList<int> AgeGroups
    {
        get
        {
            var groups = new int[TimelineMethod.AgeLimits.Length + 1];
            foreach (var trend in Trends.Values.Where(t => t.OpenSince is not null))
            {
                var group = Array.FindIndex(TimelineMethod.AgeLimits, limit => trend.DaysOpen <= limit);
                groups[group < 0 ? groups.Length - 1 : group]++;
            }

            return groups;
        }
    }

    public FindingTrend? TrendOf(string checkId) => Trends.GetValueOrDefault(checkId);

    /// <summary>Reads the documents of earlier runs (files or folders) and builds the timeline of this report.</summary>
    /// <exception cref="FileNotFoundException">A folder or file does not exist.</exception>
    public static Timeline For(AssessmentReport report, params string[] historyPaths)
    {
        var current = RunSnapshot.FromReport(report);
        return Build(current, RunHistory.Load(historyPaths, current));
    }

    public static Timeline Build(RunSnapshot current, HistoryLoad history)
    {
        var runs = history.Runs.OrderBy(r => r.At).Append(current).ToList();
        var points = runs.Select((run, i) => Point(run, i == runs.Count - 1)).ToList();

        var trends = new Dictionary<string, FindingTrend>(StringComparer.OrdinalIgnoreCase);
        var fixTimes = new List<int>();
        var ids = runs.SelectMany(r => r.Findings.Select(f => f.Id)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var id in ids)
        {
            // only the runs that assessed the check count: a run that could not read the data neither confirms nor closes a finding
            var series = runs
                .Select(r => (Run: r, Finding: r.Findings.FirstOrDefault(f => string.Equals(f.Id, id, StringComparison.OrdinalIgnoreCase))))
                .Where(x => x.Finding is { WasAssessed: true })
                .Select(x => (x.Run.At, Finding: x.Finding!))
                .ToList();
            CollectFixTimes(series, fixTimes);

            var now = current.Findings.FirstOrDefault(f => string.Equals(f.Id, id, StringComparison.OrdinalIgnoreCase));
            if (now is null)
            {
                continue;
            }

            trends[now.Id] = TrendOf(now, series, current.At);
        }

        TimelineChange? change = null;
        if (history.Runs.Count > 0)
        {
            change = Compare(history.Runs[^1], current, trends);
        }

        return new Timeline(runs, points, trends, change, fixTimes, history.Notes);
    }

    private static FindingTrend TrendOf(SnapshotFinding now, List<(DateTimeOffset At, SnapshotFinding Finding)> series, DateTimeOffset today)
    {
        if (series.Count == 0 || !now.WasAssessed)
        {
            return new FindingTrend(now.Id, TrendState.Unchanged, null, false, 0, 0, null, false);
        }

        var last = series.Count - 1;
        var before = series.Take(last).ToList();
        var previous = before.Count > 0 ? before[^1].Finding : null;
        if (now.IsOpen)
        {
            var start = last;
            while (start > 0 && series[start - 1].Finding.IsOpen)
            {
                start--;
            }

            var state = previous is null ? TrendState.NewCheck
                : previous.IsOpen ? TrendState.Persistent
                : before.Any(x => x.Finding.IsOpen) ? TrendState.Regressed
                : TrendState.New;
            var since = series[start].At;
            var days = Math.Max(0, (today.UtcDateTime.Date - since.UtcDateTime.Date).Days);
            var sla = TimelineMethod.SlaDays(now.Severity, now.Outcome);
            return new FindingTrend(now.Id, state, since, start == 0, last - start + 1, days, sla, days > sla);
        }

        if (now.Outcome == CheckOutcome.Accepted)
        {
            return new FindingTrend(now.Id, TrendState.Accepted, null, false, 0, 0, null, false);
        }

        return new FindingTrend(now.Id, previous is { IsOpen: true } ? TrendState.Resolved : TrendState.Unchanged, null, false, 0, 0, null, false);
    }

    /// <summary>
    /// A fix is complete when a streak of open runs is followed by a run in which the check passes and the streak does not reach back to the
    /// oldest run of the check (its start is then unknown). The time is measured from the first open run to the first passing run, so it
    /// is exact to the interval between two runs.
    /// </summary>
    private static void CollectFixTimes(List<(DateTimeOffset At, SnapshotFinding Finding)> series, List<int> fixTimes)
    {
        var start = -1;
        for (var i = 0; i < series.Count; i++)
        {
            if (series[i].Finding.IsOpen)
            {
                if (start < 0)
                {
                    start = i;
                }
            }
            else
            {
                if (start > 0 && series[i].Finding.Outcome == CheckOutcome.Pass)
                {
                    fixTimes.Add(Math.Max(0, (series[i].At.UtcDateTime.Date - series[start].At.UtcDateTime.Date).Days));
                }

                start = -1;
            }
        }
    }

    private static TimelineChange Compare(RunSnapshot previous, RunSnapshot current, IReadOnlyDictionary<string, FindingTrend> trends)
    {
        // like for like: only the checks that both runs could assess, so that new checks or a run with missing data do not move the index
        var common = current.Findings
            .Where(f => f.Outcome is CheckOutcome.Pass or CheckOutcome.Warning or CheckOutcome.Fail)
            .Join(previous.Findings.Where(f => f.Outcome is CheckOutcome.Pass or CheckOutcome.Warning or CheckOutcome.Fail),
                f => f.Id, f => f.Id, (now, before) => (Now: now, Before: before), StringComparer.OrdinalIgnoreCase)
            .ToList();
        List<string> Ids(TrendState state) => trends.Values.Where(t => t.State == state).Select(t => t.Id).Order(StringComparer.OrdinalIgnoreCase).ToList();
        return new TimelineChange(
            previous,
            PostureScoring.Score(common.Select(c => (c.Now.Weight, c.Now.Outcome))).Index,
            PostureScoring.Score(common.Select(c => (c.Before.Weight, c.Before.Outcome))).Index,
            common.Count,
            Ids(TrendState.New), Ids(TrendState.Regressed), Ids(TrendState.Resolved), Ids(TrendState.Persistent), Ids(TrendState.NewCheck));
    }

    private static TimelinePoint Point(RunSnapshot run, bool isCurrent)
    {
        var score = PostureScoring.Score(run.Findings.Select(f => (f.Weight, f.Outcome)));
        var areas = ActionPlan.Areas.ToDictionary(
            a => a.Id,
            a =>
            {
                var items = run.Findings.Where(f => ActionPlan.AreaOf(f.Id, f.Category) == a.Id).Select(f => (f.Weight, f.Outcome)).ToList();
                var area = PostureScoring.Score(items);
                return area.Assessed == 0 ? (int?)null : area.Index;
            });
        return new TimelinePoint(run.At, score.Index, score.RawIndex, run.RecordedIndex, run.Findings.Count(f => f.IsOpen), score.CriticalFailures, score.Assessed, isCurrent, areas);
    }

    private static int Median(IReadOnlyList<int> values)
    {
        var sorted = values.Order().ToList();
        var middle = sorted.Count / 2;
        return sorted.Count % 2 == 1 ? sorted[middle] : (int)Math.Round((sorted[middle - 1] + sorted[middle]) / 2.0, MidpointRounding.AwayFromZero);
    }
}
