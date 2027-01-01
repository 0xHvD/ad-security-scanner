using System.Text.Json;
using System.Text.Json.Nodes;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.History;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Scoring;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The timeline: how runs are read back, which are compared, how a finding is followed from run to run and what is measured.</summary>
public class TimelineTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 12, 0, 0, TimeSpan.Zero);
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-timeline-" + Guid.NewGuid().ToString("N"));

    public TimelineTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static SnapshotFinding F(string id, CheckOutcome outcome, CheckSeverity severity = CheckSeverity.High, decimal weight = 7.5m) =>
        new(id, "Operations", severity, outcome, weight);

    private static RunSnapshot Run(int daysAgo, params SnapshotFinding[] findings) =>
        new(daysAgo == 0 ? string.Empty : $"run-{daysAgo}.json", Now.AddDays(-daysAgo), "lab.local", true, null, 1, findings);

    private static Timeline Build(RunSnapshot current, params RunSnapshot[] history) =>
        Timeline.Build(current, new HistoryLoad(history, Array.Empty<string>()));

    /// <summary>One check through four runs (30, 20, 10 and 0 days ago); <c>null</c> means the run did not have the check.</summary>
    private static FindingTrend Trend(CheckOutcome? r30, CheckOutcome? r20, CheckOutcome? r10, CheckOutcome now, CheckSeverity severity = CheckSeverity.High)
    {
        SnapshotFinding[] In(CheckOutcome? outcome) => outcome is { } o ? new[] { F("X", o, severity) } : Array.Empty<SnapshotFinding>();
        return Build(Run(0, F("X", now, severity)), Run(30, In(r30)), Run(20, In(r20)), Run(10, In(r10))).Trends["X"];
    }

    [Fact]
    public void A_finding_that_was_fine_before_is_new_and_has_been_open_since_this_run()
    {
        var trend = Trend(CheckOutcome.Pass, CheckOutcome.Pass, CheckOutcome.Pass, CheckOutcome.Fail);

        Assert.Equal(TrendState.New, trend.State);
        Assert.Equal(0, trend.DaysOpen);
        Assert.Equal(1, trend.RunsOpen);
        Assert.False(trend.SinceIsLowerBound);
    }

    [Fact]
    public void A_finding_that_is_open_in_every_run_is_persistent_and_its_age_is_a_lower_bound()
    {
        var trend = Trend(CheckOutcome.Fail, CheckOutcome.Warning, CheckOutcome.Fail, CheckOutcome.Fail);

        Assert.Equal(TrendState.Persistent, trend.State);
        Assert.Equal(30, trend.DaysOpen);
        Assert.Equal(4, trend.RunsOpen);
        Assert.True(trend.SinceIsLowerBound);   // the oldest run may not be where it started
    }

    [Fact]
    public void A_streak_that_began_after_a_fine_run_has_an_exact_start()
    {
        var trend = Trend(CheckOutcome.Fail, CheckOutcome.Pass, CheckOutcome.Fail, CheckOutcome.Fail);

        Assert.Equal(TrendState.Persistent, trend.State);
        Assert.Equal(10, trend.DaysOpen);
        Assert.Equal(2, trend.RunsOpen);
        Assert.False(trend.SinceIsLowerBound);
    }

    [Fact]
    public void A_finding_that_was_fixed_and_is_open_again_is_back_again()
    {
        var trend = Trend(CheckOutcome.Fail, CheckOutcome.Pass, CheckOutcome.Pass, CheckOutcome.Fail);

        Assert.Equal(TrendState.Regressed, trend.State);
        Assert.Equal(0, trend.DaysOpen);
    }

    [Fact]
    public void A_check_that_passes_now_after_an_open_run_is_resolved()
    {
        Assert.Equal(TrendState.Resolved, Trend(CheckOutcome.Fail, CheckOutcome.Fail, CheckOutcome.Fail, CheckOutcome.Pass).State);
        Assert.Equal(TrendState.Unchanged, Trend(CheckOutcome.Pass, CheckOutcome.Pass, CheckOutcome.Pass, CheckOutcome.Pass).State);
    }

    [Fact]
    public void A_check_that_no_earlier_run_assessed_is_a_new_check_not_a_new_finding()
    {
        Assert.Equal(TrendState.NewCheck, Trend(null, null, null, CheckOutcome.Fail).State);
        Assert.Equal(TrendState.NewCheck, Trend(CheckOutcome.NotApplicable, CheckOutcome.Error, null, CheckOutcome.Fail).State);   // runs that could not assess it do not count
    }

    [Fact]
    public void A_run_that_could_not_assess_a_check_neither_opens_nor_closes_its_finding()
    {
        var trend = Trend(CheckOutcome.Fail, CheckOutcome.Error, CheckOutcome.Fail, CheckOutcome.Fail);

        Assert.Equal(TrendState.Persistent, trend.State);
        Assert.Equal(3, trend.RunsOpen);          // the run in between is not counted, and it does not break the streak
        Assert.Equal(30, trend.DaysOpen);
    }

    [Fact]
    public void An_accepted_risk_is_not_open()
    {
        var trend = Trend(CheckOutcome.Fail, CheckOutcome.Fail, CheckOutcome.Fail, CheckOutcome.Accepted);

        Assert.Equal(TrendState.Accepted, trend.State);
        Assert.Null(trend.OpenSince);
        Assert.False(trend.Overdue);
    }

    [Theory]
    [InlineData(CheckSeverity.Critical, 14)]
    [InlineData(CheckSeverity.High, 30)]
    [InlineData(CheckSeverity.Medium, 90)]
    [InlineData(CheckSeverity.Low, 180)]
    public void The_target_time_to_fix_depends_on_the_severity_and_a_warning_gets_twice_as_long(CheckSeverity severity, int days)
    {
        Assert.Equal(days, TimelineMethod.SlaDays(severity, CheckOutcome.Fail));
        Assert.Equal(days * 2, TimelineMethod.SlaDays(severity, CheckOutcome.Warning));
    }

    [Fact]
    public void A_finding_is_overdue_when_it_has_been_open_longer_than_the_target()
    {
        var on = Build(Run(0, F("X", CheckOutcome.Fail, CheckSeverity.Critical)), Run(14, F("X", CheckOutcome.Pass)), Run(14 - 1, F("X", CheckOutcome.Fail, CheckSeverity.Critical)));
        // opened 13 days ago, target 14 days: not overdue
        Assert.False(on.Trends["X"].Overdue);

        var late = Build(Run(0, F("X", CheckOutcome.Fail, CheckSeverity.Critical)), Run(16, F("X", CheckOutcome.Pass)), Run(15, F("X", CheckOutcome.Fail, CheckSeverity.Critical)));
        Assert.Equal(15, late.Trends["X"].DaysOpen);
        Assert.True(late.Trends["X"].Overdue);
        Assert.Equal(1, late.Overdue);
    }

    [Fact]
    public void The_index_of_a_run_is_rated_by_the_current_model_from_outcome_and_weight()
    {
        var findings = new[] { F("A", CheckOutcome.Pass, weight: 5.0m), F("B", CheckOutcome.Fail, weight: 5.0m), F("C", CheckOutcome.Warning, weight: 10.0m) };

        var timeline = Build(Run(0, findings), Run(7, findings));

        // (5 + 0 + 5) / 20
        Assert.Equal(50, timeline.Points[^1].Index);
        Assert.Equal(PostureScoring.Score(findings.Select(f => (f.Weight, f.Outcome))).Index, timeline.Points[0].Index);
    }

    [Fact]
    public async Task The_weight_based_score_is_the_score_of_the_report()
    {
        var report = await RunAsync();

        var snapshot = RunSnapshot.FromReport(report);

        Assert.Equal(report.Posture().Index, snapshot.Index);
        Assert.Equal(report.Posture().Index, Timeline.Build(snapshot, new HistoryLoad(Array.Empty<RunSnapshot>(), Array.Empty<string>())).Points.Single().Index);
    }

    [Fact]
    public void The_index_change_compares_the_two_runs_over_the_checks_that_both_assessed()
    {
        var before = Run(7, F("A", CheckOutcome.Fail), F("B", CheckOutcome.Pass));
        var now = Run(0, F("A", CheckOutcome.Pass), F("B", CheckOutcome.Pass), F("NEW", CheckOutcome.Fail));   // a check that did not exist before is not part of the comparison

        var change = Build(now, before).Change!;

        Assert.Equal(2, change.CommonChecks);
        Assert.Equal(50, change.IndexBefore);
        Assert.Equal(100, change.IndexNow);
        Assert.Equal(50, change.IndexChange);
        Assert.Equal(new[] { "NEW" }, change.NewChecks);
        Assert.Equal(new[] { "A" }, change.Resolved);
    }

    [Fact]
    public void A_fix_is_measured_from_the_first_open_run_to_the_first_passing_run()
    {
        var timeline = Build(
            Run(0, F("P", CheckOutcome.Pass), F("Q", CheckOutcome.Pass), F("R", CheckOutcome.Accepted)),
            Run(30, F("P", CheckOutcome.Pass), F("Q", CheckOutcome.Fail), F("R", CheckOutcome.Pass)),
            Run(20, F("P", CheckOutcome.Fail), F("Q", CheckOutcome.Fail), F("R", CheckOutcome.Fail)),
            Run(10, F("P", CheckOutcome.Fail), F("Q", CheckOutcome.Pass), F("R", CheckOutcome.Fail)));

        // P: open from 20 days ago, passes now: 20 days. Q: open in the oldest run (start unknown) and fixed 10 days ago: not counted.
        // R: accepted, not fixed.
        Assert.Equal(new[] { 20 }, timeline.FixTimes);
        Assert.Equal(20, timeline.MedianDaysToFix);
    }

    [Fact]
    public void Without_a_complete_fix_there_is_no_median()
    {
        var timeline = Build(Run(0, F("X", CheckOutcome.Fail)), Run(7, F("X", CheckOutcome.Fail)));

        Assert.Empty(timeline.FixTimes);
        Assert.Null(timeline.MedianDaysToFix);
    }

    [Fact]
    public void The_median_of_an_even_number_of_fixes_is_the_rounded_mean_of_the_middle_two()
    {
        var timeline = Build(
            Run(0, F("A", CheckOutcome.Pass), F("B", CheckOutcome.Pass)),
            Run(40, F("A", CheckOutcome.Pass), F("B", CheckOutcome.Pass)),
            Run(30, F("A", CheckOutcome.Fail), F("B", CheckOutcome.Fail)),
            Run(10, F("A", CheckOutcome.Pass), F("B", CheckOutcome.Fail)));

        Assert.Equal(new[] { 20, 30 }, timeline.FixTimes.Order());
        Assert.Equal(25, timeline.MedianDaysToFix);
    }

    [Fact]
    public void Open_findings_are_counted_by_age_group()
    {
        var timeline = Build(
            Run(0, F("NEW", CheckOutcome.Fail), F("MID", CheckOutcome.Fail), F("OLD", CheckOutcome.Fail)),
            Run(100, F("NEW", CheckOutcome.Pass), F("MID", CheckOutcome.Pass), F("OLD", CheckOutcome.Fail)),
            Run(45, F("NEW", CheckOutcome.Pass), F("MID", CheckOutcome.Fail), F("OLD", CheckOutcome.Fail)));

        Assert.Equal(new[] { 1, 1, 1 }, timeline.AgeGroups);
    }

    [Fact]
    public void Each_point_rates_the_risk_areas_with_the_same_model_and_the_areas_cover_all_checks()
    {
        var report = RunAsync().GetAwaiter().GetResult();
        var current = RunSnapshot.FromReport(report);

        var point = Build(current, Run(7, current.Findings.ToArray())).Points[^1];

        Assert.Equal(ActionPlan.Areas.Select(a => a.Id).Order(), point.AreaIndex.Keys.Order());
        foreach (var area in ActionPlan.Areas)
        {
            var expected = PostureScoring.Score(report.Results.Where(r => ActionPlan.AreaOf(r.Definition) == area.Id).Select(r => (PostureScoring.Weight(r.Definition), r.Outcome))).Index;
            Assert.Equal(expected, point.AreaIndex[area.Id]);
        }
    }

    // ---- reading earlier runs ----

    private static async Task<AssessmentReport> RunAsync(params string[] args) =>
        await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory())
            .RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }.Concat(args).ToArray()));

    private string Write(string name, object document)
    {
        var path = Path.Combine(_directory, name);
        File.WriteAllText(path, JsonSerializer.Serialize(document));
        return path;
    }

    private static object Doc(string domain, DateTimeOffset at, bool? simulation, params (string Id, string Outcome)[] findings) => new
    {
        metadata = simulation is null ? (object)new { domain, completedAt = at } : new { domain, completedAt = at, simulation },
        findings = findings.Select(f => new { id = f.Id, category = "Operations", severity = "High", outcome = f.Outcome, postureWeight = 7.5 })
    };

    /// <summary>A findings file of format 4.0 written by <paramref name="tool"/>: the checks in <c>items[]</c> with category and weight under <c>check</c>.</summary>
    private static object Doc4(string domain, DateTimeOffset at, bool simulation, int? score, string tool, params (string Id, string Outcome)[] findings) => new
    {
        metadata = new
        {
            schemaVersion = "4.0",
            documentKind = "findings",
            tool = new { product = ToolInfo.Product, name = tool, version = "v1.0.0" },
            completedAt = at,
            simulation,
            target = new { kind = "domain", name = domain, displayName = domain, domain }
        },
        rating = new { score, grade = "C" },
        items = findings.Select(f => new { id = f.Id, kind = "check", severity = "High", status = f.Outcome, check = new { category = "Operations", postureWeight = 7.5 } }),
        scannerData = new { posture = new { scoringModel = 2 } }
    };

    [Theory]
    [InlineData("ad-security-scanner")]
    [InlineData("AD-Security Scanner")]   // the name of the tool in files of earlier versions
    public void A_findings_file_of_format_4_is_read_back_with_what_the_timeline_needs(string toolName)
    {
        var path = Write("a4.json", Doc4("lab.local", Now.AddDays(-3), true, 71, toolName, ("A", "Fail"), ("B", "Pass")));

        var run = RunSnapshot.FromFile(path);

        Assert.Equal("lab.local", run.Domain);
        Assert.Equal(Now.AddDays(-3), run.At);
        Assert.True(run.Simulation);
        Assert.Equal(71, run.RecordedIndex);
        Assert.Equal(2, run.ScoringModel);
        Assert.Equal(new[] { CheckOutcome.Fail, CheckOutcome.Pass }, run.Findings.Select(f => f.Outcome));
        Assert.Equal("Operations", run.Findings[0].Category);
        Assert.Equal(7.5m, run.Findings[0].Weight);
    }

    [Fact]
    public void A_findings_file_of_format_4_of_another_scanner_is_refused()
    {
        var path = Write("b4.json", Doc4("lab.local", Now.AddDays(-3), true, 71, ToolInfo.BaselineName, ("A", "Fail")));

        Assert.Throws<InvalidDataException>(() => RunSnapshot.FromFile(path));
    }

    [Fact]
    public void Files_of_format_4_and_of_the_layouts_before_it_are_part_of_one_timeline()
    {
        Write("1.json", Doc("lab.local", Now.AddDays(-20), true, ("A", "Fail")));
        Write("2.json", Doc4("lab.local", Now.AddDays(-10), true, 60, ToolInfo.AdName, ("A", "Pass")));

        var load = RunHistory.Load(_directory, Run(0, F("A", CheckOutcome.Fail)));

        Assert.Equal(new[] { "1.json", "2.json" }, load.Runs.Select(r => r.Source));
        Assert.Empty(load.Notes);
    }

    [Fact]
    public void A_findings_file_of_layout_3_is_read_back_with_what_the_timeline_needs()
    {
        var path = Write("a.json", Doc("lab.local", Now.AddDays(-3), true, ("A", "Fail"), ("B", "Pass")));

        var run = RunSnapshot.FromFile(path);

        Assert.Equal("lab.local", run.Domain);
        Assert.Equal(Now.AddDays(-3), run.At);
        Assert.True(run.Simulation);
        Assert.Equal(new[] { CheckOutcome.Fail, CheckOutcome.Pass }, run.Findings.Select(f => f.Outcome));
        Assert.Equal(7.5m, run.Findings[0].Weight);
    }

    [Fact]
    public void An_older_file_without_weight_or_mode_is_still_read()
    {
        var path = Path.Combine(_directory, "old.json");
        File.WriteAllText(path, """{ "metadata": { "domain": "lab.local", "completedAt": "2026-09-01T10:00:00+00:00" }, "findings": [ { "id": "A", "category": "X", "severity": "Critical", "outcome": "Fail" } ] }""");

        var run = RunSnapshot.FromFile(path);

        Assert.Null(run.Simulation);
        Assert.Equal(9.0m, run.Findings.Single().Weight);   // the weight of the severity when the file has none
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{ \"metadata\": {} }")]
    [InlineData("[1,2]")]
    public void A_file_that_is_not_a_findings_file_is_refused(string content)
    {
        var path = Path.Combine(_directory, "x.json");
        File.WriteAllText(path, content);

        Assert.Throws<InvalidDataException>(() => RunSnapshot.FromFile(path));
    }

    [Fact]
    public async Task The_findings_file_that_the_tool_writes_is_read_back_to_the_same_findings_and_index()
    {
        var report = await RunAsync();
        var path = Path.Combine(_directory, "round.json");
        await new JsonFindingsExporter().WriteFindingsAsync(report, path);

        var run = RunSnapshot.FromFile(path);
        var original = RunSnapshot.FromReport(report);

        Assert.Equal(original.Findings.Count, run.Findings.Count);
        Assert.Equal(original.Index, run.Index);
        Assert.Equal(original.Findings.Select(f => (f.Id, f.Outcome, f.Weight)), run.Findings.Select(f => (f.Id, f.Outcome, f.Weight)));
        Assert.Equal(report.Context.UseSimulation, run.Simulation);
        Assert.Equal(PostureScoring.ModelVersion, run.ScoringModel);
    }

    [Fact]
    public void Only_older_runs_of_the_same_domain_and_mode_are_part_of_the_timeline_and_the_others_are_named()
    {
        Write("1.json", Doc("lab.local", Now.AddDays(-20), true, ("A", "Fail")));
        Write("2.json", Doc("LAB.LOCAL", Now.AddDays(-10), true, ("A", "Fail")));      // the domain name is not case sensitive
        Write("3.json", Doc("other.local", Now.AddDays(-9), true, ("A", "Fail")));
        Write("4.json", Doc("lab.local", Now.AddDays(-8), false, ("A", "Fail")));        // a live run next to a simulated one
        Write("5.json", Doc("lab.local", Now.AddDays(1), true, ("A", "Fail")));          // newer than this run
        Write("6.json", Doc("lab.local", Now.AddDays(-20), true, ("A", "Pass")));        // the same time as the first, other results
        File.WriteAllText(Path.Combine(_directory, "7.json"), "{ broken");
        File.WriteAllText(Path.Combine(_directory, "notes.txt"), "ignored");

        var load = RunHistory.Load(_directory, Run(0, F("A", CheckOutcome.Fail)));

        Assert.Equal(new[] { "1.json", "2.json" }, load.Runs.Select(r => r.Source));
        Assert.Equal(5, load.Notes.Count);
        Assert.Contains(load.Notes, n => n.Contains("3.json") && n.Contains("other.local"));
        Assert.Contains(load.Notes, n => n.Contains("4.json") && n.Contains("live run") && n.Contains("simulated"));
        Assert.Contains(load.Notes, n => n.Contains("5.json") && n.Contains("not older"));
        Assert.Contains(load.Notes, n => n.Contains("6.json") && n.Contains("same time"));
        Assert.Contains(load.Notes, n => n.Contains("7.json") && n.Contains("skipped"));
    }

    [Fact]
    public void The_findings_file_of_the_same_run_in_another_language_is_skipped_without_a_note()
    {
        foreach (var language in new[] { "en", "de" })
        {
            File.WriteAllText(
                Path.Combine(_directory, $"run-{language}.json"),
                System.Text.Json.JsonSerializer.Serialize(new
                {
                    metadata = new { domain = "lab.local", completedAt = Now.AddDays(-20), simulation = true, language },
                    findings = new[] { new { id = "A", category = "Operations", severity = "High", outcome = "Fail", postureWeight = 7.5 } }
                }));
        }

        var load = RunHistory.Load(_directory, Run(0, F("A", CheckOutcome.Fail)));

        Assert.Single(load.Runs);
        Assert.Empty(load.Notes);
    }

    [Fact]
    public void A_history_that_does_not_exist_is_an_error_and_an_empty_folder_a_start()
    {
        Assert.Throws<FileNotFoundException>(() => RunHistory.Load(Path.Combine(_directory, "missing"), Run(0)));

        var timeline = Timeline.Build(Run(0, F("A", CheckOutcome.Fail)), RunHistory.Load(_directory, Run(0)));

        Assert.False(timeline.HasHistory);
        Assert.Null(timeline.Change);
        Assert.Single(timeline.Points);
    }

    // ---- in the report ----

    private async Task<AssessmentReport> ReportWithHistoryAsync(params string[] args)
    {
        var report = await RunAsync(args);
        var export = Path.Combine(_directory, "export.json");
        await new JsonFindingsExporter().WriteFindingsAsync(report, export);
        var older = Path.Combine(_directory, "history");
        Directory.CreateDirectory(older);

        // an earlier run: ten days ago, with one finding that is open now but was fine then, and one that is fine now and was open then
        var node = JsonNode.Parse(File.ReadAllText(export))!;
        node["metadata"]!["completedAt"] = report.CompletedAt.AddDays(-10).ToString("o");
        var items = node["items"]!.AsArray();
        var openNow = items.First(f => f!["status"]!.GetValue<string>() == "Fail")!;
        openNow["status"] = "Pass";
        File.WriteAllText(Path.Combine(older, "before.json"), node.ToJsonString());

        report.Timeline = Timeline.For(report, older);
        return report;
    }

    [Fact]
    public async Task The_findings_json_carries_the_history_and_the_trend_of_every_finding()
    {
        var report = await ReportWithHistoryAsync();
        var path = Path.Combine(_directory, "out.json");
        await new JsonFindingsExporter().WriteFindingsAsync(report, path);
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var root = document.RootElement;

        var scannerData = root.GetProperty("scannerData");
        Assert.Equal(2, scannerData.GetProperty("history").GetProperty("runs").GetArrayLength());
        Assert.Equal(1, scannerData.GetProperty("historyRuns").GetInt32());
        Assert.Equal(1, scannerData.GetProperty("history").GetProperty("change").GetProperty("newFindings").GetArrayLength());
        var newId = report.Timeline!.Change!.New.Single();
        var item = root.GetProperty("items").EnumerateArray().Single(f => f.GetProperty("id").GetString() == newId);
        Assert.Equal("New", item.GetProperty("check").GetProperty("trend").GetProperty("state").GetString());
        Assert.Equal(PostureScoring.ModelVersion, scannerData.GetProperty("posture").GetProperty("scoringModel").GetInt32());
        Assert.True(root.GetProperty("metadata").GetProperty("simulation").GetBoolean());
        Assert.Equal(5, scannerData.GetProperty("posture").GetProperty("areas").GetArrayLength());
    }

}
