using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Cli;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public sealed class ConsoleProgressBarTests
{
    [Fact]
    public void Bar_fills_with_the_finished_checks()
    {
        var bar = new ConsoleProgressBar(new StringWriter(), "Scanning", unicode: false);

        var start = bar.Render(new AssessmentProgress(0, 10, "AD-0501"));
        var half = bar.Render(new AssessmentProgress(5, 10, "AD-0318"));
        var done = bar.Render(new AssessmentProgress(10, 10, string.Empty));

        Assert.Contains("[" + new string('-', 30) + "]   0%  (0/10)", start);
        Assert.Contains("[" + new string('#', 15) + new string('-', 15) + "]  50%  (5/10)", half);
        Assert.Contains("[" + new string('#', 30) + "] 100%  (10/10)", done);
    }

    [Fact]
    public void Line_below_the_bar_names_the_audit_area_and_the_check()
    {
        using var scope = Loc.Use("en");
        var area = AuditAreaCatalog.Areas[0];
        var check = area.Checks[0];

        var line = ConsoleProgressBar.RenderActivity(new AssessmentProgress(3, 10, check, area));

        Assert.Contains(area.Id, line);
        Assert.Contains(area.Title.En, line);
        Assert.Contains(check, line);
    }

    [Fact]
    public void Line_below_the_bar_says_when_the_run_is_finished()
    {
        using var scope = Loc.Use("en");

        Assert.Contains("Finished", ConsoleProgressBar.RenderActivity(new AssessmentProgress(10, 10, string.Empty)));
    }

    [Fact]
    public void Every_report_writes_the_bar_and_the_activity_line()
    {
        using var scope = Loc.Use("en");
        var output = new StringWriter();
        var bar = new ConsoleProgressBar(output, "Scanning", unicode: true);

        bar.Report(new AssessmentProgress(1, 2, "A1", null));
        bar.Report(new AssessmentProgress(2, 2, string.Empty));

        var lines = output.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(4, lines.Length);
        Assert.Contains('█', lines[0]);
        Assert.Contains("A1", lines[1]);
        Assert.Contains("Finished", lines[3]);
    }

    [Fact]
    public async Task Engine_reports_every_check_with_its_area_and_a_final_report()
    {
        var reports = new List<AssessmentProgress>();
        var checks = CheckRegistry.CreateDefaultChecks();
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var engine = new AssessmentEngine(checks, new ActiveDirectoryAdapterFactory());

        await engine.RunAsync(context, progress: new SyncProgress(reports.Add));

        Assert.Equal(checks.Count + 1, reports.Count);
        Assert.Equal(0, reports[0].Completed);
        Assert.Equal(checks.First().Definition.Id, reports[0].CurrentCheckId);
        Assert.NotNull(reports[0].Area);
        Assert.Equal(checks.Count, reports[^1].Completed);
        Assert.Equal(string.Empty, reports[^1].CurrentCheckId);
        Assert.Equal(reports.Select(r => r.Completed).OrderBy(c => c), reports.Select(r => r.Completed));
    }

    private sealed class SyncProgress(Action<AssessmentProgress> report) : IProgress<AssessmentProgress>
    {
        public void Report(AssessmentProgress value) => report(value);
    }
}
