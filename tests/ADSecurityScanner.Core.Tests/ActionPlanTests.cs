using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Scoring;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The action plan: every check in exactly one work package, the plan from the run, its page and the restructured finding card.</summary>
public class ActionPlanTests
{
    private static async Task<AssessmentReport> RunAsync(params string[] args) =>
        await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory())
            .RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }.Concat(args).ToArray()));

    [Fact]
    public void Every_check_is_in_exactly_one_work_package_and_every_listed_check_exists()
    {
        var ids = CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).ToList();
        var listed = ActionPlan.Catalog.SelectMany(p => p.Checks).ToList();

        Assert.Empty(ids.Except(listed, StringComparer.OrdinalIgnoreCase));          // a new check needs a package
        Assert.Empty(listed.Except(ids, StringComparer.OrdinalIgnoreCase));          // no package lists a check that does not exist
        Assert.Equal(listed.Count, listed.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void Every_package_has_german_and_english_texts_an_owner_a_known_effort_and_a_phase_of_the_plan()
    {
        foreach (var package in ActionPlan.Catalog)
        {
            Assert.All(new[] { package.Title, package.Goal, package.Owner }, t => Assert.False(string.IsNullOrWhiteSpace(t.En) || string.IsNullOrWhiteSpace(t.De), package.Id));
            Assert.Contains(package.Effort, new[] { "quick", "medium", "project" });
            Assert.InRange(package.Phase, 1, 3);
        }

        Assert.Equal(ActionPlan.Catalog.Count, ActionPlan.Catalog.Select(p => p.Id).Distinct().Count());
    }

    [Fact]
    public async Task The_plan_holds_every_open_finding_once_and_the_index_only_rises()
    {
        var report = await RunAsync();
        var plan = ActionPlan.Build(report.Results);
        var open = report.Results.Where(r => r.Outcome is CheckOutcome.Fail or CheckOutcome.Warning).Select(r => r.Definition.Id).Order().ToList();

        Assert.Equal(open, plan.Packages.SelectMany(p => p.Findings).Select(f => f.Definition.Id).Order().ToList());
        Assert.Equal(PostureScoring.Compute(report.Results).Index, plan.IndexNow);
        var previous = plan.IndexNow;
        foreach (var package in plan.Packages)
        {
            Assert.Equal(previous, package.IndexBefore);
            Assert.True(package.IndexAfter >= package.IndexBefore);
            previous = package.IndexAfter;
        }

        // everything fixed: all open checks pass, the index is what a run without them would give
        var allFixed = PostureScoring.Compute(report.Results.Select(r => open.Contains(r.Definition.Id) ? new CheckResult(r.Definition) { Outcome = CheckOutcome.Pass } : r).ToList()).Index;
        Assert.Equal(allFixed, previous);
        Assert.True(previous > 90);
    }

    [Fact]
    public void A_failed_check_that_no_package_lists_is_not_lost()
    {
        var definition = new CheckDefinition("ZZ-999", "Unlisted", "Unlisted Category", "d", CheckSeverity.High);
        var result = new CheckResult(definition) { Outcome = CheckOutcome.Fail };

        var plan = ActionPlan.Build(new[] { result });

        var package = Assert.Single(plan.Packages);
        Assert.Equal("ZZ-999", Assert.Single(package.Findings).Definition.Id);
        Assert.Contains("Unlisted Category", package.Definition.Title.En);
    }

}
