using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class AssessmentEngineTests
{
    private sealed class FakeCheck : IHealthCheck
    {
        private readonly Exception? _throw;

        public FakeCheck(string id, CheckOutcome outcome = CheckOutcome.Pass, Exception? throwing = null, Action<string>? onRun = null)
        {
            Definition = new CheckDefinition(id, "Title " + id, "Operations", "Description", CheckSeverity.Medium);
            Outcome = outcome;
            _throw = throwing;
            OnRun = onRun;
        }

        public CheckDefinition Definition { get; }

        public CheckOutcome Outcome { get; }

        public Action<string>? OnRun { get; }

        public Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
        {
            OnRun?.Invoke(Definition.Id);
            if (_throw is not null)
            {
                throw _throw;
            }

            var result = new CheckResult(Definition) { Outcome = Outcome, Summary = "done" };
            return Task.FromResult(result);
        }
    }

    private sealed class CountingFactory : IActiveDirectoryAdapterFactory
    {
        public int Created { get; private set; }

        public IActiveDirectoryAdapter Create(AssessmentContext context)
        {
            Created++;
            return new ForwardingAdapter();
        }
    }

    private sealed class WarningFactory : IActiveDirectoryAdapterFactory
    {
        private sealed class WarningAdapter : ForwardingAdapter
        {
            public override IReadOnlyCollection<string> CollectionWarnings => new[] { "warning one", "warning two", "warning one", " " };
        }

        public IActiveDirectoryAdapter Create(AssessmentContext context) => new WarningAdapter();
    }

    private static AssessmentContext Context() => AssessmentContext.FromCommandLine(new[] { "--simulate" });

    [Fact]
    public async Task Checks_run_in_registration_order_and_every_result_is_reported()
    {
        var order = new List<string>();
        var engine = new AssessmentEngine(
            new IHealthCheck[] { new FakeCheck("B", onRun: order.Add), new FakeCheck("A", onRun: order.Add), new FakeCheck("C", onRun: order.Add) },
            new CountingFactory());

        var report = await engine.RunAsync(Context());

        Assert.Equal(new[] { "B", "A", "C" }, order);
        Assert.Equal(new[] { "B", "A", "C" }, report.Results.Select(r => r.Definition.Id).ToArray());
    }

    [Fact]
    public async Task A_throwing_check_becomes_an_error_result_and_does_not_stop_the_run()
    {
        var engine = new AssessmentEngine(
            new IHealthCheck[]
            {
                new FakeCheck("OK1"),
                new FakeCheck("BOOM", throwing: new InvalidOperationException("collector exploded")),
                new FakeCheck("OK2", CheckOutcome.Fail)
            },
            new CountingFactory());

        var report = await engine.RunAsync(Context());

        Assert.Equal(3, report.Results.Count);
        var failed = report.Results.Single(r => r.Definition.Id == "BOOM");
        Assert.Equal(CheckOutcome.Error, failed.Outcome);
        Assert.StartsWith("Execution failure: InvalidOperationException: collector exploded", failed.Summary);
        Assert.Contains("collector exploded", failed.TechnicalBackground);
        Assert.DoesNotContain(" at ", failed.TechnicalBackground);   // no stack trace, no build machine paths in the report
        Assert.Equal(CheckOutcome.Fail, report.Results.Single(r => r.Definition.Id == "OK2").Outcome);
    }

    [Fact]
    public async Task A_cancelled_run_is_not_reported_as_a_check_failure()
    {
        using var source = new CancellationTokenSource();
        var engine = new AssessmentEngine(new IHealthCheck[] { new FakeCheck("A", throwing: new OperationCanceledException(source.Token)) }, new CountingFactory());
        source.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => engine.RunAsync(Context(), source.Token));
    }

    [Fact]
    public async Task Collection_warnings_of_the_adapter_end_up_in_the_report()
    {
        var engine = new AssessmentEngine(new IHealthCheck[] { new FakeCheck("A") }, new WarningFactory());

        var report = await engine.RunAsync(Context());

        Assert.Equal(new[] { "warning one", "warning two" }, report.CollectionWarnings.OrderBy(w => w));
    }

    [Fact]
    public async Task Error_results_are_not_counted_as_findings()
    {
        var engine = new AssessmentEngine(
            new IHealthCheck[] { new FakeCheck("E", throwing: new Exception("x")), new FakeCheck("F", CheckOutcome.Fail), new FakeCheck("W", CheckOutcome.Warning), new FakeCheck("P") },
            new CountingFactory());

        var report = await engine.RunAsync(Context());

        Assert.Equal(2, report.TotalFindings());
    }

    [Fact]
    public async Task The_adapter_is_created_once_per_run()
    {
        var factory = new CountingFactory();
        var engine = new AssessmentEngine(new IHealthCheck[] { new FakeCheck("A"), new FakeCheck("B") }, factory);

        await engine.RunAsync(Context());

        Assert.Equal(1, factory.Created);
    }

    [Fact]
    public async Task A_cancelled_run_throws_instead_of_returning_a_partial_report()
    {
        var engine = new AssessmentEngine(new IHealthCheck[] { new FakeCheck("A") }, new CountingFactory());
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => engine.RunAsync(Context(), cts.Token));
    }

    [Fact]
    public async Task Results_are_enriched_with_the_risk_pack_narrative_by_id()
    {
        // AD-1106 is a risk-pack id; the fake check carries no CVSS data of its own
        var engine = new AssessmentEngine(new IHealthCheck[] { new FakeCheck("AD-1106") }, new CountingFactory());

        var report = await engine.RunAsync(Context());

        var definition = report.Results.Single().Definition;
        Assert.True(definition.CvssScore > 0);
        Assert.False(string.IsNullOrWhiteSpace(definition.DetectionGuidance));
    }

    [Fact]
    public async Task Unknown_ids_keep_their_definition_unchanged()
    {
        var engine = new AssessmentEngine(new IHealthCheck[] { new FakeCheck("X-NOT-IN-CATALOG") }, new CountingFactory());

        var report = await engine.RunAsync(Context());

        var definition = report.Results.Single().Definition;
        Assert.Equal(0m, definition.CvssScore);
        Assert.Equal("Title X-NOT-IN-CATALOG", definition.Title);
    }

    [Fact]
    public async Task An_empty_check_list_yields_an_empty_report_with_a_completion_time()
    {
        var engine = new AssessmentEngine(Array.Empty<IHealthCheck>(), new CountingFactory());

        var report = await engine.RunAsync(Context());

        Assert.Empty(report.Results);
        Assert.Equal(0, report.AverageRiskScore());
        Assert.True(report.CompletedAt >= report.Context.StartedAt);
    }

    private sealed class DomainAdapter : ForwardingAdapter
    {
        private readonly DomainInfo? _info;
        private readonly bool _throw;

        public DomainAdapter(DomainInfo? info, bool throwing = false)
        {
            _info = info;
            _throw = throwing;
        }

        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) =>
            _throw ? throw new InvalidOperationException("directory unreachable") : Task.FromResult(_info!);
    }

    private static async Task<AssessmentReport> RunWithAdapterAsync(IActiveDirectoryAdapter adapter, params string[] args) =>
        await new AssessmentEngine(new IHealthCheck[] { new FakeCheck("A") }, new FixedAdapterFactory(adapter))
            .RunAsync(AssessmentContext.FromCommandLine(args));

    [Fact]
    public async Task The_domain_is_read_from_the_directory_even_when_it_was_not_given_on_the_command_line()
    {
        var report = await RunWithAdapterAsync(new ForwardingAdapter(), "--simulate");

        Assert.Equal("lab.local", report.DomainName);
        Assert.Equal("lab.local", report.DisplayDomain);
    }

    [Fact]
    public async Task The_name_from_the_directory_wins_over_the_command_line_and_the_forest_is_kept()
    {
        var info = new DomainInfo { HasData = true, DomainName = "emea.corp.example.com", ForestName = "corp.example.com" };

        var report = await RunWithAdapterAsync(new DomainAdapter(info), "--domain", "emea");

        Assert.Equal("emea.corp.example.com", report.DisplayDomain);
        Assert.Equal("corp.example.com", report.ForestName);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Without_domain_data_the_command_line_name_is_used_and_a_failure_does_not_stop_the_run(bool throwing)
    {
        var info = new DomainInfo { HasData = false, DomainName = string.Empty };

        var report = await RunWithAdapterAsync(new DomainAdapter(info, throwing), "--domain", "corp.example.com");

        Assert.Equal("corp.example.com", report.DisplayDomain);
        Assert.Single(report.Results);
    }

    [Fact]
    public async Task A_domain_that_cannot_be_determined_gets_a_placeholder_instead_of_an_empty_title()
    {
        var report = await RunWithAdapterAsync(new DomainAdapter(new DomainInfo { HasData = false }), "--simulate");

        Assert.Equal("(domain not detected)", report.DisplayDomain);
        Assert.Null(report.DomainName);
    }
}
