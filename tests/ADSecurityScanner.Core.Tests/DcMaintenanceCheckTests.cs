using ADSecurityScanner.Core.Checks.DomainController;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public sealed class DcMaintenanceCheckTests
{
    private sealed class MaintenanceAdapter(params DomainControllerMaintenance[] controllers) : ForwardingAdapter
    {
        public override Task<IReadOnlyCollection<DomainControllerMaintenance>> GetDomainControllerMaintenanceAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<DomainControllerMaintenance>>(controllers);
    }

    private static readonly AssessmentContext Context = AssessmentContext.FromCommandLine(new[] { "--simulate" });

    private static DomainControllerMaintenance Controller(int days) => new()
    {
        Name = "DC" + days, LastRestart = DateTimeOffset.UtcNow.AddDays(-days), LastUpdate = DateOnly.FromDateTime(DateTime.UtcNow.AddDays(-days)), Updates = new[] { "KB1" }
    };

    [Theory]
    [InlineData(45, CheckOutcome.Pass)]
    [InlineData(46, CheckOutcome.Warning)]
    [InlineData(100, CheckOutcome.Warning)]
    [InlineData(101, CheckOutcome.Fail)]
    public async Task A_long_uptime_is_reported(int days, CheckOutcome expected) =>
        Assert.Equal(expected, (await new DcRestartCheck().ExecuteAsync(Context, new MaintenanceAdapter(Controller(days)))).Outcome);

    // release days: 2026-10-13, 2026-11-10, 2026-12-08
    [Theory]
    [InlineData("2026-12-08", "2027-01-01", 0)]
    [InlineData("2026-12-07", "2026-12-21", 0)]
    [InlineData("2026-12-07", "2026-12-22", 1)]
    [InlineData("2026-11-09", "2027-01-01", 2)]
    [InlineData("2026-10-31", "2026-11-23", 0)]
    public void Release_days_count_after_the_grace_period(string lastUpdate, string today, int missed) =>
        Assert.Equal(missed, DcUpdateCheck.MissedReleases(DateOnly.Parse(lastUpdate), DateOnly.Parse(today)));

    [Fact]
    public async Task A_controller_that_did_not_answer_is_not_assessed()
    {
        var unknown = new DomainControllerMaintenance { Name = "DC9", IsKnown = false };
        foreach (var check in new ADSecurityScanner.Core.Abstractions.IHealthCheck[] { new DcRestartCheck(), new DcUpdateCheck() })
        {
            Assert.Equal(CheckOutcome.NotApplicable, (await check.ExecuteAsync(Context, new MaintenanceAdapter(unknown))).Outcome);
            var partial = await check.ExecuteAsync(Context, new MaintenanceAdapter(Controller(1), unknown));
            Assert.Equal((CheckOutcome.Warning, CheckAssessment.Partial), (partial.Outcome, partial.Assessment));
        }
    }
}
