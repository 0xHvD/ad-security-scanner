using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Checks.DomainConfiguration;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Scoring;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// A part of the domain information that could not be read holds defaults. A check that read them as facts would pass on nothing and
/// raise the index; every such check has to report "not applicable" instead, which leaves the index alone and lowers the coverage.
/// </summary>
public class UnreadableDomainPartsTests
{
    private static readonly string[] AllParts =
    {
        DomainInfoParts.Krbtgt, DomainInfoParts.Guest, DomainInfoParts.Administrator, DomainInfoParts.DefaultContainers,
        DomainInfoParts.RecycleBin, DomainInfoParts.SchemaAdmins, DomainInfoParts.PreWindows2000, DomainInfoParts.DsHeuristics, DomainInfoParts.Schema
    };

    private sealed class DomainAdapter : ForwardingAdapter
    {
        private readonly Func<DomainInfo, DomainInfo> _change;

        public DomainAdapter(Func<DomainInfo, DomainInfo> change) => _change = change;

        public override async Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) =>
            _change(await base.GetDomainInfoAsync(cancellationToken));
    }

    /// <summary>The checks that depend on a separately collected part, with the part each one needs.</summary>
    public static IEnumerable<object[]> DependentChecks() => new (IHealthCheck Check, string Part)[]
    {
        (new AdminSdHolderExemptionCheck(), DomainInfoParts.DsHeuristics),
        (new DefaultContainersCheck(), DomainInfoParts.DefaultContainers),
        (new DsHeuristicsCheck(), DomainInfoParts.DsHeuristics),
        (new GuestAccountCheck(), DomainInfoParts.Guest),
        (new KrbtgtPasswordRotationCheck(), DomainInfoParts.Krbtgt),
        (new LapsCoverageCheck(), DomainInfoParts.Schema),
        (new PreWindows2000CompatibleAccessCheck(), DomainInfoParts.PreWindows2000),
        (new RecycleBinCheck(), DomainInfoParts.RecycleBin),
        (new BuiltinAdministratorUsageCheck(), DomainInfoParts.Administrator),
        (new SchemaAdminsCheck(), DomainInfoParts.SchemaAdmins)
    }.Select(x => new object[] { x.Check, x.Part });

    private static Task<CheckResult> RunAsync(IHealthCheck check, Func<DomainInfo, DomainInfo> change) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new DomainAdapter(change));

    [Theory]
    [MemberData(nameof(DependentChecks))]
    public async Task A_check_whose_part_could_not_be_read_is_not_applicable_and_reads_no_default_as_a_fact(IHealthCheck check, string part)
    {
        var unreadable = await RunAsync(check, d => d with { UnreadableParts = new[] { part } });
        var otherPartsOnly = await RunAsync(check, d => d with { UnreadableParts = AllParts.Where(p => p != part).ToArray() });

        Assert.Equal(CheckOutcome.NotApplicable, unreadable.Outcome);
        Assert.Equal(0, unreadable.RiskScore);
        Assert.NotEqual(CheckOutcome.NotApplicable, otherPartsOnly.Outcome);   // the other parts being unreadable does not matter to this check
    }

    [Fact]
    public async Task Unreadable_parts_leave_the_index_alone_and_lower_the_coverage()
    {
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        var full = await engine.RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }));
        var dependent = DependentChecks().Select(x => ((IHealthCheck)x[0]).Definition.Id).ToHashSet();

        var withoutThem = full.Results.Where(r => !dependent.Contains(r.Definition.Id)).ToList();
        var blanked = full.Results
            .Select(r => dependent.Contains(r.Definition.Id) ? new CheckResult(r.Definition) { Outcome = CheckOutcome.NotApplicable } : r)
            .ToList();

        var scoreWithout = PostureScoring.Compute(withoutThem);
        var scoreBlanked = PostureScoring.Compute(blanked);

        Assert.Equal(scoreWithout.RawIndex, scoreBlanked.RawIndex);
        Assert.True(scoreBlanked.Coverage < PostureScoring.Compute(full.Results).Coverage);
    }
}
