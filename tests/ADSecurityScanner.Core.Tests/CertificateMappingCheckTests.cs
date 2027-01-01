using ADSecurityScanner.Core.Checks.CertificateServices;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>PKI-ESC10: a missing StrongCertificateBindingEnforcement is safe only with the February 2025 updates.</summary>
public class CertificateMappingCheckTests
{
    private sealed class StubAdapter : ForwardingAdapter
    {
        public required IReadOnlyCollection<CertificateMappingStatus> Mappings { get; init; }

        public override Task<IReadOnlyCollection<CertificateMappingStatus>> GetCertificateMappingStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Mappings);
    }

    private static Task<CheckResult> RunAsync(int? enforcement, int? build, int? revision) =>
        new CertificateMappingEnforcementCheck().ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new StubAdapter
        {
            Mappings = new[]
            {
                new CertificateMappingStatus
                {
                    DomainController = "dc01.x.y", HasData = true, StrongCertificateBindingEnforcement = enforcement, Build = build, BuildRevision = revision
                }
            }
        });

    [Theory]
    [InlineData(20348, 3207)]   // February 2025
    [InlineData(17763, 7792)]   // later update
    [InlineData(29000, 1)]      // Windows newer than the updates
    [InlineData(29000, null)]
    public async Task A_missing_value_passes_with_the_february_2025_updates(int build, int? revision)
    {
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(null, build, revision)).Outcome);
    }

    [Theory]
    [InlineData(20348, 3206, "build 20348.3206 is older", "Build 20348.3206 ist älter")]
    [InlineData(20348, null, "patch level could not be determined", "Patchstand ließ sich nicht ermitteln")]
    [InlineData(9600, 22000, "patch level could not be determined", "Patchstand ließ sich nicht ermitteln")]   // no published revision
    [InlineData(null, null, "patch level could not be determined", "Patchstand ließ sich nicht ermitteln")]
    public async Task A_missing_value_warns_without_proof_of_the_updates(int? build, int? revision, string english, string german)
    {
        var result = await RunAsync(null, build, revision);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        var detail = Assert.Single(result.FindingDetails);
        Assert.Contains(english, detail);
        Assert.Contains("UPN mapping: 0; value not set and February 2025 updates not confirmed: 1;", result.Summary);

        using var scope = Loc.Use("de");
        Assert.Contains(german, Loc.T(detail));
        Assert.Contains("nicht bestätigt: 1;", Loc.T(result.Summary));
    }

    [Theory]
    [InlineData(2, CheckOutcome.Pass)]
    [InlineData(1, CheckOutcome.Warning)]
    [InlineData(0, CheckOutcome.Fail)]
    public async Task A_set_value_decides_without_the_patch_level(int enforcement, CheckOutcome expected)
    {
        Assert.Equal(expected, (await RunAsync(enforcement, null, null)).Outcome);
    }
}
