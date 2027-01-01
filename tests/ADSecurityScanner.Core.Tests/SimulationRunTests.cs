using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class SimulationRunTests
{
    private static async Task<AssessmentReport> RunAsync()
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        return await engine.RunAsync(context);
    }

    private static CheckResult Find(AssessmentReport report, string id) =>
        report.Results.Single(r => r.Definition.Id == id);

    [Fact]
    public async Task Every_registered_check_produces_exactly_one_result()
    {
        var report = await RunAsync();

        Assert.Equal(
            CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).Order(StringComparer.Ordinal),
            report.Results.Select(r => r.Definition.Id).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Every_check_carries_cvss_and_the_full_narrative()
    {
        var report = await RunAsync();

        foreach (var result in report.Results)
        {
            var definition = result.Definition;
            Assert.True(definition.CvssScore > 0, $"{definition.Id} has no CVSS score");
            Assert.False(string.IsNullOrWhiteSpace(definition.ExtendedDescription), $"{definition.Id} has no description");
            Assert.False(string.IsNullOrWhiteSpace(definition.MitigationGuidance), $"{definition.Id} has no mitigation guidance");
        }
    }

    [Fact]
    public async Task Krbtgt_check_fails_for_a_password_that_is_two_and_a_half_years_old()
    {
        var result = Find(await RunAsync(), "AD-0109");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(1, result.AffectedCount);
    }

    [Fact]
    public async Task Obsolete_operating_system_check_lists_unsupported_families()
    {
        var result = Find(await RunAsync(), "AD-0406");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Windows Server 2003"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Windows 7"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Windows Server 2012"));
    }

    [Fact]
    public async Task Trust_checks_report_unfiltered_legacy_and_abandoned_trusts()
    {
        var report = await RunAsync();
        var hardening = Find(report, "AD-0101");
        var legacy = Find(report, "AD-0102");

        Assert.Equal(CheckOutcome.Fail, hardening.Outcome);
        Assert.Equal(3, hardening.FindingDetails.Count(d => d.Contains("SID filtering") || d.Contains("TGT delegation")));
        Assert.Equal(CheckOutcome.Fail, legacy.Outcome);
        Assert.Contains(legacy.FindingDetails, d => d.Contains("legacy.nt4") && d.Contains("unchanged"));
        Assert.Contains(legacy.FindingDetails, d => d.Contains("downlevel"));
    }

    [Fact]
    public async Task SidHistory_checks_distinguish_foreign_and_own_domain_entries()
    {
        var report = await RunAsync();

        var foreign = Find(report, "AD-0105");
        var sameDomain = Find(report, "AD-0104");

        Assert.Equal(CheckOutcome.Warning, foreign.Outcome);
        Assert.Equal(1, foreign.AffectedCount);
        Assert.Equal(CheckOutcome.Fail, sameDomain.Outcome);
    }

    [Fact]
    public async Task Posture_of_the_simulated_environment_is_capped_by_critical_failures()
    {
        var posture = (await RunAsync()).Posture();

        Assert.True(posture.CriticalFailures >= 3);
        Assert.Equal(49, posture.CeilingApplied);
        Assert.True(posture.Index <= 49);
        Assert.Equal("F", posture.Grade);
        // AD-1202 needs an evidence file and is not assessed in a plain simulation
        Assert.Equal(99, posture.Coverage);
    }

    [Fact]
    public async Task Json_export_contains_the_posture_and_the_full_narrative()
    {
        var report = await RunAsync();
        var path = Path.Combine(Path.GetTempPath(), $"adsecscan-test-{Guid.NewGuid():N}.json");
        try
        {
            await new JsonFindingsExporter().WriteFindingsAsync(report, path);
            using var json = System.Text.Json.JsonDocument.Parse(await File.ReadAllTextAsync(path));

            Assert.Equal("F", json.RootElement.GetProperty("rating").GetProperty("grade").GetString());
            Assert.True(json.RootElement.GetProperty("scannerData").GetProperty("posture").GetProperty("categories").GetArrayLength() > 3);
            var krbtgt = json.RootElement.GetProperty("items").EnumerateArray()
                .Single(f => f.GetProperty("id").GetString() == "AD-0109").GetProperty("check");
            Assert.True(krbtgt.GetProperty("postureWeight").GetDecimal() > 0);
            Assert.False(string.IsNullOrWhiteSpace(krbtgt.GetProperty("mitigationGuidance").GetString()));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
