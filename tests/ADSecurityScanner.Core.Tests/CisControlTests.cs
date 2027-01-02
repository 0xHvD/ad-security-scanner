using System.Text.Json;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The relation of checks to CIS Controls safeguards: consistent data and its presentation in the report and the export.
/// </summary>
public class CisControlTests
{
    private static CheckResult Result(string id, CheckOutcome outcome) =>
        new(new CheckDefinition(id, "Title " + id, "Account Security", "Description", CheckSeverity.High) { CvssScore = 7.0m })
        {
            Outcome = outcome,
            RiskScore = outcome == CheckOutcome.Pass ? 0 : 60,
            Summary = "Summary " + id
        };

    private static AssessmentReport ReportOf(params CheckResult[] results)
    {
        var report = new AssessmentReport(AssessmentContext.FromCommandLine(new[] { "--domain", "corp.example.com" }));
        foreach (var result in results)
        {
            report.AddResult(result);
        }

        report.MarkCompleted();
        return report;
    }

    [Fact]
    public void The_catalog_lists_the_18_controls_and_unique_safeguards_that_belong_to_them()
    {
        Assert.Equal(Enumerable.Range(1, 18), CisControlCatalog.Controls.Select(c => c.Number));
        Assert.Equal(CisControlCatalog.Safeguards.Count, CisControlCatalog.Safeguards.Select(s => s.Id).Distinct().Count());
        Assert.All(CisControlCatalog.Safeguards, s =>
        {
            Assert.Matches(@"^\d{1,2}\.\d{1,2}$", s.Id);
            Assert.Contains(CisControlCatalog.Controls, c => c.Number == s.Control);
            Assert.False(string.IsNullOrWhiteSpace(s.Title));
        });
    }

    [Fact]
    public void Every_mapped_check_exists_and_every_mapped_safeguard_is_in_the_catalog()
    {
        var ids = CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var checkId in CisControlMap.MappedCheckIds)
        {
            Assert.Contains(checkId, ids);
            var safeguards = CisControlMap.SafeguardIds(checkId);
            Assert.NotEmpty(safeguards);
            Assert.Equal(safeguards.Count, safeguards.Distinct().Count());
            Assert.All(safeguards, id => Assert.NotNull(CisControlCatalog.FindSafeguard(id)));
        }
    }

    [Fact]
    public void Every_check_is_mapped_unless_it_is_explicitly_listed_as_having_no_counterpart()
    {
        var unmapped = CheckRegistry.CreateDefaultChecks()
            .Select(c => c.Definition.Id)
            .Where(id => CisControlMap.SafeguardIds(id).Count == 0)
            .ToList();

        Assert.Equal(CisControlMap.Unmapped.OrderBy(i => i), unmapped.OrderBy(i => i));
    }

    [Fact]
    public void Every_safeguard_of_the_catalog_is_used_by_at_least_one_check()
    {
        var used = CisControlMap.MappedCheckIds.SelectMany(CisControlMap.SafeguardIds).ToHashSet();

        Assert.Empty(CisControlCatalog.Safeguards.Where(s => !used.Contains(s.Id)).Select(s => s.Id));
    }

    [Fact]
    public void Lookups_resolve_safeguards_and_controls_of_a_check()
    {
        Assert.Equal(new[] { "5.4", "6.8" }, CisControlMap.SafeguardIds("AD-0301"));
        Assert.Equal(new[] { 5, 6 }, CisControlMap.ControlNumbers("AD-0301"));
        Assert.Empty(CisControlMap.SafeguardIds("DOES-NOT-EXIST"));
        Assert.Equal("Restrict administrator privileges to dedicated administrator accounts", CisControlMap.For("AD-0301")[0].Title);
    }

    [Fact]
    public async Task The_json_export_carries_the_safeguards_per_finding()
    {
        var path = Path.Combine(Path.GetTempPath(), $"cp-cis-{Guid.NewGuid():N}.json");
        try
        {
            await new JsonFindingsExporter().WriteFindingsAsync(ReportOf(Result("AD-0301", CheckOutcome.Fail), Result("X-1", CheckOutcome.Pass)), path);
            using var json = JsonDocument.Parse(File.ReadAllText(path));

            Assert.Equal(CisControlCatalog.Version, json.RootElement.GetProperty("scannerData").GetProperty("cisControlsVersion").GetString());
            var items = json.RootElement.GetProperty("items").EnumerateArray().ToList();
            var pa001 = items.Single(f => f.GetProperty("id").GetString() == "AD-0301");
            var mapped = pa001.GetProperty("check").GetProperty("cisControls").EnumerateArray().ToList();
            Assert.Equal(new[] { "5.4", "6.8" }, mapped.Select(m => m.GetProperty("safeguard").GetString()));
            Assert.Equal(5, mapped[0].GetProperty("control").GetInt32());
            // the core names each safeguard as "<safeguard> <title>"
            Assert.Equal(mapped.Select(m => $"{m.GetProperty("safeguard").GetString()} {m.GetProperty("title").GetString()}"),
                pa001.GetProperty("controls").EnumerateArray().Select(c => c.GetString()));
            var x1 = items.Single(f => f.GetProperty("id").GetString() == "X-1");
            Assert.Empty(x1.GetProperty("check").GetProperty("cisControls").EnumerateArray());
            Assert.Empty(x1.GetProperty("controls").EnumerateArray());
        }
        finally
        {
            File.Delete(path);
        }
    }

}
