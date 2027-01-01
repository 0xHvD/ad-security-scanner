using System.Text.Json;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class ReportingTests : IDisposable
{
    private const string Payload = "<script>alert('x')</script>";
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-tests-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    private static CheckResult Result(string id, CheckOutcome outcome, string summary = "summary", params string[] details)
    {
        var result = new CheckResult(new CheckDefinition(id, "Title " + id, "Operations", "Description of " + id, CheckSeverity.High))
        {
            Outcome = outcome,
            RiskScore = outcome == CheckOutcome.Pass ? 0 : 70,
            Summary = summary,
            Remediation = "Fix it",
            BestPracticeReference = "https://learn.microsoft.com/example"
        };
        foreach (var detail in details)
        {
            result.AddFindingDetail(detail);
        }

        return result;
    }

    private static AssessmentReport Report(string[] args, params CheckResult[] results)
    {
        var report = new AssessmentReport(AssessmentContext.FromCommandLine(args));
        foreach (var result in results)
        {
            report.AddResult(result);
        }

        report.MarkCompleted();
        return report;
    }

    private async Task<JsonElement> ExportAsync(AssessmentReport report)
    {
        var path = Path.Combine(_directory, "nested", "findings.json");
        await new JsonFindingsExporter().WriteFindingsAsync(report, path);
        return JsonDocument.Parse(await File.ReadAllTextAsync(path)).RootElement.Clone();
    }

    [Fact]
    public async Task Json_export_contains_posture_metadata_and_one_entry_per_check()
    {
        var report = Report(new[] { "--domain", "corp.example.com" },
            Result("X-1", CheckOutcome.Fail, "bad", "obj1", "obj2"), Result("X-2", CheckOutcome.Pass), Result("X-3", CheckOutcome.Warning));

        var json = await ExportAsync(report);

        Assert.Equal("4.0", json.GetProperty("metadata").GetProperty("schemaVersion").GetString());
        var target = json.GetProperty("metadata").GetProperty("target");
        Assert.Equal("domain", target.GetProperty("kind").GetString());
        Assert.Equal("corp.example.com", target.GetProperty("domain").GetString());
        Assert.Equal("corp.example.com", target.GetProperty("name").GetString());
        Assert.Equal(2, json.GetProperty("scannerData").GetProperty("totalFindings").GetInt32());
        Assert.Equal(JsonValueKind.Number, json.GetProperty("rating").GetProperty("score").ValueKind);
        Assert.False(string.IsNullOrEmpty(json.GetProperty("rating").GetProperty("grade").GetString()));

        var items = json.GetProperty("items").EnumerateArray().ToList();
        Assert.Equal(new[] { "X-1", "X-2", "X-3" }, items.Select(f => f.GetProperty("id").GetString()).ToArray());
        Assert.All(items, f => Assert.Equal("check", f.GetProperty("kind").GetString()));
        var first = items[0];
        Assert.Equal("Fail", first.GetProperty("status").GetString());
        Assert.Equal("fail", first.GetProperty("displayStatus").GetString());
        Assert.Equal("High", first.GetProperty("severity").GetString());
        Assert.Equal(2, first.GetProperty("check").GetProperty("affectedCount").GetInt32());
        Assert.Equal(new[] { "obj1", "obj2" }, first.GetProperty("check").GetProperty("details").EnumerateArray().Select(e => e.GetString()).ToArray());
        Assert.Equal("Fix it", first.GetProperty("recommendation").GetString());

        // a warning keeps its status, but the documents show it as not met
        Assert.Equal("Warning", items[2].GetProperty("status").GetString());
        Assert.Equal("fail", items[2].GetProperty("displayStatus").GetString());
        Assert.Equal("pass", items[1].GetProperty("displayStatus").GetString());
    }

    [Fact]
    public async Task Json_export_keeps_special_characters_and_unicode_intact()
    {
        var report = Report(new[] { "--simulate" }, Result("X-1", CheckOutcome.Fail, "Größe \"quoted\" \\ <tag> — ✓", "C:\\temp\\ü.txt"));

        var json = await ExportAsync(report);

        var item = json.GetProperty("items")[0];
        Assert.Equal("Größe \"quoted\" \\ <tag> — ✓", item.GetProperty("summary").GetString());
        Assert.Equal("C:\\temp\\ü.txt", item.GetProperty("check").GetProperty("details")[0].GetString());
    }

    [Fact]
    public async Task Json_export_of_an_empty_report_is_valid()
    {
        var json = await ExportAsync(Report(new[] { "--simulate" }));

        Assert.Equal(0, json.GetProperty("items").GetArrayLength());
        Assert.Equal(0, json.GetProperty("scannerData").GetProperty("totalFindings").GetInt32());
        Assert.Equal(0, json.GetProperty("rating").GetProperty("counts").GetProperty("total").GetInt32());
    }

    [Fact]
    public async Task Json_export_marks_unassessed_checks_and_reports_the_weight_used_for_scoring()
    {
        var json = await ExportAsync(Report(new[] { "--simulate" }, Result("X-1", CheckOutcome.NotApplicable), Result("X-2", CheckOutcome.Error)));

        var items = json.GetProperty("items").EnumerateArray().ToList();
        Assert.Equal("NotApplicable", items[0].GetProperty("status").GetString());
        Assert.Equal("Error", items[1].GetProperty("status").GetString());
        Assert.All(items, f => Assert.Equal("notAssessable", f.GetProperty("displayStatus").GetString()));
        Assert.All(items, f => Assert.True(f.GetProperty("check").GetProperty("postureWeight").GetDouble() > 0));
        Assert.True(json.GetProperty("rating").GetProperty("coverage").GetInt32() < 100);
    }

    [Fact]
    public async Task A_run_without_enough_assessed_checks_has_no_index_in_the_json_and_unassessed_categories_have_none()
    {
        var unread = Result("A", CheckOutcome.NotApplicable);
        var report = Report(new[] { "--simulate" }, unread, Result("B", CheckOutcome.NotApplicable), Result("C", CheckOutcome.Pass));

        var json = await ExportAsync(report);

        var rating = json.GetProperty("rating");
        Assert.Equal(JsonValueKind.Null, rating.GetProperty("score").ValueKind);
        Assert.Equal("N/A", rating.GetProperty("grade").GetString());
        Assert.Equal(JsonValueKind.Null, json.GetProperty("scannerData").GetProperty("posture").GetProperty("rawIndex").ValueKind);
        Assert.Equal(JsonValueKind.Null, json.GetProperty("actionPlan").GetProperty("scoreNow").ValueKind);
        Assert.Equal(JsonValueKind.Null, json.GetProperty("items")[0].GetProperty("check").GetProperty("cvssVector").ValueKind);
    }
}
