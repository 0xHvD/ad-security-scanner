using System.Text.Json;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Cli;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The AD security check: audit areas, command line and the findings JSON they write.</summary>
public sealed class AuditAreaTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("adsecscan-profile-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    // ---- catalog

    [Fact]
    public void The_catalog_has_the_thirteen_audit_areas_of_the_csv_in_order()
    {
        Assert.Equal(Enumerable.Range(1, 13).Select(i => $"PG{i:00}"), AuditAreaCatalog.Areas.Select(a => a.Id));
        Assert.Equal("Angriffspfadanalyse", AuditAreaCatalog.Areas[12].Title.De);
        Assert.All(AuditAreaCatalog.Areas, a => Assert.False(string.IsNullOrWhiteSpace(a.Summary.De) || string.IsNullOrWhiteSpace(a.Title.En)));
    }

    [Fact]
    public void Every_check_has_exactly_one_primary_audit_area_and_every_listed_check_exists()
    {
        var registered = CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var primary = AuditAreaCatalog.Areas.SelectMany(a => a.Checks).ToList();

        Assert.Equal(primary.Count, primary.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Empty(registered.Except(primary, StringComparer.OrdinalIgnoreCase));
        Assert.Empty(primary.Concat(AuditAreaCatalog.Areas.SelectMany(a => a.RelatedChecks)).Except(registered, StringComparer.OrdinalIgnoreCase));
        Assert.All(AuditAreaCatalog.Areas, a => Assert.Empty(a.RelatedChecks.Intersect(a.Checks, StringComparer.OrdinalIgnoreCase)));
    }

    [Fact]
    public void A_related_check_is_shown_under_its_primary_area()
    {
        Assert.Equal("PG11", AuditAreaCatalog.AreaOf("AD-1106")!.Id);
        Assert.Equal(new[] { "PG11", "PG02" }, AuditAreaCatalog.AllAreasOf("AD-1106").Select(a => a.Id));
    }

    // ---- command line

    [Fact]
    public async Task There_is_no_choice_of_a_profile()
    {
        Assert.Equal(2, await new ScanRunner().RunAsync(new[] { "--simulate", "--profile", "advanced", "--language", "en" }));
    }

    [Fact]
    public async Task The_scanner_writes_its_files_with_its_own_name()
    {
        var exit = await new ScanRunner().RunAsync(new[] { "--simulate", "--language", "en", "--output", _directory + Path.DirectorySeparatorChar });

        Assert.Equal(0, exit);
        var file = Assert.Single(Directory.GetFiles(_directory, "*.json"));
        Assert.Matches(@"^ad-security_lab\.local_\d{8}-\d{4}\.json$", Path.GetFileName(file));
        var stem = file[..^ReportOutput.FindingsSuffix.Length];
        Assert.Equal(new[] { stem + ".html", file, stem + ".md" }, Directory.GetFiles(_directory).Order(StringComparer.Ordinal));
    }

    // ---- findings JSON

    private async Task<JsonElement> RunAsync(string language = "en")
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var report = await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory()).RunAsync(context);
        var path = Path.Combine(_directory, "findings.json");
        await new JsonFindingsExporter().WriteFindingsAsync(report, path, language);
        return JsonDocument.Parse(await File.ReadAllTextAsync(path)).RootElement.Clone();
    }

    [Fact]
    public async Task The_json_names_the_tool_and_assesses_all_areas()
    {
        var root = await RunAsync();
        var metadata = root.GetProperty("metadata");

        Assert.Equal(JsonFindingsExporter.SchemaVersion, metadata.GetProperty("schemaVersion").GetString());
        Assert.Equal("ad", metadata.GetProperty("profile").GetString());
        var tool = metadata.GetProperty("tool");
        Assert.Equal("Security Scanner", tool.GetProperty("product").GetString());
        Assert.Equal("ad-security-scanner", tool.GetProperty("name").GetString());
        Assert.Matches(@"^v\d+\.\d+\.\d+$", tool.GetProperty("version").GetString());
        Assert.Equal(AuditAreaCatalog.Areas.Select(a => a.Id), root.GetProperty("areas").EnumerateArray().Select(a => a.GetProperty("id").GetString()));

        var items = root.GetProperty("items").EnumerateArray().ToList();
        Assert.Equal(root.GetProperty("scannerData").GetProperty("checksRun").GetInt32(), items.Count);
    }

    [Fact]
    public async Task An_audit_area_counts_its_checks_and_lists_its_open_findings_and_manual_review()
    {
        // the titles of an area are written in the language of the file
        var root = await RunAsync("de");
        var area = root.GetProperty("areas").EnumerateArray().First(a => a.GetProperty("id").GetString() == "PG02");
        var items = root.GetProperty("items").EnumerateArray()
            .Where(f => f.GetProperty("areas").EnumerateArray().Any(a => a.GetString() == "PG02"))
            .ToList();

        Assert.Equal("Kennwort-, Konto- und Fine Grained Password Policies", area.GetProperty("title").GetString());
        var counts = area.GetProperty("counts");
        Assert.Equal(items.Count, counts.GetProperty("total").GetInt32());
        // the area lists its checks in the order of the catalog, the file in the order of the run
        var catalog = AuditAreaCatalog.Areas.Single(x => x.Id == "PG02").AllChecks.ToList();
        Assert.Equal(items.Select(f => f.GetProperty("id").GetString()!).OrderBy(catalog.IndexOf), area.GetProperty("itemIds").EnumerateArray().Select(e => e.GetString()!));
        // a warning is not met: it counts as fail like a failure
        var notMet = items.Where(f => f.GetProperty("displayStatus").GetString() == "fail").ToList();
        Assert.Equal(notMet.Count, counts.GetProperty("fail").GetInt32());
        Assert.Equal(items.Count(f => f.GetProperty("status").GetString() is "Fail" or "Warning"
                                      && f.GetProperty("check").GetProperty("assessment").GetString() is "complete" or "partial"), counts.GetProperty("fail").GetInt32());
        Assert.Equal("fail", area.GetProperty("status").GetString());
        var open = area.GetProperty("openItemIds").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains("AD-0204", open);
        Assert.Equal(notMet.Select(f => f.GetProperty("id").GetString()).OrderBy(x => x), open.OrderBy(x => x));
        var manualReview = area.GetProperty("manualReview").EnumerateArray().ToList();
        Assert.NotEmpty(manualReview);
        Assert.Equal(manualReview.Count, counts.GetProperty("manualReview").GetInt32());
        Assert.Equal("PG02-MR-01", manualReview[0].GetProperty("id").GetString());
        Assert.All(manualReview, m => Assert.False(string.IsNullOrWhiteSpace(m.GetProperty("title").GetString())));
        Assert.True(area.GetProperty("score").GetInt32() is >= 0 and <= 100);
    }

    [Fact]
    public async Task The_json_carries_the_attack_paths()
    {
        var root = await RunAsync();

        var path = root.GetProperty("items").EnumerateArray().Single(f => f.GetProperty("id").GetString() == "AD-1301");
        Assert.Equal("PG13", path.GetProperty("area").GetString());
        var paths = path.GetProperty("check").GetProperty("data").GetProperty("attackPaths").EnumerateArray().ToList();
        Assert.NotEmpty(paths);
        var first = paths[0];   // camelCase like the rest of the file
        Assert.Equal("broad", first.GetProperty("entryKind").GetString());
        Assert.NotEqual("tier0", first.GetProperty("steps").EnumerateArray().Last().GetProperty("toKind").GetString());
    }

    [Fact]
    public async Task A_finding_without_structured_data_has_data_null()
    {
        var root = await RunAsync();
        var item = root.GetProperty("items").EnumerateArray().Single(f => f.GetProperty("id").GetString() == "AD-0301");
        Assert.Equal(JsonValueKind.Null, item.GetProperty("check").GetProperty("data").ValueKind);
    }

    [Fact]
    public void The_certificate_services_are_listed_by_technique_and_then_by_cryptography()
    {
        var checks = AuditAreaCatalog.Areas.Single(a => a.Id == "PG10").Checks;

        Assert.Equal(Enumerable.Range(1, 16).Select(n => $"PKI-ESC{n}").Concat(new[] { "AD-1001", "AD-1002", "AD-1003" }), checks.Take(19));
    }
}
