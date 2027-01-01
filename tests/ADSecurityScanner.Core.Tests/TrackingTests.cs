using System.Text.Json;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Tracking;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The status of open findings (planned, resolved by a third party, accepted risk) from the tracking file and the exceptions file.</summary>
public class TrackingTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-tracking-" + Guid.NewGuid().ToString("N"));

    public TrackingTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string Write(string content, string name = "tracking.json")
    {
        var path = Path.Combine(_directory, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void A_tracking_file_lists_planned_fixes_and_risks_that_another_control_covers()
    {
        var path = Write("""
            { "findings": [
              { "id": "AD-0501", "status": "planned", "owner": "Directory team", "due": "2026-12-31", "ticket": "INC-1", "note": "next window" },
              { "id": "AD-0208", "status": "thirdParty", "owner": "SOC", "note": "EDR blocks it" } ] }
            """);

        var tracking = FindingTracking.Load(path);

        Assert.Equal(2, tracking.Entries.Count);
        var planned = tracking.For("ad-0501")!;     // the id is not case sensitive
        Assert.Equal(TrackingStatus.Planned, planned.Kind);
        Assert.Equal(new DateOnly(2026, 12, 31), planned.Due);
        Assert.Equal(TrackingStatus.ThirdParty, tracking.For("AD-0208")!.Kind);
        Assert.Null(tracking.For("AD-0701"));
        Assert.True(FindingTracking.Empty.IsEmpty);
    }

    [Theory]
    [InlineData("""{ "findings": [ { "status": "planned" } ] }""", "\"id\"")]
    [InlineData("""{ "findings": [ { "id": "A", "status": "accepted", "note": "x" } ] }""", "--exceptions")]
    [InlineData("""{ "findings": [ { "id": "A", "status": "done" } ] }""", "\"planned\" or \"thirdParty\"")]
    [InlineData("""{ "findings": [ { "id": "A" } ] }""", "\"status\"")]
    [InlineData("""{ "findings": [ { "id": "A", "status": "thirdParty" } ] }""", "\"note\" is required")]
    [InlineData("""{ "findings": [ { "id": "A", "status": "planned" }, { "id": "a", "status": "planned" } ] }""", "more than once")]
    [InlineData("""{ "findings": [ { "id": "A", "status": "planned", "due": "31.12.2026" } ] }""", "yyyy-MM-dd")]
    [InlineData("""{ "findings": [ { "id": "A", "status": "planned", "colour": "red" } ] }""", "not valid")]
    [InlineData("not json", "not valid")]
    public void A_file_that_is_wrong_is_refused_with_a_message_that_says_what_to_correct(string content, string expected)
    {
        var path = Write(content);

        var error = Assert.Throws<InvalidDataException>(() => FindingTracking.Load(path));

        Assert.Contains(expected, error.Message);
    }

    [Fact]
    public void The_sample_tracking_file_is_valid_and_names_checks_that_exist()
    {
        var tracking = FindingTracking.Load(TestData.Path("sample-tracking.json"));
        var ids = CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).ToList();

        Assert.NotEmpty(tracking.Entries);
        Assert.All(tracking.Entries, e => Assert.Contains(e.Id, ids, StringComparer.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_missing_file_is_an_error()
    {
        Assert.Throws<FileNotFoundException>(() => FindingTracking.Load(Path.Combine(_directory, "nope.json")));
    }

    [Fact]
    public void The_review_names_entries_that_have_no_effect_lack_a_date_or_are_late()
    {
        var tracking = new FindingTracking(new[]
        {
            new TrackedFinding { Id = "NO-SUCH", Status = "planned", Due = new DateOnly(2027, 1, 1) },
            new TrackedFinding { Id = "FIXED", Status = "planned", Due = new DateOnly(2027, 1, 1) },
            new TrackedFinding { Id = "UNDATED", Status = "planned" },
            new TrackedFinding { Id = "LATE", Status = "planned", Due = new DateOnly(2026, 1, 1) },
            new TrackedFinding { Id = "FINE", Status = "planned", Due = new DateOnly(2027, 1, 1) },
            new TrackedFinding { Id = "COVERED", Status = "thirdParty", Note = "EDR" }
        });

        var notes = tracking.Review(new DateOnly(2026, 10, 10), new[] { "FIXED", "UNDATED", "LATE", "FINE", "COVERED" }, new[] { "UNDATED", "LATE", "FINE", "COVERED" });

        Assert.Equal(4, notes.Count);
        Assert.Contains(notes, n => n.StartsWith("NO-SUCH") && n.Contains("no check"));
        Assert.Contains(notes, n => n.StartsWith("FIXED") && n.Contains("not open"));
        Assert.Contains(notes, n => n.StartsWith("UNDATED") && n.Contains("no date"));
        Assert.Contains(notes, n => n.StartsWith("LATE") && n.Contains("2026-01-01") && n.Contains("passed"));
    }

    [Fact]
    public void The_command_line_takes_the_tracking_file_and_the_history_folder_and_they_need_a_value()
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate", "--tracking", "t.json", "--history", "reports", "old.html" });

        Assert.Equal("t.json", context.TrackingPath);
        Assert.Equal(new[] { "reports", "old.html" }, context.HistoryPaths);
        Assert.Equal("t.json", context.WithLanguage("de").TrackingPath);
        Assert.Throws<ArgumentException>(() => AssessmentContext.FromCommandLine(new[] { "--tracking" }));
        Assert.Throws<ArgumentException>(() => AssessmentContext.FromCommandLine(new[] { "--history", "--simulate" }));
        Assert.Null(AssessmentContext.FromCommandLine(new[] { "--simulate" }).TrackingPath);
    }

    private async Task<AssessmentReport> RunAsync(string trackingJson, params string[] more)
    {
        var path = Write(trackingJson);
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate", "--tracking", path }.Concat(more).ToArray());
        return await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory()).RunAsync(context);
    }

    private const string Planned = """
        { "findings": [
          { "id": "AD-0807", "status": "planned", "owner": "Directory team", "due": "2020-01-31", "ticket": "INC-4711", "note": "next window" },
          { "id": "AD-0802", "status": "thirdParty", "owner": "SOC", "note": "EDR covers it" },
          { "id": "NO-SUCH", "status": "planned", "due": "2030-01-01" } ] }
        """;

    [Fact]
    public async Task A_tracked_finding_stays_in_the_posture_index()
    {
        var plain = await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory()).RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }));
        var tracked = await RunAsync(Planned);

        Assert.Equal(plain.Posture().Index, tracked.Posture().Index);
        Assert.Equal(plain.Results.First(r => r.Definition.Id == "AD-0807").Outcome, tracked.Results.First(r => r.Definition.Id == "AD-0807").Outcome);
    }

    [Fact]
    public async Task The_findings_json_says_where_each_open_finding_stands()
    {
        var report = await RunAsync(Planned);
        var path = Path.Combine(_directory, "out.json");
        await new JsonFindingsExporter().WriteFindingsAsync(report, path);
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        JsonElement Tracking(string id) => document.RootElement.GetProperty("items").EnumerateArray().Single(f => f.GetProperty("id").GetString() == id)
            .GetProperty("check").GetProperty("tracking");

        Assert.Equal("planned", Tracking("AD-0807").GetProperty("status").GetString());
        Assert.Equal("INC-4711", Tracking("AD-0807").GetProperty("ticket").GetString());
        Assert.Equal("thirdParty", Tracking("AD-0802").GetProperty("status").GetString());
        // an open finding without an entry in the tracking file has no owner, due date, ticket or note
        var open = Tracking("AD-0702");
        Assert.Equal("open", open.GetProperty("status").GetString());
        Assert.All(new[] { "owner", "due", "ticket", "note" }, field => Assert.Equal(JsonValueKind.Null, open.GetProperty(field).ValueKind));
        Assert.Equal("tracking.json", document.RootElement.GetProperty("scannerData").GetProperty("trackingFile").GetString());
    }

    [Fact]
    public void A_former_id_is_named_with_its_successors_and_only_a_renamed_check_keeps_its_history()
    {
        var known = Execution.CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).ToList();
        var tracking = new FindingTracking(new[] { new TrackedFinding { Id = "CP-AD-061", Status = "thirdParty", Note = "x" } });
        Assert.Contains("PKI-ESC1, PKI-ESC2, PKI-ESC3", Assert.Single(tracking.Review(new DateOnly(2026, 12, 27), known, known)));

        Assert.Equal("PKI-ESC7", Execution.FormerCheckIds.Current("CP-AD-124"));
        Assert.Equal("CP-AD-061", Execution.FormerCheckIds.Current("CP-AD-061"));
        Assert.All(new[] { "CP-AD-061", "AE010", "CP-AD-123", "CP-AD-124", "CP-AD-125" },
            id => Assert.All(Execution.FormerCheckIds.ReplacedBy(id)!.Split(", "), now => Assert.Contains(now, known)));
    }

    [Fact]
    public void An_id_from_before_the_numbering_by_area_still_works_in_the_files_of_the_user()
    {
        var known = Execution.CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).ToList();
        Assert.All(known.Where(id => Execution.FormerCheckIds.FormerOf(id) is not null),
            id => Assert.Equal(id, Execution.FormerCheckIds.Current(Execution.FormerCheckIds.FormerOf(id)!)));
        Assert.Equal("AD-0101", Execution.FormerCheckIds.Current("pc-trust-001"));

        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, """{ "findings": [ { "id": "PC-TRUST-001", "status": "thirdParty", "note": "x" } ] }""");
            Assert.NotNull(FindingTracking.Load(path).For("AD-0101"));
            File.WriteAllText(path, """{ "exceptions": [ { "id": "PC-TRUST-001", "reason": "x" } ] }""");
            Assert.Equal("AD-0101", Assert.Single(Exceptions.RiskExceptionList.Load(path).Entries).Id);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
