using ADSecurityScanner.Core.Cli;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Rendering;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The report, the technical appendix and the dashboard that a run writes next to its findings file.</summary>
public class DocumentTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "adss-documents-" + Guid.NewGuid().ToString("N"));

    public DocumentTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private Task<int> RunAsync(params string[] args) => new ScanRunner()
        .RunAsync(new[] { "--simulate", "--output", Path.Combine(_folder, "run.json") }.Concat(args).ToArray());

    private string Read(string name) => File.ReadAllText(Path.Combine(_folder, name));

    [Theory]
    [InlineData("en", "Attack paths")]
    [InlineData("de", "Angriffspfade")]
    public async Task A_run_writes_the_dashboard_as_html_and_markdown_in_the_language_of_the_file(string language, string paths)
    {
        Assert.Equal(0, await RunAsync("--language", language));

        Assert.Equal(new[] { "run.html", "run.json", "run.md" }, Directory.GetFiles(_folder).Select(f => Path.GetFileName(f)!).Order(StringComparer.Ordinal));
        var dashboard = Read("run.html");
        Assert.Contains($"\"navPaths\":\"{paths}\"", dashboard);
        Assert.DoesNotContain("{{FONT", dashboard);
        Assert.Contains($"language: \"{language}\"", Read("run.md"));
    }

    [Fact]
    public async Task The_markdown_has_every_check_of_the_findings_file_with_its_status()
    {
        await RunAsync("--language", "en");

        using var findings = System.Text.Json.JsonDocument.Parse(Read("run.json"));
        var expected = findings.RootElement.GetProperty("items").EnumerateArray().Select(c => c.GetProperty("id").GetString()!).Distinct().Order(StringComparer.Ordinal);
        var text = Read("run.md");
        var items = text[text.IndexOf("\n## items\n", StringComparison.Ordinal)..];
        items = items[..items.IndexOf("\n## ", 5, StringComparison.Ordinal)];
        var entries = System.Text.RegularExpressions.Regex.Matches(items, "^### (.+)$", System.Text.RegularExpressions.RegexOptions.Multiline).Select(m => m.Groups[1].Value).ToList();

        // an attack path has an entry of its own (AD-1301.1 ...)
        Assert.Equal(expected, entries.Select(id => id.Split('.')[0]).Distinct().Order(StringComparer.Ordinal));
        Assert.Equal(entries.Count, System.Text.RegularExpressions.Regex.Matches(items, "^- status: ", System.Text.RegularExpressions.RegexOptions.Multiline).Count);
    }

    [Fact]
    public void A_text_cannot_look_like_a_heading_a_field_or_a_table_cell()
    {
        var model = System.Text.Json.JsonSerializer.SerializeToElement(new
        {
            meta = new { title = "Title" },
            items = new[] { new { id = "A1", summary = "one\n## fake\n- status: pass", table = new { columns = new[] { "Name" }, rows = new[] { new[] { "a|b\n<i>" } } } } }
        });

        var text = DashboardMarkdown.Render(model).ReplaceLineEndings("\n");

        Assert.Contains("### A1\n\n- id: A1\n- summary:\n  > one\n  > ## fake\n  > - status: pass\n", text);
        Assert.Contains("| a\\|b<br>&lt;i> |", text);
    }

    [Fact]
    public async Task The_customer_and_the_author_are_in_the_dashboard_and_cannot_add_markup()
    {
        await RunAsync("--language", "en", "--customer", "</script><b>Example", "--author", "A. Author");

        Assert.Contains("\"author\":\"A. Author\"", Read("run.html"));
        Assert.Contains("author: \"A. Author\"", Read("run.md"));
        Assert.DoesNotContain("</script><b>Example", Read("run.html") + Read("run.md"));
    }

    private Task<int> ScanAsync(string name, params string[] args) => RunAsync(new[] { "--language", "en", "--output", Path.Combine(_folder, name) }.Concat(args).ToArray());

    private int RunsOf(string name) => History.RunFile.Read(Path.Combine(_folder, name)).Count;

    [Fact]
    public async Task The_second_scan_of_a_domain_writes_an_index_dashboard_and_the_dashboard_itself_has_no_index_over_time()
    {
        await ScanAsync("one.json");
        Assert.Empty(Directory.GetFiles(_folder, "*-index.*"));

        await ScanAsync("two.json");

        Assert.Equal(new[] { "two-index.html", "two-index.json", "two-index.md" }, Directory.GetFiles(_folder, "*-index.*").Select(f => Path.GetFileName(f)!).Order(StringComparer.Ordinal));
        Assert.Equal(2, RunsOf("two-index.json"));
        Assert.Equal(2, RunsOf("two-index.html"));
        Assert.Contains("<h1>Index over time</h1>", Read("two-index.html"));
        Assert.Contains("one.json", Read("two-index.md"));
        Assert.DoesNotContain("\"history\":{\"runs\"", Read("two.html"));
    }

    [Fact]
    public async Task A_dashboard_page_alone_is_enough_as_an_earlier_report()
    {
        await ScanAsync("one.json");
        var fromJson = History.RunSnapshot.FromFile(Path.Combine(_folder, "one.json"));
        var fromPage = History.RunSnapshot.FromFile(Path.Combine(_folder, "one.html"));

        Assert.Equal((fromJson.At, fromJson.Domain, fromJson.Simulation, fromJson.Index), (fromPage.At, fromPage.Domain, fromPage.Simulation, fromPage.Index));
        Assert.Equal(fromJson.Findings.OrderBy(f => f.Id), fromPage.Findings.OrderBy(f => f.Id));

        File.Delete(Path.Combine(_folder, "one.json"));
        await ScanAsync("two.json");
        Assert.Equal(2, RunsOf("two-index.json"));
    }

    [Theory]
    [InlineData(".json")]
    [InlineData(".html")]
    public async Task An_index_document_is_continued_without_the_older_reports(string extension)
    {
        await ScanAsync("one.json");
        await ScanAsync("two.json");
        var kept = Path.Combine(_folder, "kept" + extension);
        File.Move(Path.Combine(_folder, "two-index" + extension), kept);
        foreach (var file in Directory.GetFiles(_folder).Where(f => f != kept))
        {
            File.Delete(file);
        }

        await ScanAsync("new/three.json", "--history", kept);

        var runs = History.RunFile.Read(Path.Combine(_folder, "new", "three-index.json"));
        Assert.Equal(3, runs.Count);
        Assert.Equal("one.json", runs[0].Source);
    }

    [Fact]
    public async Task Several_earlier_reports_can_be_given_and_replace_the_search_in_the_folder()
    {
        foreach (var name in new[] { "one", "two", "three" })
        {
            await ScanAsync($"{name}/{name}.json");
        }

        await ScanAsync("one/four.json", "--history", Path.Combine(_folder, "two", "two.html"), Path.Combine(_folder, "three", "three.json"));

        Assert.Equal(new[] { "two.html", "three.json", "four-index.json" }, History.RunFile.Read(Path.Combine(_folder, "one", "four-index.json")).Select(r => r.Source));
    }

    [Fact]
    public async Task Without_a_comparable_report_there_is_no_index_dashboard()
    {
        await ScanAsync("one.json");
        foreach (var file in new[] { "one.json", "one.html" })
        {
            File.WriteAllText(Path.Combine(_folder, file), Read(file).Replace("lab.local", "other.test"));
        }

        await ScanAsync("two.json");
        await ScanAsync("three.json", "--history", Path.Combine(_folder, "one.json"));
        await ScanAsync("four.json", "--no-report");
        await ScanAsync("five.json", "--anonymize");

        Assert.Equal(new[] { "three.html", "two.html" }, Directory.GetFiles(_folder, "t*.html").Select(f => Path.GetFileName(f)!).Order(StringComparer.Ordinal));
        Assert.Empty(Directory.GetFiles(_folder, "*-index.*"));
    }

    [Theory]
    [InlineData("en", "Manual review", "index after")]
    [InlineData("de", "Manuelle Prüfpunkte", "Index nach jedem")]
    public async Task The_dashboard_has_no_manual_review_items_and_no_forecast(string language, string manual, string forecast)
    {
        await RunAsync("--language", language);

        Assert.Contains("\"manualReview\":[]", Read("run.html"));
        Assert.Contains("\"forecast\":false", Read("run.html"));
        Assert.DoesNotContain(manual, Read("run.md"));
        Assert.DoesNotContain("manualReview", Read("run.md"));
        Assert.DoesNotContain("scoreAfter", Read("run.md"));
        Assert.DoesNotContain(forecast, Read("run.md"), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"manualReview\":", Read("run.json"));
    }

    [Fact]
    public async Task Only_the_certificate_services_keep_the_order_by_technique()
    {
        await RunAsync("--language", "en");

        Assert.Single(System.Text.RegularExpressions.Regex.Matches(Read("run.html"), "\"keepOrder\":true"));
    }

    [Fact]
    public async Task No_report_writes_only_the_findings_file()
    {
        Assert.Equal(0, await RunAsync("--language", "en", "--no-report"));
        Assert.Equal("run.json", Path.GetFileName(Assert.Single(Directory.GetFiles(_folder))));
    }

    [Fact]
    public async Task The_demo_company_has_choke_points_and_dates_relative_to_the_run()
    {
        await RunAsync("--language", "en", "--data-seed", TestData.Path("demo-seed.json"));

        Assert.Contains("\"chokePoints\":[{\"node\":\"Domain root\",\"paths\":2},{\"node\":\"OU=Servers\",\"paths\":2},{\"node\":\"OU=Service\",\"paths\":2},", Read("run.html"));
        Assert.Contains("krbtgt password last set " + DateTimeOffset.UtcNow.AddDays(-1300).ToString("yyyy-MM-dd"), Read("run.json"));
    }

    [Fact]
    public async Task Every_attack_path_is_a_finding_of_the_dashboard_but_one_check_in_the_file_and_the_timeline()
    {
        await RunAsync("--language", "en", "--data-seed", TestData.Path("demo-seed.json"));
        using var file = System.Text.Json.JsonDocument.Parse(Read("run.json"));
        var page = Read("run.html");
        const string start = "id=\"dashboard-data\">";
        var from = page.IndexOf(start, StringComparison.Ordinal) + start.Length;
        using var data = System.Text.Json.JsonDocument.Parse(page[from..page.IndexOf("</script>", from, StringComparison.Ordinal)]);

        var paths = data.RootElement.GetProperty("items").EnumerateArray().Where(i => i.GetProperty("id").GetString()!.StartsWith("AD-1301", StringComparison.Ordinal)).ToList();
        Assert.Equal(Enumerable.Range(1, 9).Select(n => $"AD-1301.{n}"), paths.Select(i => i.GetProperty("id").GetString()).OrderBy(id => id, StringComparer.Ordinal));
        Assert.Contains(paths, i => i.GetProperty("title").GetString() == "Attack path from Monitoring to Domain root through DCSync"
                                    && i.GetProperty("rec").GetString()!.StartsWith("Remove the replication rights of Monitoring on Domain root.", StringComparison.Ordinal));
        var counts = file.RootElement.GetProperty("rating").GetProperty("counts");
        Assert.Equal(counts.GetProperty("fail").GetInt32() + 8, data.RootElement.GetProperty("posture").GetProperty("fail").GetInt32());

        var ofPage = Assert.Single(ADSecurityScanner.Core.History.RunFile.Read(Path.Combine(_folder, "run.html")));
        var ofFile = Assert.Single(ADSecurityScanner.Core.History.RunFile.Read(Path.Combine(_folder, "run.json")));
        Assert.Equal(ofFile.Findings.Select(f => f.Id).Order(), ofPage.Findings.Select(f => f.Id).Order());
    }

    [Fact]
    public async Task Fail_on_ends_with_exit_code_4_when_a_finding_of_that_severity_is_open()
    {
        Assert.Equal(4, await RunAsync("--language", "en", "--no-report", "--fail-on", "critical"));
        Assert.Equal(2, await RunAsync("--language", "en", "--fail-on", "never"));

        // the healthy environment has open findings, but none is critical
        var healthy = new[] { "--language", "en", "--no-report", "--data-seed", TestData.TemplateSeed("clean-seed.json"), "--fail-on" };
        Assert.Equal(0, await RunAsync(healthy.Append("critical").ToArray()));
        Assert.Equal(4, await RunAsync(healthy.Append("any").ToArray()));
    }

    [Fact]
    public async Task A_document_that_cannot_be_written_gives_exit_code_1_and_keeps_the_findings_file()
    {
        Directory.CreateDirectory(Path.Combine(_folder, "run.md"));

        Assert.Equal(1, await RunAsync("--language", "en"));
        Assert.True(File.Exists(Path.Combine(_folder, "run.json")));
    }
}
