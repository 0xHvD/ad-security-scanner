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
        var entries = System.Text.RegularExpressions.Regex.Matches(items, "^### (.+)$", System.Text.RegularExpressions.RegexOptions.Multiline).Select(m => m.Groups[1].Value);

        Assert.Equal(expected, entries.Order(StringComparer.Ordinal));
        Assert.Equal(expected.Count(), System.Text.RegularExpressions.Regex.Matches(items, "^- status: ", System.Text.RegularExpressions.RegexOptions.Multiline).Count);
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

    [Fact]
    public async Task The_dashboard_has_the_timeline_only_when_an_earlier_run_was_compared()
    {
        await RunAsync("--language", "en");
        Assert.Contains("\"history\":null", Read("run.html"));

        var history = Path.Combine(_folder, "history");
        Directory.CreateDirectory(history);
        File.Move(Path.Combine(_folder, "run.json"), Path.Combine(history, "earlier.json"));
        await RunAsync("--language", "en", "--history", history);

        Assert.Contains("\"history\":{\"runs\":[{\"time\":", Read("run.html"));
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

        Assert.Contains("\"chokePoints\":[{\"node\":\"OU=Servers\",\"paths\":2},{\"node\":\"OU=Service\",\"paths\":2}]", Read("run.html"));
        Assert.Contains("krbtgt password last set " + DateTimeOffset.UtcNow.AddDays(-1300).ToString("yyyy-MM-dd"), Read("run.json"));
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
