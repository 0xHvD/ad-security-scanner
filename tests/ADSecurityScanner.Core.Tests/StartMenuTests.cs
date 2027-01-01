using ADSecurityScanner.Core.Cli;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public sealed class StartMenuTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "adsecscan-menu-" + Guid.NewGuid().ToString("N"));

    public StartMenuTests() => Directory.CreateDirectory(_folder);

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private const string FindingsJson = """{"metadata":{"domain":"corp.example.com","completedAt":"2026-09-01T10:00:00+00:00"},"findings":[{"id":"AD-0501","category":"Accounts","severity":"High","outcome":"Pass"}]}""";

    private (StartSelection? Selection, string Output) Run(string input, string? detected = "corp.example.com", params string[] folders) =>
        RunWithLanguage("en", input, detected, folders);

    private (StartSelection? Selection, string Output) RunWithLanguage(string language, string input, string? detected = "corp.example.com", params string[] folders)
    {
        // tests that run in parallel change the language of the process (ScanRunner), so the menu gets its own
        using var scope = Loc.Use(language);
        var output = new StringWriter();
        var menu = new StartMenu(new StringReader(input), output, () => detected, folders, language);
        return (menu.Run(), output.ToString());
    }

    private string WriteFindings(string folder, string name = "ad-security-scanner-Report-1.json")
    {
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, name);
        File.WriteAllText(path, FindingsJson);
        return path;
    }

    [Fact]
    public void Start_with_enter_takes_the_detected_domain()
    {
        var (selection, output) = Run("\n\n");

        Assert.Equal(new StartSelection(false, "corp.example.com", null), selection);
        Assert.Contains("corp.example.com", output);
    }

    [Fact]
    public void A_typed_domain_replaces_the_detected_one()
    {
        var (selection, _) = Run("1\nother.test\n");

        Assert.Equal("other.test", selection!.Domain);
        Assert.Equal(new[] { "--domain", "other.test", "--language", "en" }, selection.ToArguments());
    }

    [Fact]
    public void Without_a_detected_domain_enter_leaves_the_domain_to_the_collector()
    {
        var (selection, output) = Run("1\n\n", detected: null);

        Assert.Null(selection!.Domain);
        Assert.Contains("current user", output);
    }

    [Fact]
    public void Simulation_mode_does_not_ask_for_a_domain_and_the_switches_combine()
    {
        var (selection, output) = Run("2\n1\n");

        Assert.Equal(new StartSelection(true, null, null), selection);
        Assert.Equal(new[] { "--simulate", "--language", "en" }, selection.ToArguments());
        Assert.DoesNotContain("Domain to assess", output);
    }

    [Fact]
    public void A_switch_can_be_turned_off_again()
    {
        var (selection, _) = Run("2\n2\n1\n\n");

        Assert.False(selection!.Simulate);
    }

    [Fact]
    public void The_timeline_uses_the_folder_when_it_holds_a_findings_file()
    {
        WriteFindings(_folder);

        var (selection, output) = Run("3\n2\n1\n", "x", _folder);

        Assert.Equal(_folder, selection!.HistoryPath);
        Assert.Contains("Found 1 findings file(s)", output);
        Assert.Equal(new[] { "--simulate", "--history", _folder, "--language", "en" }, selection.ToArguments());
    }

    [Fact]
    public void Without_a_findings_file_the_menu_asks_for_a_path_until_it_is_valid()
    {
        var empty = Path.Combine(_folder, "empty");
        Directory.CreateDirectory(empty);
        var file = WriteFindings(Path.Combine(_folder, "elsewhere"), "old.json");
        var notFindings = Path.Combine(_folder, "other.json");
        File.WriteAllText(notFindings, "{}");

        var (selection, output) = Run($"2\n3\n{notFindings}\n\"{file}\"\n1\n", "x", empty);

        Assert.Equal(file, selection!.HistoryPath);
        Assert.Contains("There is no findings file", output);
        Assert.Contains("is not an ad-security-scanner findings file", output);
    }

    [Fact]
    public void Cancelling_the_path_leaves_the_timeline_off()
    {
        var (selection, _) = Run("2\n3\n\n1\n", "x", Path.Combine(_folder, "missing"));

        Assert.Null(selection!.HistoryPath);
    }

    [Fact]
    public void Option_four_a_second_time_turns_the_timeline_off()
    {
        WriteFindings(_folder);

        var (selection, _) = Run("2\n3\n3\n1\n", "x", _folder);

        Assert.Null(selection!.HistoryPath);
    }

    [Fact]
    public void A_file_that_only_looks_like_a_findings_file_is_not_counted()
    {
        File.WriteAllText(Path.Combine(_folder, "x.json"), "not json");

        Assert.Equal(0, StartMenu.CountFindingsFiles(_folder));
        Assert.Equal(0, StartMenu.CountFindingsFiles(Path.Combine(_folder, "missing")));
    }

    [Theory]
    [InlineData("0\n")]
    [InlineData("quit\n")]
    [InlineData("")]
    public void Quitting_or_a_closed_input_returns_nothing(string input)
    {
        Assert.Null(Run(input).Selection);
    }

    [Fact]
    public void An_unknown_entry_is_answered_and_asked_again()
    {
        var (selection, output) = Run("9\n2\n1\n");

        Assert.True(selection!.Simulate);
        Assert.Contains("Please enter one of the numbers shown.", output);
    }

    [Fact]
    public void The_language_of_the_console_is_checked_at_the_start()
    {
        var (selection, output) = RunWithLanguage("de", "2\n1\n");

        Assert.Equal("de", selection!.Languages);
        Assert.Contains("[Deutsch]", output);
    }

    [Fact]
    public void Several_languages_can_be_checked_and_the_console_language_stays_first()
    {
        var (selection, output) = RunWithLanguage("de", "2\n4\n1\n\n1\n");

        Assert.Equal("de,en", selection!.Languages);
        Assert.Contains("[x] English", output);
        Assert.Contains("[x] Deutsch", output);
        Assert.Equal(new[] { "--simulate", "--language", "de,en" }, selection.ToArguments());
    }

    [Fact]
    public void The_last_checked_language_cannot_be_unchecked()
    {
        var (selection, output) = Run("2\n4\n1\n0\n1\n");

        Assert.Equal("en", selection!.Languages);
        Assert.Contains("At least one language has to stay checked.", output);
    }

    [Fact]
    public void Another_language_can_replace_the_first_one()
    {
        var (selection, _) = Run("2\n4\n2\n1\n0\n1\n");

        Assert.Equal("de", selection!.Languages);
    }

    [Fact]
    public void Banner_shows_the_logo_and_the_profile()
    {
        var output = new StringWriter();

        StartBanner.Write(output, "AD Security Check");

        var lines = output.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains(lines, l => l.Contains("AD Security Check"));
        Assert.Contains(lines, l => l.Contains("ad-security-scanner") && l.Contains("Security Scanner " + ToolInfo.Version()));
        // every row of the box is equally wide, so the frame closes
        var box = lines.Where(l => l.StartsWith('║') || l.StartsWith('╔') || l.StartsWith('╠') || l.StartsWith('╚')).ToList();
        Assert.NotEmpty(box);
        Assert.All(box, l => Assert.Equal(box[0].Length, l.Length));
    }

    [Fact]
    public void Ascii_banner_has_only_ascii_characters()
    {
        var output = new StringWriter();

        StartBanner.WriteAscii(output, "AD Security Check");

        Assert.All(output.ToString(), c => Assert.True(c < 128));
        Assert.Contains("AD Security Check", output.ToString());
    }

    [Fact]
    public void Banner_falls_back_to_ascii_when_the_variable_is_set()
    {
        var before = Environment.GetEnvironmentVariable("ADSECSCAN_ASCII");
        try
        {
            Environment.SetEnvironmentVariable("ADSECSCAN_ASCII", "1");

            Assert.False(StartBanner.PrepareConsole());
        }
        finally
        {
            Environment.SetEnvironmentVariable("ADSECSCAN_ASCII", before);
        }
    }

    [Fact]
    public void Banner_can_be_written_as_plain_ascii()
    {
        var output = new StringWriter();

        StartBanner.Write(output, "AD Security Check", unicode: false);

        Assert.All(output.ToString(), c => Assert.True(c < 128));
        Assert.Contains("AD Security Check", output.ToString());
    }
}
