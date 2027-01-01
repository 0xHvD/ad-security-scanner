using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class ReportOutputTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-out-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public void An_explicit_output_path_is_used_and_its_extension_becomes_the_findings_suffix()
    {
        var output = Path.Combine(_directory, "nested", "corp.json");
        var context = AssessmentContext.FromCommandLine(new[] { "--output", output });

        var jsonPath = ReportOutput.Resolve(context);

        Assert.Equal(Path.Combine(_directory, "nested", "corp.json"), jsonPath);
        Assert.True(Directory.Exists(Path.Combine(_directory, "nested")));
    }

    [Fact]
    public void One_language_keeps_the_plain_name_and_several_get_a_file_each()
    {
        var output = Path.Combine(_directory, "corp.json");

        var single = ReportOutput.ResolveAll(AssessmentContext.FromCommandLine(new[] { "--output", output, "--language", "de" }));
        var several = ReportOutput.ResolveAll(AssessmentContext.FromCommandLine(new[] { "--output", output, "--language", "en,de" }));
        var none = ReportOutput.ResolveAll(AssessmentContext.FromCommandLine(new[] { "--output", output }));

        Assert.Equal(new[] { ("de", Path.Combine(_directory, "corp.json")) }, single);
        Assert.Equal(new[] { ("en", Path.Combine(_directory, "corp.json")) }, none);
        Assert.Equal(
            new[]
            {
                ("en", Path.Combine(_directory, "corp-en.json")),
                ("de", Path.Combine(_directory, "corp-de.json"))
            },
            several);
    }

    [Fact]
    public void A_bare_file_name_stays_in_the_working_directory()
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--output", "report.json" });

        Assert.Equal("report.json", ReportOutput.Resolve(context));
    }

    [Fact]
    public void Without_an_output_path_the_findings_go_to_a_time_stamped_file_in_the_reports_folder()
    {
        Directory.CreateDirectory(_directory);

        var jsonPath = ReportOutput.Resolve(AssessmentContext.FromCommandLine(Array.Empty<string>()), "corp.local", _directory);

        Assert.Matches(@"reports[\\/]ad-security_corp\.local_\d{8}-\d{4}\.json$", jsonPath);
        Assert.StartsWith(_directory, jsonPath);
        Assert.True(Directory.Exists(Path.GetDirectoryName(jsonPath)));
    }

    [Fact]
    public void An_output_directory_gets_the_default_file_name_inside_it()
    {
        Directory.CreateDirectory(_directory);
        foreach (var path in new[] { _directory, _directory + Path.DirectorySeparatorChar, Path.Combine(_directory, "new-folder") + "/" })
        {
            var context = AssessmentContext.FromCommandLine(new[] { "--output", path });

            var jsonPath = ReportOutput.Resolve(context, "CORP.local");

            Assert.StartsWith(Path.GetFullPath(path.TrimEnd('/', Path.DirectorySeparatorChar)), Path.GetFullPath(jsonPath));
            Assert.Matches(@"ad-security_corp\.local_\d{8}-\d{4}\.json$", jsonPath);
        }
    }

    [Fact]
    public void The_default_name_hides_the_domain_when_anonymized_and_does_not_repeat_a_name()
    {
        Directory.CreateDirectory(_directory);
        var folder = _directory + Path.DirectorySeparatorChar;
        Assert.Contains("ad-security_anonymous_", ReportOutput.Resolve(AssessmentContext.FromCommandLine(new[] { "--output", folder, "--anonymize" }), "corp.local"));

        var first = ReportOutput.DefaultName(_directory, "ad-security", "corp.local");
        File.WriteAllText(Path.Combine(_directory, first + "-de.json"), "{}");
        Assert.NotEqual(first, ReportOutput.DefaultName(_directory, "ad-security", "corp.local"));
    }

    [Fact]
    public void An_input_file_is_not_taken_as_the_output()
    {
        var file = Path.Combine(_directory, "tracking.json");

        Assert.Throws<IOException>(() => ReportOutput.EnsureNoInput(new[] { file }, null, file));
        ReportOutput.EnsureNoInput(new[] { file }, null, Path.Combine(_directory, "other.json"));
    }
}
