using System.Text.Json;
using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Localization;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Helper to find English sentences of the checks that have no German entry: reads the templates that <c>tools/extract_check_strings.py</c>
/// wrote to <c>tools/check-strings.json</c>, fills the holes and looks each one up in the German dictionary.
/// Set ADSECSCAN_COVERAGE_OUT to a file path to write the list of templates without translation.
/// </summary>
public class TemplateCoverageTests
{
    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "ADSecurityScanner.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("repository root not found");
    }

    [Fact]
    public void List_the_check_sentences_without_a_german_entry()
    {
        var output = Environment.GetEnvironmentVariable("ADSECSCAN_COVERAGE_OUT");
        if (string.IsNullOrEmpty(output))
        {
            return;
        }

        var path = Path.Combine(RepositoryRoot(), "tools", "check-strings.json");
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var missing = new List<object>();
        using (Loc.Use("de"))
        {
            foreach (var entry in document.RootElement.EnumerateArray())
            {
                var text = entry.GetProperty("text").GetString()!;
                var filled = Regex.Replace(text, @"\{\d+\}", "Wert1");
                if (Loc.T(filled) == filled)
                {
                    missing.Add(new { text, holes = entry.GetProperty("holes"), where = entry.GetProperty("where")[0].GetString() });
                }
            }
        }

        File.WriteAllText(output, JsonSerializer.Serialize(missing, new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
    }
}
