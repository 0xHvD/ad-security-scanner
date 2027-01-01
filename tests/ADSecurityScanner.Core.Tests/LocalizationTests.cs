using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class LocalizationTests
{
    private static async Task<AssessmentReport> RunAsync(params string[] extraArgs)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" }.Concat(extraArgs).ToArray());
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        return await engine.RunAsync(context);
    }

    /// <summary>Tooling, not a test: with ADSECSCAN_CHECK_DUMP=&lt;file&gt; the English texts of all checks are written as JSON (the base for checks-de.json).</summary>
    [Fact]
    public void Dump_the_english_texts_of_the_checks_when_asked()
    {
        var target = Environment.GetEnvironmentVariable("ADSECSCAN_CHECK_DUMP");
        if (string.IsNullOrWhiteSpace(target))
        {
            return;
        }

        var texts = CheckRegistry.CreateDefaultChecks()
            .Select(c => ADSecurityScanner.Core.Narratives.NarrativeCatalog.Enrich(c.Definition))
            .ToDictionary(d => d.Id, d => new
            {
                title = d.Title, description = d.Description, extendedDescription = d.ExtendedDescription, mitigationGuidance = d.MitigationGuidance,
                riskAndImpact = d.RiskAndImpact, detectionGuidance = d.DetectionGuidance, validationSteps = d.ValidationSteps, tierImpact = d.TierImpact
            });
        File.WriteAllText(target, System.Text.Json.JsonSerializer.Serialize(texts, new System.Text.Json.JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
    }

    /// <summary>Tooling, not a test: with ADSECSCAN_LOC_DUMP=&lt;file&gt; the texts without a German entry are written to the file.</summary>
    [Fact]
    public void Every_check_has_a_german_title_and_description()
    {
        using var stream = typeof(Loc).Assembly.GetManifestResourceStream("checks-de.json");
        Assert.NotNull(stream);
        using var document = System.Text.Json.JsonDocument.Parse(stream!);
        var german = document.RootElement.GetProperty("checks");
        var missing = new List<string>();
        foreach (var check in CheckRegistry.CreateDefaultChecks())
        {
            var id = check.Definition.Id;
            if (!german.TryGetProperty(id, out var texts)
                || !texts.TryGetProperty("title", out var title) || string.IsNullOrWhiteSpace(title.GetString())
                || !texts.TryGetProperty("description", out var description) || string.IsNullOrWhiteSpace(description.GetString()))
            {
                missing.Add(id);
            }
        }

        Assert.True(missing.Count == 0, "No German title/description for: " + string.Join(", ", missing));
    }

    [Fact]
    public void Checks_de_has_no_entry_for_an_unknown_check()
    {
        using var stream = typeof(Loc).Assembly.GetManifestResourceStream("checks-de.json");
        using var document = System.Text.Json.JsonDocument.Parse(stream!);
        var known = CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var unknown = document.RootElement.GetProperty("checks").EnumerateObject().Select(e => e.Name).Where(n => !known.Contains(n)).ToList();
        Assert.True(unknown.Count == 0, "Unknown check ids in checks-de.json: " + string.Join(", ", unknown));
    }

    private static string AboutSection(string html)
    {
        return Slice.Between(html, "id=\"about\"", "</section>");
    }

}
