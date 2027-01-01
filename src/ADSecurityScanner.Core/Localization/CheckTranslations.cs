using System.Text.Json;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Narratives;

namespace ADSecurityScanner.Core.Localization;

/// <summary>
/// The German texts of the checks (<c>Resources/checks-de.json</c>, by check id). The English text of each field is taken from the
/// registered check (after the risk-pack narrative was added), and the pair English → German is added to the German dictionary, so
/// the report finds the translation by the text it is about to print. A field without a German text stays English.
/// </summary>
internal static class CheckTranslations
{
    private const string ResourceName = "checks-de.json";

    public static void Merge(Dictionary<string, string> exact)
    {
        using var stream = typeof(CheckTranslations).Assembly.GetManifestResourceStream(ResourceName);
        if (stream is null)
        {
            return;
        }

        using var document = JsonDocument.Parse(stream);
        var german = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in document.RootElement.GetProperty("checks").EnumerateObject())
        {
            german[entry.Name] = entry.Value.Clone();
        }

        foreach (var check in CheckRegistry.CreateDefaultChecks())
        {
            var definition = NarrativeCatalog.Enrich(check.Definition);
            if (!german.TryGetValue(definition.Id, out var texts))
            {
                continue;
            }

            void Add(string english, string field)
            {
                if (!string.IsNullOrWhiteSpace(english) && texts.TryGetProperty(field, out var value) && value.GetString() is { Length: > 0 } text)
                {
                    exact[english] = text;
                }
            }

            Add(definition.Title, "title");
            Add(definition.Description, "description");
            Add(definition.ExtendedDescription, "extendedDescription");
            Add(definition.MitigationGuidance, "mitigationGuidance");
            Add(definition.RiskAndImpact, "riskAndImpact");
            Add(definition.DetectionGuidance, "detectionGuidance");
            Add(definition.ValidationSteps, "validationSteps");
            Add(definition.TierImpact, "tierImpact");
        }
    }
}
