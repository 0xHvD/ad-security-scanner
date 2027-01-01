using System.Text.Json;
using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The report texts of the findings in both languages (<c>Resources/report-texts.json</c>, by check id): positive titles for passed checks,
/// risk texts, collection notes ("Hinweis zur Erhebung"), recommendations, notes that apply only to some data (remediationNote) and cross
/// references. They come from the editorial review of the
/// report and take precedence over the texts of the check and its translation. A text may contain placeholders <c>{{name}}</c> that the
/// check fills through <see cref="Models.CheckResult.TextValues"/> (a value named <c>name.de</c> or <c>name.en</c> wins over <c>name</c>, for
/// dates and lists that are written differently per language; <c>{{name:t}}</c> translates the value); when one cannot be filled the text is not used.
/// A check can also pick a variant of a field (<see cref="VariantKey"/>).
/// </summary>
public static class ReportTexts
{
    public const string ResourceName = "report-texts.json";

    /// <summary>
    /// Name of the text value with which a check picks a variant of its texts: with the value <c>notConfigured</c> the field
    /// <c>title.notConfigured</c> is used before <c>title</c>, for example a title that matches what the check found.
    /// </summary>
    public const string VariantKey = "variant";

    private static readonly Regex Placeholder = new(@"\{\{([A-Za-z][A-Za-z0-9]*)(:t)?\}\}", RegexOptions.Compiled);
    private static readonly Lazy<Catalog> Loaded = new(Load);

    /// <summary>The checks whose technical background describes the collection method; it is shown as the collection note, not as the risk.</summary>
    public static IReadOnlySet<string> TechnicalBackgroundIsCollectionNote => Loaded.Value.CollectionNoteChecks;

    /// <summary>The check ids that have at least one text.</summary>
    public static IReadOnlyCollection<string> CheckIds => Loaded.Value.Texts.Keys.ToList();

    /// <summary>
    /// The text of <paramref name="field"/> for the check in <paramref name="language"/> (falls back to English), with the placeholders
    /// filled; <c>null</c> when there is none or a placeholder has no value.
    /// </summary>
    public static string? Get(string checkId, string field, string language, IReadOnlyDictionary<string, string>? values = null)
    {
        if (values is not null && values.TryGetValue(VariantKey, out var variant) && !string.IsNullOrWhiteSpace(variant)
            && !field.Contains('.', StringComparison.Ordinal)
            && Find(checkId, $"{field}.{variant}", language, values) is { } varied)
        {
            return varied;
        }

        return Find(checkId, field, language, values);
    }

    private static string? Find(string checkId, string field, string language, IReadOnlyDictionary<string, string>? values)
    {
        if (!Loaded.Value.Texts.TryGetValue(checkId, out var fields) || !fields.TryGetValue(field, out var texts))
        {
            return null;
        }

        if (!texts.TryGetValue(language, out var text) && !texts.TryGetValue("en", out text))
        {
            return null;
        }

        var complete = true;
        var filled = Placeholder.Replace(text, m =>
        {
            var name = m.Groups[1].Value;
            if (values is not null
                && (values.TryGetValue($"{name}.{language}", out var value) || values.TryGetValue(name, out value))
                && !string.IsNullOrWhiteSpace(value))
            {
                // {{name:t}}: the value is English text of the check (a phrase or a list of phrases) and is translated like any other text
                return m.Groups[2].Success ? Localization.Loc.T(value) : value;
            }

            complete = false;
            return m.Value;
        });
        if (complete)
        {
            return filled;
        }

        // a text with data has a variant without it ("riskAndImpactFallback"), for example for the passed state
        return field.EndsWith("Fallback", StringComparison.Ordinal) ? null : Find(checkId, field + "Fallback", language, values);
    }

    /// <summary>Whether the check has a text for <paramref name="field"/> (in any language).</summary>
    public static bool Has(string checkId, string field) =>
        Loaded.Value.Texts.TryGetValue(checkId, out var fields) && fields.ContainsKey(field);

    /// <summary>All texts as (check id, field, language, text), for tests.</summary>
    public static IEnumerable<(string CheckId, string Field, string Language, string Text)> All() =>
        Loaded.Value.Texts.SelectMany(c => c.Value.SelectMany(f => f.Value.Select(l => (c.Key, f.Key, l.Key, l.Value))));

    private sealed record Catalog(
        IReadOnlyDictionary<string, Dictionary<string, Dictionary<string, string>>> Texts,
        IReadOnlySet<string> CollectionNoteChecks);

    private static Catalog Load()
    {
        using var stream = typeof(ReportTexts).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"The embedded resource {ResourceName} is missing.");
        using var document = JsonDocument.Parse(stream);
        var root = document.RootElement;

        var notes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("technicalBackgroundIsCollectionNote", out var list))
        {
            foreach (var id in list.EnumerateArray())
            {
                notes.Add(id.GetString() ?? string.Empty);
            }
        }

        var texts = new Dictionary<string, Dictionary<string, Dictionary<string, string>>>(StringComparer.OrdinalIgnoreCase);
        foreach (var check in root.GetProperty("checks").EnumerateObject())
        {
            var fields = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
            foreach (var field in check.Value.EnumerateObject())
            {
                if (field.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;   // comments and notes of the editors
                }

                var languages = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var language in field.Value.EnumerateObject())
                {
                    if (language.Value.GetString() is { Length: > 0 } text)
                    {
                        languages[language.Name] = text;
                    }
                }

                fields[field.Name] = languages;
            }

            texts[check.Name] = fields;
        }

        return new Catalog(texts, notes);
    }
}
