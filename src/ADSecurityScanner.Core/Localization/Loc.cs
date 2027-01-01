using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Localization;

/// <summary>
/// Translation of the findings and the console. English is the source language and the default; German is the second language
/// (<c>--language de</c>, or chosen when the program starts).
/// <para>
/// The texts of the program are English literals all over the code, so the German version is applied to the finished text: the console
/// strings and the texts of the findings file are looked up one by one (<see cref="T"/>) in the dictionary <c>Resources/lang-de.json</c>. A text
/// that has no entry stays English, so nothing is lost; the dictionary has exact entries and patterns for sentences with numbers and names,
/// see docs/LOCALIZATION.md.
/// </para>
/// </summary>
public static class Loc
{
    private static readonly AsyncLocal<string?> Current = new();
    private static string _processLanguage = "en";
    private static readonly Lazy<GermanDictionary> German = new(GermanDictionary.Load);

    /// <summary>The language of the current run: the one set with <see cref="Use"/>, otherwise the process language.</summary>
    public static string Language => Current.Value ?? _processLanguage;

    public static bool IsGerman => Language == "de";

    /// <summary>Sets the language of the whole process (the program calls this once after the language was chosen).</summary>
    public static void SetProcessLanguage(string? language) => _processLanguage = Normalize(language);

    /// <summary>Uses <paramref name="language"/> in the current asynchronous flow until the result is disposed.</summary>
    public static IDisposable Use(string? language)
    {
        var previous = Current.Value;
        Current.Value = Normalize(language);
        return new Restore(previous);
    }

    /// <summary>Translates a text of the console or of a message. Returns the text itself in English or when there is no entry.</summary>
    public static string T(string english) => IsGerman ? German.Value.Translate(english, allowPatterns: true) ?? english : english;

    /// <summary>
    /// Translates a short phrase that is kept as a fragment in templates-de.json (for example a relation of an attack path); falls back to
    /// <see cref="T"/>.
    /// </summary>
    public static string Fragment(string english) => IsGerman ? German.Value.Templates.Fragment(english) ?? T(english) : english;

    private static string Normalize(string? language) => string.Equals(language, "de", StringComparison.OrdinalIgnoreCase) ? "de" : "en";

    private sealed class Restore : IDisposable
    {
        private readonly string? _previous;

        public Restore(string? previous) => _previous = previous;

        public void Dispose() => Current.Value = _previous;
    }

    // ---------------------------------------------------------------- dictionary

    private sealed class GermanDictionary
    {
        private readonly ConcurrentDictionary<string, string?> _cache = new(StringComparer.Ordinal);

        public Dictionary<string, string> Exact { get; init; } = new(StringComparer.Ordinal);

        public List<(Regex Regex, string Replacement)> Patterns { get; init; } = new();

        /// <summary>Sentence templates of the checks (<c>templates-de.json</c>), tried after the patterns, the one with the most fixed text first.</summary>
        public TemplateSet Templates { get; init; } = new();

        public static GermanDictionary Load()
        {
            using var stream = typeof(Loc).Assembly.GetManifestResourceStream("lang-de.json");
            if (stream is null)
            {
                Console.Error.WriteLine("[Loc] The German dictionary (lang-de.json) is not embedded.");
                return new GermanDictionary();
            }

            using var document = JsonDocument.Parse(stream);
            var root = document.RootElement;
            var exact = new Dictionary<string, string>(StringComparer.Ordinal);
            if (root.TryGetProperty("exact", out var exactElement))
            {
                foreach (var entry in exactElement.EnumerateObject())
                {
                    exact[entry.Name] = entry.Value.GetString() ?? entry.Name;
                }
            }

            var patterns = new List<(Regex, string)>();
            if (root.TryGetProperty("patterns", out var patternElement))
            {
                foreach (var entry in patternElement.EnumerateArray())
                {
                    patterns.Add((new Regex(entry.GetProperty("match").GetString()!, RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)), entry.GetProperty("de").GetString()!));
                }
            }

            CheckTranslations.Merge(exact);   // the texts of the checks come from checks-de.json, by check id
            var templates = TemplateSet.Load(exact);   // the sentences of the checks, with holes for the names and numbers
            return new GermanDictionary { Exact = exact, Patterns = patterns, Templates = templates };
        }

        [ThreadStatic]
        private static int _depth;

        // a pattern that takes too long on a very long text counts as no match
        private static bool SafeIsMatch(Regex regex, string text)
        {
            try
            {
                return regex.IsMatch(text);
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        private static Match SafeMatch(Regex regex, string text)
        {
            try
            {
                return regex.Match(text);
            }
            catch (RegexMatchTimeoutException)
            {
                return Match.Empty;
            }
        }

        public string? Translate(string english, bool allowPatterns)
        {
            if (Exact.TryGetValue(english, out var exact))
            {
                return exact;
            }

            if (!allowPatterns || (Patterns.Count == 0 && Templates.Count == 0 && !Templates.HasFragments))
            {
                return null;
            }

            if (_depth >= 3)
            {
                return null;   // a pattern inside a pattern inside a pattern: stop
            }

            return _cache.GetOrAdd(english, text =>
            {
                var patternMatch = Patterns.Any(p => SafeIsMatch(p.Regex, text));
                if (!patternMatch && TranslateList(text, requireAll: true) is { } sentences)
                {
                    return sentences;   // "a; b" where every part has an entry: each part is better than one template over the whole text
                }

                foreach (var (regex, replacement) in Patterns)
                {
                    var match = SafeMatch(regex, text);
                    if (!match.Success)
                    {
                        continue;
                    }

                    // {1} is the first group translated on its own (a subject such as "registry-based settings"), {1!} the group as it is
                    _depth++;
                    try
                    {
                        return Regex.Replace(replacement, @"\{(\d+)(!?)\}", m =>
                        {
                            var group = match.Groups[int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture)].Value;
                            return m.Groups[2].Value == "!" ? group : (Translate(group, allowPatterns: true) ?? group);
                        });
                    }
                    finally
                    {
                        _depth--;
                    }
                }

                return TemplateOrSuffix(text) ?? Templates.TranslateFragments(text) ?? TranslateList(text, requireAll: false) ?? TranslateFullStop(text);
            });
        }

        private string? TemplateOrSuffix(string text) =>
            Templates.Translate(text, TranslatePart) ?? Templates.TranslateWithSuffix(text, TemplateOrSuffix);

        /// <summary>A sentence whose template has no final full stop because the check appends it: translate without it and put it back.</summary>
        private string? TranslateFullStop(string text) =>
            text.Length > 12 && text.EndsWith('.') && !text.EndsWith("..", StringComparison.Ordinal) && TemplateOrSuffix(text[..^1]) is { } rest ? rest + "." : null;

        /// <summary>Several sentences that a check joined with "; " (a status text with more than one problem): each one on its own.</summary>
        private string? TranslateList(string text, bool requireAll)
        {
            if (!text.Contains("; ", StringComparison.Ordinal))
            {
                // a short list of known words ("Forest trust, Treat as external"): only when every item has an entry
                if (!requireAll || !text.Contains(", ", StringComparison.Ordinal))
                {
                    return null;
                }

                var words = text.Split(", ", StringSplitOptions.None);
                var german = words.Select(i => Exact.GetValueOrDefault(i)).ToList();
                return german.Any(g => g is null) ? null : string.Join(", ", german);
            }

            var items = text.Split("; ", StringSplitOptions.None);
            if (requireAll && items.Any(i => i.Length < 24))
            {
                return null;   // names and short phrases are no sentences: let the templates have the whole text
            }

            var translated = items.Select(i => Translate(i, allowPatterns: true)).ToList();
            if (requireAll ? translated.Any(t => t is null) : translated.All(t => t is null))
            {
                return null;
            }

            return string.Join("; ", items.Select((i, n) => translated[n] ?? i));
        }

        private static readonly (string English, string German)[] ListSeparators = { ("; ", "; "), (", ", ", "), (" and the ", " und "), (" and ", " und ") };

        /// <summary>
        /// A part of a sentence that a template marks for translation. When the whole part has no entry it may be a list that a check joined
        /// ("a; b", "a, b", "a and b"): the items are translated one by one and the German separator is used. Items without an entry stay as they are.
        /// </summary>
        private string? TranslatePart(string part)
        {
            var whole = Translate(part, allowPatterns: true);
            if (whole is not null)
            {
                return whole;
            }

            foreach (var (english, german) in ListSeparators)
            {
                if (!part.Contains(english, StringComparison.Ordinal))
                {
                    continue;
                }

                var items = part.Split(english, StringSplitOptions.None);
                var translated = items.Select(i => Translate(i, allowPatterns: true)).ToList();
                if (translated.All(t => t is null))
                {
                    continue;
                }

                return string.Join(german, items.Select((i, n) => translated[n] ?? i));
            }

            return null;
        }
    }
}
