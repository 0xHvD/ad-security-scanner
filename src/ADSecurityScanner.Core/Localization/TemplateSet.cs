using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Localization;

/// <summary>
/// The German sentence templates of the checks (<c>Resources/templates-de.json</c>). The key is the English sentence as the check builds
/// it, with <c>{0}</c>, <c>{1}</c>, ... for the parts that change (names, numbers, a list); the value is the German sentence with the same
/// holes. <c>{0}</c> inserts the part as it is (a name from the directory must stay as it is), <c>{0:t}</c> translates it first (<c>{0:T}</c>
/// also writes its first letter in upper case, for a sentence after a colon) (a part
/// that is itself an English phrase, for example the branch of a conditional). A key without a hole is an exact entry.
/// Extract the templates from the source with <c>tools/extract_check_strings.py</c>.
/// </summary>
internal sealed class TemplateSet
{
    private const string ResourceName = "templates-de.json";
    private const int KeyLength = 10;

    private sealed record Template(Regex Regex, string German, int Fixed);

    // templates that start with fixed text, by its first characters; the rest start with a hole and are tried for every text
    private readonly Dictionary<string, List<Template>> _byPrefix = new(StringComparer.Ordinal);
    private readonly List<Template> _open = new();

    // phrases that checks append to a line they compose from names (ACL rights, "(broad group)"): replaced inside any text that has no other entry
    private readonly List<(string English, string German)> _fragments = new();
    private readonly List<(Regex Regex, string German)> _fragmentPatterns = new();

    public int Count { get; private set; }

    public bool HasFragments => _fragments.Count > 0 || _fragmentPatterns.Count > 0;

    public static TemplateSet Load(Dictionary<string, string> exact)
    {
        var set = new TemplateSet();
        using var stream = typeof(TemplateSet).Assembly.GetManifestResourceStream(ResourceName);
        if (stream is null)
        {
            return set;
        }

        using var document = JsonDocument.Parse(stream);
        foreach (var entry in document.RootElement.GetProperty("templates").EnumerateObject())
        {
            var german = entry.Value.GetString();
            if (string.IsNullOrEmpty(german))
            {
                continue;
            }

            if (!Hole.IsMatch(entry.Name))
            {
                exact.TryAdd(entry.Name, german);
                continue;
            }

            set.Add(entry.Name, german);
        }

        if (document.RootElement.TryGetProperty("fragments", out var fragments))
        {
            foreach (var entry in fragments.EnumerateObject())
            {
                if (entry.Value.GetString() is { Length: > 0 } german)
                {
                    set._fragments.Add((entry.Name, german));
                }
            }

            set._fragments.Sort((a, b) => b.English.Length.CompareTo(a.English.Length));
        }

        if (document.RootElement.TryGetProperty("fragmentPatterns", out var fragmentPatterns))
        {
            foreach (var entry in fragmentPatterns.EnumerateArray())
            {
                set._fragmentPatterns.Add((new Regex(entry.GetProperty("match").GetString()!, RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)), entry.GetProperty("de").GetString()!));
            }
        }

        foreach (var bucket in set._byPrefix.Values)
        {
            bucket.Sort((a, b) => b.Fixed.CompareTo(a.Fixed));
        }

        set._open.Sort((a, b) => b.Fixed.CompareTo(a.Fixed));
        return set;
    }

    private static readonly Regex Hole = new(@"\{(\d+)\}", RegexOptions.Compiled);

    private void Add(string english, string german)
    {
        var pattern = new StringBuilder("^");
        var position = 0;
        var fixedLength = 0;
        var holes = 0;
        foreach (Match hole in Hole.Matches(english))
        {
            var literal = english[position..hole.Index];
            pattern.Append(Regex.Escape(literal));
            fixedLength += literal.Length;
            pattern.Append("(.*?)");
            holes++;
            position = hole.Index + hole.Length;
        }

        var tail = english[position..];
        pattern.Append(Regex.Escape(tail)).Append('$');
        fixedLength += tail.Length;
        var leading = english[..Hole.Match(english).Index];
        var template = new Template(new Regex(pattern.ToString(), RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.Singleline, TimeSpan.FromSeconds(1)), german, fixedLength);
        if (leading.Length >= KeyLength)
        {
            var key = leading[..KeyLength];
            if (!_byPrefix.TryGetValue(key, out var bucket))
            {
                _byPrefix[key] = bucket = new List<Template>();
            }

            bucket.Add(template);
        }
        else
        {
            _open.Add(template);
        }

        Count++;
        _ = holes;
    }

    /// <summary>
    /// A text that ends with one of the fragments that a check appends to a line (" [password never expires]", " (privileged)"): the rest is
    /// translated on its own, and the German fragment is appended.
    /// </summary>
    public string? TranslateWithSuffix(string text, Func<string, string?> translateRest)
    {
        foreach (var (english, german) in _fragments)
        {
            if (english.Length < 4 || english.Length >= text.Length || !text.EndsWith(english, StringComparison.Ordinal) || english[0] is not (' ' or ',' or ';' or '['))
            {
                continue;
            }

            if (translateRest(text[..^english.Length]) is { } rest)
            {
                return rest + german;
            }
        }

        return null;
    }

    /// <summary>The German text of a fragment that is the whole <paramref name="text"/>, or <c>null</c>.</summary>
    public string? Fragment(string text)
    {
        foreach (var (english, german) in _fragments)
        {
            if (string.Equals(english.Trim(), text.Trim(), StringComparison.Ordinal))
            {
                return german.Trim();
            }
        }

        return null;
    }

    /// <summary>The text with its known fragments replaced, or <c>null</c> when it has none.</summary>
    public string? TranslateFragments(string text)
    {
        if (text.Length < 20 || (_fragments.Count == 0 && _fragmentPatterns.Count == 0))
        {
            return null;
        }

        var result = text;
        foreach (var (regex, german) in _fragmentPatterns)
        {
            try
            {
                result = regex.Replace(result, german);
            }
            catch (RegexMatchTimeoutException)
            {
                // leave the text as it is
            }
        }

        foreach (var (english, german) in _fragments)
        {
            result = result.Replace(english, german, StringComparison.Ordinal);
        }

        return string.Equals(result, text, StringComparison.Ordinal) ? null : result;
    }

    private static readonly Regex GermanHole = new(@"\{(\d+)(:t|:T)?\}", RegexOptions.Compiled);

    /// <summary>The German sentence, or <c>null</c> when no template fits. <paramref name="translatePart"/> translates a part marked <c>:t</c>.</summary>
    public string? Translate(string english, Func<string, string?> translatePart)
    {
        if (Count == 0)
        {
            return null;
        }

        IEnumerable<Template> candidates = _open;
        if (english.Length >= KeyLength && _byPrefix.TryGetValue(english[..KeyLength], out var bucket))
        {
            candidates = bucket.Concat(_open).OrderByDescending(t => t.Fixed);
        }

        foreach (var template in candidates)
        {
            Match match;
            try
            {
                match = template.Regex.Match(english);
            }
            catch (RegexMatchTimeoutException)
            {
                continue;   // a very long text that the template cannot be matched against in time stays English
            }

            if (!match.Success)
            {
                continue;
            }

            var assembled = GermanHole.Replace(template.German, m =>
            {
                var index = int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) + 1;
                var part = index < match.Groups.Count ? match.Groups[index].Value : string.Empty;
                if (!m.Groups[2].Success)
                {
                    return part;
                }

                // {0:T}: translated and with a capital first letter, for a complete sentence after a colon
                var translated = translatePart(part) ?? part;
                return m.Groups[2].Value == ":T" && translated.Length > 0 ? char.ToUpperInvariant(translated[0]) + translated[1..] : translated;
            });

            // phrases inside the parts that were inserted as they are (the source of a value: GPO 'name' (container))
            return TranslateFragments(assembled) ?? assembled;
        }

        return null;
    }
}
