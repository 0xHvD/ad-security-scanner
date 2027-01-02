using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>
/// Makes a table of the detail lines of a finding. Most lines read "object: what was found"; the lines of the baseline checks hold a setting with its
/// expected and its found value. A line without a recognizable object keeps its whole text in the column "Finding": nothing is left out.
/// </summary>
internal static class DetailTableBuilder
{
    private const int MaxObjectWords = 7;
    private const int MaxNameLength = 80;

    private static readonly Regex Setting = new(
        @"^(?:\[(?<systems>[^\]]+)\] )?(?<id>[A-Z0-9]+-\S*\d\S*) (?<title>.+?) (?:(?:Erwartet: |Expected )(?<expected>.+?), (?:gefunden: |found )(?<found>.+)" +
        @"|(?<found>Nicht per Gruppenrichtlinie konfiguriert|Not configured by Group Policy) \((?:erwartet: |expected )(?<expected>.+)\))$",
        RegexOptions.CultureInvariant | RegexOptions.Singleline);

    /// <summary>"name (what it is)" with a short name.</summary>
    private static readonly Regex NameAndKind = new(@"^(?<name>[^\s()]+(?: [^\s()]+){0,2}) \((?<text>[^()]+)\)$", RegexOptions.CultureInvariant);

    /// <summary>"(user)" or "(user): text" after the name of an account: the brackets are not needed in a column of their own.</summary>
    private static readonly Regex KindAtStart = new(@"^\(([^()]+)\)(: |$)", RegexOptions.CultureInvariant);

    /// <summary>A beginning with one of these words is a sentence and not the name of an object.</summary>
    private static readonly Regex Verb = new(@" (?:ist|sind|hat|haben|is|are|has|have)(?: |$)", RegexOptions.CultureInvariant);

    /// <summary>A distinguished name, or a computer or service account (NAME$) at the start.</summary>
    private static readonly Regex DirectoryName = new(@"^(?:(?<name>(?:CN|OU|DC)=\S.*,DC=[^\s,]+)|(?<name>\S+\$)(?: (?<text>.+))?)$", RegexOptions.CultureInvariant | RegexOptions.Singleline);

    /// <param name="lines">The detail lines as the findings file has them.</param>
    /// <param name="accounts">The account names of the domain: a line that starts with one of them is about this account.</param>
    /// <param name="german">Whether the column names are German; otherwise they are English.</param>
    public static (List<string> Columns, List<List<string>> Rows) TableOf(IReadOnlyList<string> lines, IReadOnlySet<string> accounts, bool german)
    {
        var settings = lines.Select(l => Setting.Match(l)).ToList();
        if (settings.Any(m => m.Success))
        {
            var withSystems = settings.Any(m => m.Groups["systems"].Success);
            var columns = new List<string> { "ID", german ? "Einstellung" : "Setting", german ? "Erwartet" : "Expected", german ? "Gefunden" : "Found" };
            var rows = lines.Zip(settings, (line, m) => m.Success
                ? new List<string> { m.Groups["id"].Value, m.Groups["title"].Value, m.Groups["expected"].Value, m.Groups["found"].Value, m.Groups["systems"].Value }
                : new List<string> { string.Empty, line, string.Empty, string.Empty, string.Empty }).ToList();
            if (withSystems)
            {
                columns.Add(german ? "Systeme" : "Systems");
            }

            return (columns, rows.Select(r => r.Take(columns.Count).ToList()).ToList());
        }

        var parts = lines.Select(l => Split(l, accounts)).ToList();
        var objectColumn = german ? "Objekt" : "Object";
        var textColumn = german ? "Feststellung" : "Finding";
        if (parts.All(p => p.Text.Length == 0))
        {
            return (new List<string> { objectColumn }, parts.Select(p => new List<string> { p.Name }).ToList());
        }

        return parts.All(p => p.Name.Length == 0)
            ? (new List<string> { textColumn }, parts.Select(p => new List<string> { p.Text }).ToList())
            : (new List<string> { objectColumn, textColumn }, parts.Select(p => new List<string> { p.Name, p.Text }).ToList());
    }

    /// <summary>The object of a line and what is said about it; an empty name when the line is a sentence.</summary>
    internal static (string Name, string Text) Split(string line, IReadOnlySet<string> accounts)
    {
        if (AccountAtStart(line, accounts) is { } account)
        {
            var rest = line[account.Length..].TrimStart(':', ' ', '–', '-');
            return (account, KindAtStart.Replace(rest, "$1$2"));
        }

        if (Separator(line, ": ") is > 0 and var colon)
        {
            return (line[..colon], line[(colon + 2)..].TrimStart());
        }

        if (Separator(line, " → ") is > 0 and var arrow)
        {
            return (line[..arrow], line[(arrow + 3)..]);
        }

        foreach (var pattern in new[] { NameAndKind, DirectoryName })
        {
            if (pattern.Match(line) is { Success: true } match)
            {
                return (match.Groups["name"].Value, match.Groups["text"].Value);
            }
        }

        return (string.Empty, line);
    }

    /// <summary>The longest account name that the line starts with, followed by its end, a space or a colon.</summary>
    private static string? AccountAtStart(string line, IReadOnlySet<string> accounts)
    {
        for (var end = Math.Min(line.Length, MaxNameLength); end > 0; end--)
        {
            if ((end == line.Length || line[end] is ' ' or ':') && accounts.Contains(line[..end]))
            {
                return line[..end];
            }
        }

        return null;
    }

    /// <summary>The first separator outside of brackets and quotes, or -1 when none follows a short beginning: then the line is a sentence.</summary>
    private static int Separator(string line, string separator)
    {
        var closing = new Stack<char>();
        var words = 1;
        var outside = new System.Text.StringBuilder();
        for (var i = 0; i < line.Length; i++)
        {
            if (closing.Count > 0 && line[i] == closing.Peek() && (line[i] != '\'' || i + 1 == line.Length || !char.IsLetterOrDigit(line[i + 1])))
            {
                closing.Pop();
                continue;
            }

            if (closing.Count == 0 && string.CompareOrdinal(line, i, separator, 0, separator.Length) == 0)
            {
                return words <= MaxObjectWords && !Verb.IsMatch(outside.ToString()) ? i : -1;
            }

            if (closing.Count == 0)
            {
                outside.Append(line[i]);
            }

            switch (line[i])
            {
                case '(': closing.Push(')'); break;
                case '[': closing.Push(']'); break;
                case '{': closing.Push('}'); break;
                case '„': closing.Push('“'); break;
                case '“': closing.Push('”'); break;
                case '"': closing.Push('"'); break;
                case '\'' when i == 0 || line[i - 1] is ' ' or '(': closing.Push('\''); break;
                case ' ' when closing.Count == 0: words++; break;
            }
        }

        return -1;
    }
}
