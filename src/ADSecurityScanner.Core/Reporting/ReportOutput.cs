using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// Where a run writes its findings JSON. The dashboard is written next to it.
/// </summary>
public static class ReportOutput
{
    /// <summary>Findings files end like this; the history of earlier runs looks for this suffix.</summary>
    public const string FindingsSuffix = ".json";

    /// <summary>The file name without its extension, or without the suffix when the path already names a findings file.</summary>
    public static string StemOf(string path)
    {
        var name = Path.GetFileName(path);
        return name.Length > FindingsSuffix.Length && name.EndsWith(FindingsSuffix, StringComparison.OrdinalIgnoreCase)
            ? name[..^FindingsSuffix.Length]
            : Path.GetFileNameWithoutExtension(path);
    }

    /// <summary>
    /// The default name of the files: <c>prefix_target_yyyyMMdd-HHmm</c>, with one or more targets, in local time. The time has no seconds, so a second run in the same minute gets
    /// "-2" instead of overwriting the first one.
    /// </summary>
    public static string DefaultName(string directory, string prefix, params string[] targets)
    {
        var safe = targets.Select(t => string.IsNullOrWhiteSpace(t) ? "unknown" : string.Concat(t.Trim().ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' ? c : '-')));
        var name = $"{prefix}_{string.Join('_', safe)}_{DateTime.Now:yyyyMMdd-HHmm}";
        bool Taken(string stem) => new[] { "", "-en", "-de" }.Any(language => File.Exists(Path.Combine(directory, stem + language + FindingsSuffix)));
        return Enumerable.Range(1, int.MaxValue).Select(n => n == 1 ? name : $"{name}-{n}").First(stem => !Taken(stem));
    }

    /// <summary>Refuses a run that would write its findings over a file it reads, for example <c>--from-export ws01.json --output ws01.json</c>.</summary>
    public static void EnsureNoInput(IEnumerable<string> outputs, params string?[] inputs)
    {
        var read = inputs.Where(i => !string.IsNullOrWhiteSpace(i)).Select(i => Path.GetFullPath(i!)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (outputs.FirstOrDefault(o => read.Contains(Path.GetFullPath(o))) is { } taken)
        {
            throw new IOException($"'{taken}' is an input file of this run and would be overwritten. Choose another name.");
        }
    }

    /// <summary>
    /// The path of the findings file: <c>--output</c> when given (its extension is replaced by <c>.json</c>), otherwise a
    /// time-stamped file in <c>./reports</c>. The target directory is created; when <c>--output</c> names a directory, the time-stamped
    /// default file name is used inside it.
    /// <paramref name="baseDirectory"/> replaces the current directory as the place of the "reports" folder (tests use it instead of changing the process-wide directory).
    /// </summary>
    public static string Resolve(AssessmentContext context, string? domain = null, string? baseDirectory = null)
    {
        // the extension is added here: the name of the domain has a dot in it. The domain must not be in the name of an anonymized file
        string Default(string directory) => DefaultName(directory, "ad-security", context.Anonymize ? "anonymous" : string.IsNullOrWhiteSpace(domain) ? context.Domain ?? string.Empty : domain) + FindingsSuffix;
        string stemPath;
        if (!string.IsNullOrWhiteSpace(context.OutputPath))
        {
            // a directory (existing, or written with a trailing separator) gets the default file name instead of failing on write
            var path = context.OutputPath;
            stemPath = Directory.Exists(path) || path.EndsWith('/') || path.EndsWith('\\') ? Path.Combine(path, Default(path)) : path;
        }
        else
        {
            var reports = Path.Combine(baseDirectory ?? Environment.CurrentDirectory, "reports");
            stemPath = Path.Combine(reports, Default(reports));
        }

        var directory = Path.GetDirectoryName(stemPath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        return Path.Combine(directory ?? string.Empty, StemOf(stemPath) + FindingsSuffix);
    }

    /// <summary>
    /// The findings files of a run, one per language (<c>--language en,de</c>). With one language (or none chosen: English) this is the path
    /// of <see cref="Resolve"/>; with several, the language is added to the name: <c>name-en.json</c>, <c>name-de.json</c>.
    /// </summary>
    public static List<(string Language, string JsonPath)> ResolveAll(AssessmentContext context, string? domain = null, string? baseDirectory = null)
    {
        var json = Resolve(context, domain, baseDirectory);
        var languages = context.Languages.Count > 0 ? context.Languages : new[] { "en" };
        if (languages.Count == 1)
        {
            return new() { (languages[0], json) };
        }

        var directory = Path.GetDirectoryName(json) ?? string.Empty;
        var stem = Path.GetFileName(json)[..^FindingsSuffix.Length];
        return languages.Select(language => (language, Path.Combine(directory, $"{stem}-{language}{FindingsSuffix}"))).ToList();
    }
}
