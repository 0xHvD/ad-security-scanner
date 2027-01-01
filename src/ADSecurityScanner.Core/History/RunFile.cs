using System.Text.Json;

namespace ADSecurityScanner.Core.History;

/// <summary>
/// Reads the runs of a document of the ad-security-scanner: a findings file or a dashboard (one run), or an index document (all its runs).
/// JSON and HTML are both possible, because a page holds its data as JSON.
/// </summary>
public static class RunFile
{
    /// <summary><c>metadata.documentKind</c> of an index document.</summary>
    public const string IndexKind = "index";

    private const string DataStart = """<script type="application/json" id="dashboard-data">""";

    /// <exception cref="InvalidDataException">The file is not a document of the ad-security-scanner.</exception>
    public static IReadOnlyList<RunSnapshot> Read(string path)
    {
        var name = Path.GetFileName(path);
        var text = File.ReadAllText(path);
        if (IsPage(path))
        {
            var start = text.IndexOf(DataStart, StringComparison.Ordinal);
            var end = start < 0 ? -1 : text.IndexOf("</script>", start, StringComparison.Ordinal);
            text = end < 0 ? throw new InvalidDataException($"'{name}' is not a dashboard of the ad-security-scanner.") : text[(start + DataStart.Length)..end];
        }

        try
        {
            using var document = JsonDocument.Parse(text);
            return RunSnapshot.FromDocument(path, document.RootElement);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"'{name}' is not valid JSON: {ex.Message}", ex);
        }
    }

    /// <summary>The documents of a folder (not of its subfolders). A page whose JSON file lies next to it is left out: both hold the same runs.</summary>
    public static IReadOnlyList<string> In(string folder)
    {
        var files = Directory.EnumerateFiles(folder).Order(StringComparer.OrdinalIgnoreCase).ToList();
        var json = files.Where(f => f.EndsWith(".json", StringComparison.OrdinalIgnoreCase)).ToList();
        var stems = json.Select(Path.GetFileNameWithoutExtension).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return json.Concat(files.Where(f => IsPage(f) && !stems.Contains(Path.GetFileNameWithoutExtension(f)))).ToList();
    }

    public static bool IsPage(string path) => Path.GetExtension(path).ToLowerInvariant() is ".html" or ".htm";
}
