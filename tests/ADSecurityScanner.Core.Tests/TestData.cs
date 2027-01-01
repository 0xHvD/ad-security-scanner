namespace ADSecurityScanner.Core.Tests;

/// <summary>The seed and evidence files of the repository, copied to the output folder of the tests (see the csproj).</summary>
internal static class TestData
{
    private static readonly Lazy<string> MaterializedFolder = new(() =>
    {
        var folder = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "adsecscan-seeds-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (IOException)
            {
            }
        };
        return folder;
    });

    /// <summary>
    /// Turns a seed template into a seed file. A template cannot hold absolute dates (the data would age: an account that logged on
    /// "yesterday" when the file was written is inactive half a year later), so a date is written as <c>"@-30d"</c>, thirty days before
    /// the moment the seed is materialized, and <c>"@365d"</c> for a date in the future.
    /// </summary>
    public static string MaterializeSeed(string templatePath, DateTimeOffset? now = null)
    {
        var moment = now ?? DateTimeOffset.UtcNow;
        var text = System.Text.RegularExpressions.Regex.Replace(
            File.ReadAllText(templatePath),
            "\"@(-?\\d+)d(ate)?\"",
            m => "\"" + moment.AddDays(int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture)).ToString(m.Groups[2].Success ? "yyyy-MM-dd" : "o", System.Globalization.CultureInfo.InvariantCulture) + "\"");
        var path = System.IO.Path.Combine(MaterializedFolder.Value, System.IO.Path.GetFileNameWithoutExtension(templatePath) + "-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, text);
        return path;
    }

    /// <summary>A seed template of the test project (folder <c>TestSeeds</c>), materialized for the current moment.</summary>
    public static string TemplateSeed(string name)
    {
        var path = System.IO.Path.Combine(AppContext.BaseDirectory, "TestSeeds", name);
        return File.Exists(path)
            ? MaterializeSeed(path)
            : throw new FileNotFoundException($"The seed template '{name}' was not copied to '{System.IO.Path.GetDirectoryName(path)}'.", path);
    }

    public static string Path(string name)
    {
        var path = System.IO.Path.Combine(AppContext.BaseDirectory, "data", name);
        return File.Exists(path) ? path : throw new FileNotFoundException($"The test data file '{name}' was not copied to '{System.IO.Path.GetDirectoryName(path)}'.", path);
    }
}

/// <summary>
/// Cuts a part out of rendered text. A marker that is not there fails the test with its name; a bare <c>IndexOf</c> would return -1 and
/// turn an ordering check into something that is true for the wrong reason or a slice into an unrelated range.
/// </summary>
internal static class Slice
{
    public static int Position(string text, string marker, int from = 0)
    {
        var index = text.IndexOf(marker, from, StringComparison.Ordinal);
        Xunit.Assert.True(index >= 0, $"the text does not contain {marker}");
        return index;
    }

    /// <summary>Everything from the first <paramref name="start"/> to the end.</summary>
    public static string From(string text, string start) => text[Position(text, start)..];

    /// <summary>From the first <paramref name="start"/> up to the next <paramref name="end"/> behind it.</summary>
    public static string Between(string text, string start, string end)
    {
        var from = Position(text, start);
        return text[from..Position(text, end, from + start.Length)];
    }
}
