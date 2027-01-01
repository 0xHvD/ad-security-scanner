namespace ADSecurityScanner.Core.Models;

/// <summary>Last restart and last installed updates of a domain controller.</summary>
public sealed record DomainControllerMaintenance
{
    public string Name { get; init; } = string.Empty;

    /// <summary>False when the domain controller did not answer or refused the query.</summary>
    public bool IsKnown { get; init; } = true;

    public DateTimeOffset? LastRestart { get; init; }

    /// <summary>The day of the last installation; Windows records no time of day.</summary>
    public DateOnly? LastUpdate { get; init; }

    /// <summary>The KB numbers that were installed on <see cref="LastUpdate"/>.</summary>
    public IReadOnlyList<string> Updates { get; init; } = Array.Empty<string>();

    /// <summary>The updates of the last day on which something was installed. Entries without a readable date do not count.</summary>
    public static (DateOnly? Day, IReadOnlyList<string> Ids) LatestUpdates(IEnumerable<(string? Id, string? InstalledOn)> fixes)
    {
        var last = fixes.Select(f => (f.Id, Day: ParseInstalledOn(f.InstalledOn))).Where(f => f.Day is not null && !string.IsNullOrWhiteSpace(f.Id))
            .GroupBy(f => f.Day).OrderByDescending(g => g.Key).FirstOrDefault();
        return last is null ? (null, Array.Empty<string>()) : (last.Key, last.Select(f => f.Id!).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(i => i, StringComparer.OrdinalIgnoreCase).ToList());
    }

    /// <summary>InstalledOn is text: month/day/year on every system language, on some systems a file time in hexadecimal digits.</summary>
    private static DateOnly? ParseInstalledOn(string? value)
    {
        var culture = System.Globalization.CultureInfo.InvariantCulture;
        if (DateOnly.TryParseExact(value?.Trim(), new[] { "M/d/yyyy", "yyyyMMdd" }, culture, System.Globalization.DateTimeStyles.None, out var day))
        {
            return day;
        }

        return value?.Trim().Length == 16 && long.TryParse(value.Trim(), System.Globalization.NumberStyles.AllowHexSpecifier, culture, out var time) && time > 0 && time < DateTime.MaxValue.ToFileTimeUtc()
            ? DateOnly.FromDateTime(DateTime.FromFileTimeUtc(time))
            : null;
    }
}
