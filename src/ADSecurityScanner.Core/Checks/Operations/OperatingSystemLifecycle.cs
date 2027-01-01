namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// A Windows product family and the date its Microsoft support ended (or ends).
/// </summary>
/// <param name="Family">Display name of the family.</param>
/// <param name="EndOfSupport">End of extended support according to the Microsoft Lifecycle Policy.</param>
/// <param name="PaidExtensionPossible">Microsoft sells extended security updates for this family, so a past end date is not necessarily unprotected.</param>
internal sealed record OperatingSystemLifecycleEntry(string Family, DateTime EndOfSupport, bool PaidExtensionPossible);

/// <summary>
/// Recognises the Windows family from the operatingSystem attribute and looks up its support lifecycle.
/// Dates: https://learn.microsoft.com/lifecycle/products/
/// </summary>
internal static class OperatingSystemLifecycle
{
    /// <summary>
    /// Ordered rules: the first rule whose needles are all contained in the lower-cased attribute wins.
    /// </summary>
    private static readonly (string[] Needles, OperatingSystemLifecycleEntry Entry)[] Rules =
    {
        (new[] { "windows nt" }, new("Windows NT 4.0", new DateTime(2004, 12, 31), false)),
        (new[] { "windows", "2000" }, new("Windows 2000", new DateTime(2010, 7, 13), false)),
        (new[] { "windows", "xp" }, new("Windows XP", new DateTime(2014, 4, 8), false)),
        (new[] { "server", "2003" }, new("Windows Server 2003", new DateTime(2015, 7, 14), false)),
        (new[] { "vista" }, new("Windows Vista", new DateTime(2017, 4, 11), false)),
        (new[] { "server", "2008" }, new("Windows Server 2008 / 2008 R2", new DateTime(2020, 1, 14), true)),
        (new[] { "windows 7" }, new("Windows 7", new DateTime(2020, 1, 14), true)),
        (new[] { "windows 8.1" }, new("Windows 8.1", new DateTime(2023, 1, 10), false)),
        (new[] { "windows 8" }, new("Windows 8", new DateTime(2016, 1, 12), false)),
        (new[] { "server", "2012" }, new("Windows Server 2012 / 2012 R2", new DateTime(2023, 10, 10), true)),
        (new[] { "windows 10" }, new("Windows 10", new DateTime(2025, 10, 14), true)),
        (new[] { "server", "2016" }, new("Windows Server 2016", new DateTime(2027, 1, 12), true))
    };

    /// <summary>
    /// Returns the lifecycle entry for the operating system, or <c>null</c> when it is not a known Windows family.
    /// <paramref name="version"/> is operatingSystemVersion, for example <c>10.0 (17763)</c>: only its build tells the LTSC releases of Windows 10 apart.
    /// </summary>
    public static OperatingSystemLifecycleEntry? Find(string? operatingSystem, string? version)
    {
        if (string.IsNullOrWhiteSpace(operatingSystem))
        {
            return null;
        }

        var text = operatingSystem.Replace(' ', ' ').ToLowerInvariant();
        if (text.Contains("windows 10") && (text.Contains("ltsc") || text.Contains("ltsb")))
        {
            return Ltsc(version ?? string.Empty, text.Contains("iot"));
        }

        foreach (var (needles, entry) in Rules)
        {
            if (needles.All(text.Contains))
            {
                return entry;
            }
        }

        return null;
    }

    /// <summary>The LTSC release of a build; <c>null</c> when the build is unknown, because the end of support differs by years.</summary>
    private static OperatingSystemLifecycleEntry? Ltsc(string version, bool iot) =>
        version.Contains("10240") ? new("Windows 10 LTSB 2015", new DateTime(2025, 10, 14), false)
        : version.Contains("14393") ? new("Windows 10 LTSB 2016", new DateTime(2026, 10, 13), true)
        : version.Contains("17763") ? new("Windows 10 LTSC 2019", new DateTime(2029, 1, 9), false)
        : !version.Contains("19044") ? null
        : iot ? new("Windows 10 IoT Enterprise LTSC 2021", new DateTime(2032, 1, 13), false)
        : new("Windows 10 LTSC 2021", new DateTime(2027, 1, 12), true);

    /// <summary>
    /// Support state of an entry at the given point in time.
    /// </summary>
    public static SupportState StateAt(OperatingSystemLifecycleEntry entry, DateTime now, int warnWithinDays = 365)
    {
        if (entry.EndOfSupport < now)
        {
            return SupportState.Unsupported;
        }

        return (entry.EndOfSupport - now).TotalDays <= warnWithinDays ? SupportState.EndingSoon : SupportState.Supported;
    }
}

internal enum SupportState
{
    Supported,
    EndingSoon,
    Unsupported
}
