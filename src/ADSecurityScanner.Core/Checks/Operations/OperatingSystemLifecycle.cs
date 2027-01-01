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
        // the attribute does not name the LTSC/LTSB release (2015 ... 2021); 2026-10-13 is the earliest end that is still ahead
        (new[] { "windows 10", "ltsc" }, new("Windows 10 LTSC/LTSB (release not distinguishable)", new DateTime(2026, 10, 13), false)),
        (new[] { "windows 10", "ltsb" }, new("Windows 10 LTSC/LTSB (release not distinguishable)", new DateTime(2026, 10, 13), false)),
        (new[] { "windows 10" }, new("Windows 10", new DateTime(2025, 10, 14), true)),
        (new[] { "server", "2016" }, new("Windows Server 2016", new DateTime(2027, 1, 12), false))
    };

    /// <summary>
    /// Returns the lifecycle entry for the operating system, or <c>null</c> when it is not a known Windows family.
    /// </summary>
    public static OperatingSystemLifecycleEntry? Find(string? operatingSystem)
    {
        if (string.IsNullOrWhiteSpace(operatingSystem))
        {
            return null;
        }

        var text = operatingSystem.Replace(' ', ' ').ToLowerInvariant();
        foreach (var (needles, entry) in Rules)
        {
            if (needles.All(text.Contains))
            {
                return entry;
            }
        }

        return null;
    }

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
