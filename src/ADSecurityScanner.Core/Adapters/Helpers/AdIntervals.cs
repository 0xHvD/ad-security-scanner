namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Conversions of Active Directory attribute formats that do not depend on the directory itself.
/// </summary>
internal static class AdIntervals
{
    /// <summary>
    /// An AD interval is a negative number of 100 ns ticks; 0 and Int64.MinValue both mean "never" (for a maximum password age
    /// "never expires") and become <see cref="TimeSpan.Zero"/>, which the checks read as unlimited.
    /// </summary>
    public static TimeSpan ToTimeSpan(long ticks) =>
        ticks is 0 or long.MinValue ? TimeSpan.Zero : TimeSpan.FromTicks(Math.Abs(ticks));
}
