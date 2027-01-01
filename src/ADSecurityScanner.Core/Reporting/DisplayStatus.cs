using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The status the documents show for an entry of a findings file of format 4.0 (<c>items[].displayStatus</c>): an entry is met or not met, or it
/// is not rated. There is no third rating ("partly met"): an AD warning and a setting that is not configured are not met. The renderer colours,
/// filters and counts entries only by this status; <c>items[].status</c> keeps the status of the scanner.
/// </summary>
public static class DisplayStatus
{
    public const string Pass = "pass";
    public const string Fail = "fail";
    public const string Accepted = "accepted";
    public const string Manual = "manual";
    public const string NotAssessable = "notAssessable";
    public const string NotApplicable = "notApplicable";

    /// <summary>Every display status in the order of the rating scale (<c>reportContent.method.scale</c>).</summary>
    public static IReadOnlyList<string> All { get; } = new[] { Pass, Fail, Accepted, Manual, NotAssessable, NotApplicable };

    /// <summary>
    /// The display status of a check of the ad-security-scanner: the assessment first (notPresent: not applicable; notReadable: not
    /// assessable), then the outcome (Pass: met; Fail and Warning: not met; Accepted: accepted; Error and NotApplicable: not assessable). A
    /// partly assessed check is met or not met by its outcome.
    /// </summary>
    public static string Of(CheckOutcome outcome, CheckAssessment assessment) => assessment switch
    {
        CheckAssessment.NotPresent => NotApplicable,
        CheckAssessment.NotReadable => NotAssessable,
        _ => outcome switch
        {
            CheckOutcome.Pass => Pass,
            CheckOutcome.Fail or CheckOutcome.Warning => Fail,
            CheckOutcome.Accepted => Accepted,
            _ => NotAssessable
        }
    };

    /// <summary>The display status of a check result (<see cref="CheckResult.EffectiveAssessment"/> and outcome).</summary>
    public static string Of(CheckResult result) => Of(result.Outcome, result.EffectiveAssessment);

    /// <summary>The name of a display status in the current language (the label of the rating scale).</summary>
    public static string Label(string status) => status switch
    {
        Pass => T("Erfüllt", "Met"),
        Fail => T("Nicht erfüllt", "Not met"),
        Accepted => T("Risiko akzeptiert", "Risk accepted"),
        Manual => T("Manuell zu prüfen", "Review by hand"),
        NotAssessable => T("Nicht bewertbar", "Not assessable"),
        NotApplicable => T("Nicht zutreffend", "Not applicable"),
        _ => throw new ArgumentOutOfRangeException(nameof(status), status, "Not a display status.")
    };

    private static string T(string german, string english) => Loc.IsGerman ? german : english;
}
