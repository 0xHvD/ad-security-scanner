namespace ADSecurityScanner.Core.Models;

/// <summary>How serious a problem of a GPO is.</summary>
public enum GpoIssueLevel
{
    /// <summary>Worth a look: hygiene, a delegated group that may change a file, an external location.</summary>
    Warning,

    /// <summary>Exploitable or broken: every user may change a script, a password in a command line, a GPO nobody can read.</summary>
    Fail
}

/// <summary>
/// One problem of one GPO, found by one of the Group Policy checks. The checks and the GPO page of the report are built from the same
/// analysis, so the page lists exactly what the findings say.
/// </summary>
/// <param name="CheckId">The check that reports it (for example AD-0917).</param>
/// <param name="Level">How serious it is.</param>
/// <param name="Text">What is wrong, without the GPO name.</param>
public sealed record GpoIssue(string CheckId, GpoIssueLevel Level, string Text);
