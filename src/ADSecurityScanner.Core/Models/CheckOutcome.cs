namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Execution result status for a single assessment check.
/// </summary>
public enum CheckOutcome
{
    Pass,
    Warning,
    Fail,
    NotApplicable,
    Error,

    /// <summary>The finding is an accepted risk (an active exception exists); it is not part of the posture index.</summary>
    Accepted
}
