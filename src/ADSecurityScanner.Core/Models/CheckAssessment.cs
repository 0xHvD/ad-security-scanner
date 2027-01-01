namespace ADSecurityScanner.Core.Models;

/// <summary>
/// How completely a check could be assessed. It does not change the outcome (and therefore not the index); the report renderer uses it
/// to show "Teilweise bewertet", "Nicht bewertbar" and "Nicht zutreffend" instead of mixing them with the outcome.
/// </summary>
public enum CheckAssessment
{
    /// <summary>Every part of the check was assessed.</summary>
    Complete,

    /// <summary>Some parts could not be assessed (data not readable, a component not reachable); the outcome covers only the rest.</summary>
    Partial,

    /// <summary>Nothing could be assessed: the data was not readable or not collected in this run.</summary>
    NotReadable,

    /// <summary>The checked component does not exist in the environment, so the check does not apply.</summary>
    NotPresent
}
