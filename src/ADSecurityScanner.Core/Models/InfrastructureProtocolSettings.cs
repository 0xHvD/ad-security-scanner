namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents protocol-level security toggles collected from domain controllers.
/// </summary>
public sealed record InfrastructureProtocolSettings(
    bool LmHashEnabled,
    bool NtlmV1Enabled,
    bool Smb1Enabled,
    bool Tls10Enabled,
    bool Tls11Enabled,
    IReadOnlyCollection<string> AdditionalFindings,
    bool NullSessionAllowed = false,
    IReadOnlyCollection<string>? NullSessionShares = null)
{
    /// <summary><c>false</c> when the policy could not be read; the toggles then say nothing.</summary>
    public bool HasData { get; init; } = true;

    /// <summary>
    /// <c>true</c> when <see cref="AdditionalFindings"/> already explain every enabled toggle (value by value); the check
    /// then lists only those and not one generic line per toggle on top.
    /// </summary>
    public bool FindingsExplainToggles { get; init; }
}
