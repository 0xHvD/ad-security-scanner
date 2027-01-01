namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents a security principal's rights on a GPO surface (GPC/GPT).
/// </summary>
public sealed record GpoPermissionEntry(
    string Principal,
    GpoPermissionType Permission)
{
    public string Principal { get; } = Principal ?? throw new ArgumentNullException(nameof(Principal));

    /// <summary>SID of the principal; empty when it was not collected (names of well-known principals are localized, the SID is not).</summary>
    public string PrincipalSid { get; init; } = string.Empty;

    /// <summary>
    /// Indicates whether the permission level allows modifying policy content.
    /// </summary>
    public bool HasWriteAccess =>
        Permission is GpoPermissionType.EditSettings or GpoPermissionType.EditSecurity or GpoPermissionType.Custom;
}
