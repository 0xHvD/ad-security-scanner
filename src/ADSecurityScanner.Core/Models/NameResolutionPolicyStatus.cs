namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Captures LLMNR/NBNS/WPAD policy posture. NetBIOS and WPAD are <c>null</c> when they cannot be determined from Group Policy.
/// </summary>
public sealed record NameResolutionPolicyStatus(
    bool HasData,
    bool LlmnrDisabled,
    bool? NetbiosDisabled,
    bool? WpadHardened,
    IReadOnlyCollection<string>? NonCompliantScopes,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public bool LlmnrDisabled { get; } = LlmnrDisabled;

    public bool? NetbiosDisabled { get; } = NetbiosDisabled;

    public bool? WpadHardened { get; } = WpadHardened;

    public IReadOnlyCollection<string> NonCompliantScopes { get; } = NonCompliantScopes ?? Array.Empty<string>();

    public string? Detail { get; } = Detail;
}

