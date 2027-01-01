namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Captures a GPO-driven change to a local group, such as Restricted Groups or GPP LUG items.
/// </summary>
public sealed record LocalGroupPolicyAction(
    string GroupName,
    LocalGroupActionType ActionType,
    IReadOnlyCollection<string> Members,
    AdministrativeTier TargetTier,
    string? Scope = null)
{
    public string GroupName { get; } = GroupName ?? throw new ArgumentNullException(nameof(GroupName));

    public IReadOnlyCollection<string> Members { get; } = Members ?? Array.Empty<string>();

    /// <summary>The group name without the " (built-in)" suffix that Group Policy Preferences append to the built-in groups.</summary>
    private string PlainName => GroupName.EndsWith(" (built-in)", StringComparison.OrdinalIgnoreCase) ? GroupName[..^" (built-in)".Length] : GroupName;

    public bool AffectsLocalAdministrators =>
        PlainName.Equals("Administrators", StringComparison.OrdinalIgnoreCase) ||
        PlainName.Equals("Remote Desktop Users", StringComparison.OrdinalIgnoreCase) ||
        PlainName.Equals("Power Users", StringComparison.OrdinalIgnoreCase);
}
