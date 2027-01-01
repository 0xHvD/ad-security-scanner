namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Simplified representation of a Group Policy Object for assessment purposes.
/// </summary>
public sealed record GroupPolicyObject(
    Guid Id,
    string Name,
    AdministrativeTier Tier,
    IReadOnlyCollection<string> LinkedTargets,
    IReadOnlyCollection<GpoPermissionEntry> DirectoryPermissions,
    IReadOnlyCollection<GpoPermissionEntry> SysvolPermissions,
    IReadOnlyCollection<LocalGroupPolicyAction> LocalGroupActions)
{
    public string Name { get; } = Name ?? throw new ArgumentNullException(nameof(Name));

    public IReadOnlyCollection<string> LinkedTargets { get; } = LinkedTargets ?? Array.Empty<string>();

    public IReadOnlyCollection<GpoPermissionEntry> DirectoryPermissions { get; } = DirectoryPermissions ?? Array.Empty<GpoPermissionEntry>();

    public IReadOnlyCollection<GpoPermissionEntry> SysvolPermissions { get; } = SysvolPermissions ?? Array.Empty<GpoPermissionEntry>();

    public IReadOnlyCollection<LocalGroupPolicyAction> LocalGroupActions { get; } = LocalGroupActions ?? Array.Empty<LocalGroupPolicyAction>();

    public bool IsTierZero => Tier == AdministrativeTier.Tier0;

    /// <summary>The WMI filter linked to the GPO (gPCWQLFilter); <c>null</c> when there is none. The query is not evaluated.</summary>
    public string? WmiFilter { get; init; }
}
