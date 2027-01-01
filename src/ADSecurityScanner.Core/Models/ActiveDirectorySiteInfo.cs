namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Simplified representation of an AD site for redundancy checks.
/// </summary>
public sealed record ActiveDirectorySiteInfo(
    string Name,
    bool IsCritical,
    int SubnetCount,
    int WritableDomainControllerCount,
    int ReadOnlyDomainControllerCount)
{
    public string Name { get; } = Name ?? throw new ArgumentNullException(nameof(Name));

    public bool IsCritical { get; } = IsCritical;

    public int SubnetCount { get; } = SubnetCount;

    public int WritableDomainControllerCount { get; } = WritableDomainControllerCount;

    public int ReadOnlyDomainControllerCount { get; } = ReadOnlyDomainControllerCount;
}

