namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Indicates whether SYSVOL replication has completed DFSR migration.
/// </summary>
public sealed record SysvolReplicationStatus(
    bool HasData,
    bool UsesDfsr,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public bool UsesDfsr { get; } = UsesDfsr;

    public string? Detail { get; } = Detail;
}

