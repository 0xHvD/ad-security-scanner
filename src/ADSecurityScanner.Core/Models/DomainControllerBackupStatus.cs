namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents backup state for a domain controller.
/// </summary>
public sealed record DomainControllerBackupStatus(
    string Name,
    bool HasRecentSystemStateBackup,
    DateTimeOffset? LastBackupTime,
    bool IsWritable,
    string? SiteName)
{
    public string Name { get; } = Name ?? throw new ArgumentNullException(nameof(Name));

    public bool HasRecentSystemStateBackup { get; } = HasRecentSystemStateBackup;

    public DateTimeOffset? LastBackupTime { get; } = LastBackupTime;

    public bool IsWritable { get; } = IsWritable;

    public string? SiteName { get; } = SiteName;

    /// <summary>
    /// <c>false</c> when the backup state could not be determined (the directory does not hold it); then
    /// <see cref="HasRecentSystemStateBackup"/> and <see cref="LastBackupTime"/> say nothing.
    /// </summary>
    public bool IsKnown { get; init; } = true;
}

