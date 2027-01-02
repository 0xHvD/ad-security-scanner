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

    /// <summary><see cref="LastBackupTime"/> is the last backup of any controller: this one may be older, never newer.</summary>
    public bool IsDomainWide { get; init; }

    /// <summary>A backup older than this does not count as current.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(7);

    /// <summary>The state of each controller from the last backup of the domain that the directory knows.</summary>
    public static IReadOnlyCollection<DomainControllerBackupStatus> FromLastBackup(IEnumerable<DomainControllerInfo> controllers, (DateTimeOffset Time, string Controller)? last, DateTimeOffset now) =>
        controllers.Select(c =>
        {
            var name = string.IsNullOrWhiteSpace(c.DnsHostName) ? c.Name : c.DnsHostName;
            var current = last is { } backup && now - backup.Time <= MaxAge;
            var known = last is { } value && (!current || value.Controller.Equals(c.Name, StringComparison.OrdinalIgnoreCase));
            return new DomainControllerBackupStatus(name, known && current, known ? last!.Value.Time : null, !c.IsReadOnly, c.SiteName) { IsKnown = known, IsDomainWide = known && !current };
        }).ToList();
}
