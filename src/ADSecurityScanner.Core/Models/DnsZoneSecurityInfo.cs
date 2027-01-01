namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents security posture for a single DNS zone.
/// </summary>
public sealed record DnsZoneSecurityInfo(
    string ZoneName,
    bool SecureUpdatesOnly,
    bool TransfersRestricted,
    bool HasBroadWriteAcl,
    string? Detail = null)
{
    public string ZoneName { get; } = ZoneName ?? throw new ArgumentNullException(nameof(ZoneName));

    public bool SecureUpdatesOnly { get; } = SecureUpdatesOnly;

    public bool TransfersRestricted { get; } = TransfersRestricted;

    public bool HasBroadWriteAcl { get; } = HasBroadWriteAcl;

    public string? Detail { get; } = Detail;
}

