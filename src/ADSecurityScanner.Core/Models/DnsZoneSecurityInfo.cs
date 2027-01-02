namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents security posture for a single DNS zone.
/// </summary>
/// <remarks><c>null</c> means that the directory does not tell. Zone transfers are configured on each DNS server, not in the directory.</remarks>
public sealed record DnsZoneSecurityInfo(
    string ZoneName,
    bool? SecureUpdatesOnly,
    bool? TransfersRestricted,
    bool? HasBroadWriteAcl,
    string? Detail = null)
{
    public string ZoneName { get; } = ZoneName ?? throw new ArgumentNullException(nameof(ZoneName));

    public bool? SecureUpdatesOnly { get; } = SecureUpdatesOnly;

    public bool? TransfersRestricted { get; } = TransfersRestricted;

    public bool? HasBroadWriteAcl { get; } = HasBroadWriteAcl;

    public string? Detail { get; } = Detail;
}

