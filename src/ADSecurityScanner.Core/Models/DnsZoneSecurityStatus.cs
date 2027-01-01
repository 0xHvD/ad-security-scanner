namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Aggregates DNS zone hardening posture.
/// </summary>
public sealed record DnsZoneSecurityStatus(
    bool HasData,
    IReadOnlyCollection<DnsZoneSecurityInfo> Zones,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public IReadOnlyCollection<DnsZoneSecurityInfo> Zones { get; } = Zones ?? Array.Empty<DnsZoneSecurityInfo>();

    public string? Detail { get; } = Detail;
}

