namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents a domain or forest trust relationship.
/// </summary>
public sealed record DomainTrustInfo(
    string TargetName,
    TrustDirection Direction,
    TrustType Type,
    TrustAttributes Attributes,
    DateTimeOffset? WhenCreated,
    DateTimeOffset? WhenChanged)
{
    public string TargetName { get; } = TargetName ?? throw new ArgumentNullException(nameof(TargetName));

    /// <summary>
    /// Value of msDS-SupportedEncryptionTypes on the trusted-domain object (0 = not configured).
    /// </summary>
    public int SupportedEncryptionTypes { get; init; }

    /// <summary>
    /// Indicates if this is a legacy NT4 downlevel trust.
    /// </summary>
    public bool IsLegacyDownlevel => Type == TrustType.Downlevel;
}
