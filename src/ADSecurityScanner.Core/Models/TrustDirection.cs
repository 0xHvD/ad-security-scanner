namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Direction of an Active Directory trust relationship.
/// </summary>
public enum TrustDirection
{
    /// <summary>
    /// Trust direction is unknown or disabled.
    /// </summary>
    Unknown = 0,

    /// <summary>
    /// Inbound trust - the other domain trusts this domain.
    /// </summary>
    Inbound = 1,

    /// <summary>
    /// Outbound trust - this domain trusts the other domain.
    /// </summary>
    Outbound = 2,

    /// <summary>
    /// Bidirectional trust - mutual trust in both directions.
    /// </summary>
    Bidirectional = 3
}
