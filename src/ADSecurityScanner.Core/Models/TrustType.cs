namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Type of Active Directory trust relationship.
/// </summary>
public enum TrustType
{
    /// <summary>
    /// Unknown or undefined trust type.
    /// </summary>
    Unknown = 0,

    /// <summary>
    /// Windows NT 4.0 downlevel trust (legacy).
    /// </summary>
    Downlevel = 1,

    /// <summary>
    /// Windows 2000 or later uplevel trust.
    /// </summary>
    Uplevel = 2,

    /// <summary>
    /// MIT Kerberos realm trust.
    /// </summary>
    Mit = 3,

    /// <summary>
    /// DCE (Distributed Computing Environment) trust.
    /// </summary>
    Dce = 4,

    /// <summary>
    /// Azure Active Directory trust (hybrid identity).
    /// </summary>
    AzureAd = 5
}
