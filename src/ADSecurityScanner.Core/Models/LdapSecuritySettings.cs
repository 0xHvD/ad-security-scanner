namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Aggregated LDAP channel binding and signing configuration data.
/// </summary>
public sealed record LdapSecuritySettings(
    bool LdapSigningRequired,
    bool LdapChannelBindingEnabled,
    string? Detail)
{
    /// <summary><c>false</c> when neither the policy nor the domain controllers could be read; the two flags then say nothing.</summary>
    public bool HasData { get; init; } = true;

    /// <summary>Group Policy sets the LDAP server signing requirement to "Require signing" (2) for the domain controllers.</summary>
    public bool SigningRequiredByPolicy { get; init; }

    /// <summary>Domain controllers that answered the unsigned bind probe.</summary>
    public int ProbedControllers { get; init; }

    /// <summary>Domain controllers that accepted an unsigned bind in the probe.</summary>
    public int AcceptingUnsignedBinds { get; init; }
}
