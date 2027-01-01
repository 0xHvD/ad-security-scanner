namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Aggregates LDAP discovery telemetry about unsigned binds or missing channel binding.
/// </summary>
public sealed record LdapClientDiscoveryStatus(
    bool HasData,
    IReadOnlyCollection<LdapDiscoveryIssue> UnsignedBinds,
    IReadOnlyCollection<LdapDiscoveryIssue> MissingChannelBinding,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public IReadOnlyCollection<LdapDiscoveryIssue> UnsignedBinds { get; } = UnsignedBinds ?? Array.Empty<LdapDiscoveryIssue>();

    public IReadOnlyCollection<LdapDiscoveryIssue> MissingChannelBinding { get; } = MissingChannelBinding ?? Array.Empty<LdapDiscoveryIssue>();

    public string? Detail { get; } = Detail;
}

