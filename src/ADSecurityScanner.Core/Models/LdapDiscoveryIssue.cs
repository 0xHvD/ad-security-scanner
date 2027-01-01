namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents a single LDAP client discovered using insecure bindings.
/// </summary>
public sealed record LdapDiscoveryIssue(
    string Client,
    string Issue,
    string? Detail = null)
{
    public string Client { get; } = Client ?? throw new ArgumentNullException(nameof(Client));

    public string Issue { get; } = Issue ?? throw new ArgumentNullException(nameof(Issue));

    public string? Detail { get; } = Detail;
}

