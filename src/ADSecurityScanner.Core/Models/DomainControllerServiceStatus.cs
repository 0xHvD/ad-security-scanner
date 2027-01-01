namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents service state for critical Tier 0 services on a domain controller.
/// </summary>
public sealed record DomainControllerServiceStatus(
    string Name,
    bool SpoolerEnabled,
    bool WebClientEnabled,
    string? Detail = null)
{
    public string Name { get; } = Name ?? throw new ArgumentNullException(nameof(Name));

    public bool SpoolerEnabled { get; } = SpoolerEnabled;

    public bool WebClientEnabled { get; } = WebClientEnabled;

    public string? Detail { get; } = Detail;
}

