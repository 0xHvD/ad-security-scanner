namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents SMB signing requirements across clients and servers.
/// </summary>
public sealed record SmbSigningStatus(
    bool HasData,
    bool ClientSigningRequired,
    bool ServerSigningRequired,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public bool ClientSigningRequired { get; } = ClientSigningRequired;

    public bool ServerSigningRequired { get; } = ServerSigningRequired;

    public string? Detail { get; } = Detail;
}

