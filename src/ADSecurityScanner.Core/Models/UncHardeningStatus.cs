namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents Hardened UNC and SMB signing posture for SYSVOL/NETLOGON.
/// </summary>
public sealed record UncHardeningStatus(
    bool HasData,
    bool SysvolHardened,
    bool NetlogonHardened,
    bool ClientSmbSigningRequired,
    bool ServerSmbSigningRequired,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public bool SysvolHardened { get; } = SysvolHardened;

    public bool NetlogonHardened { get; } = NetlogonHardened;

    public bool ClientSmbSigningRequired { get; } = ClientSmbSigningRequired;

    public bool ServerSmbSigningRequired { get; } = ServerSmbSigningRequired;

    public string? Detail { get; } = Detail;
}

