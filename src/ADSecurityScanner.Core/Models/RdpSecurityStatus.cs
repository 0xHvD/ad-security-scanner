namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Captures key Remote Desktop security posture details per AD-1104.
/// </summary>
public sealed record RdpSecurityStatus(
    bool HasData,
    bool TierZeroRdpEnabled,
    bool TierOneBroadRdp,
    bool NlaRequiredOnTierZero,
    bool NlaRequiredEverywhere,
    bool EncryptedRpcRequired,
    bool PromptForPassword,
    bool RemoteCredentialGuardRequired,
    IReadOnlyCollection<string> BroadRdpPrincipals,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public bool TierZeroRdpEnabled { get; } = TierZeroRdpEnabled;

    public bool TierOneBroadRdp { get; } = TierOneBroadRdp;

    public bool NlaRequiredOnTierZero { get; } = NlaRequiredOnTierZero;

    public bool NlaRequiredEverywhere { get; } = NlaRequiredEverywhere;

    public bool EncryptedRpcRequired { get; } = EncryptedRpcRequired;

    public bool PromptForPassword { get; } = PromptForPassword;

    public bool RemoteCredentialGuardRequired { get; } = RemoteCredentialGuardRequired;

    public IReadOnlyCollection<string> BroadRdpPrincipals { get; } = BroadRdpPrincipals ?? Array.Empty<string>();

    public string? Detail { get; } = Detail;
}

