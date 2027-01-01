namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Netlogon secure channel enforcement of a domain controller (CVE-2020-1472, "Zerologon"): FullSecureChannelProtection and the
/// allow list for vulnerable channels.
/// </summary>
public sealed record NetlogonEnforcementStatus
{
    public string DomainController { get; init; } = string.Empty;

    /// <summary><c>true</c> when the registry of the controller could be read.</summary>
    public bool HasData { get; init; }

    /// <summary>FullSecureChannelProtection: 1 enforces secure RPC for all Netlogon channels, 0 or missing leaves compatibility mode.</summary>
    public int? FullSecureChannelProtection { get; init; }

    /// <summary>Accounts (as security descriptor text) that may still use vulnerable Netlogon channels; empty when the allow list is not set.</summary>
    public string? VulnerableChannelAllowList { get; init; }

    public string? Detail { get; init; }
}
