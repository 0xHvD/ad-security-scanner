namespace ADSecurityScanner.Core.Models;

/// <summary>
/// A principal on a password replication policy list.
/// </summary>
public sealed record RodcPrincipal
{
    public string Name { get; init; } = string.Empty;

    public string Sid { get; init; } = string.Empty;
}

/// <summary>
/// A read-only domain controller with its password replication policy.
/// </summary>
public sealed record RodcPolicyInfo
{
    public string Name { get; init; } = string.Empty;

    /// <summary>sAMAccountName of the krbtgt account of this RODC (msDS-KrbTgtLink), for example krbtgt_12345.</summary>
    public string KrbtgtAccount { get; init; } = string.Empty;

    /// <summary>msDS-RevealOnDemandGroup: principals whose passwords the RODC may cache.</summary>
    public IReadOnlyList<RodcPrincipal> Allowed { get; init; } = Array.Empty<RodcPrincipal>();

    /// <summary>msDS-NeverRevealGroup: principals whose passwords the RODC must never cache.</summary>
    public IReadOnlyList<RodcPrincipal> Denied { get; init; } = Array.Empty<RodcPrincipal>();

    /// <summary>msDS-RevealedUsers: sAMAccountNames of accounts whose passwords have been cached on the RODC.</summary>
    public IReadOnlyList<string> RevealedAccounts { get; init; } = Array.Empty<string>();
}
