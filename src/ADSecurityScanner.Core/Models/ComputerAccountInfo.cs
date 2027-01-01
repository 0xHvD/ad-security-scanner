namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Computer account metadata for operating-system, delegation and LAPS checks.
/// </summary>
public sealed record ComputerAccountInfo
{
    public string Name { get; init; } = string.Empty;

    public string? OperatingSystem { get; init; }

    public bool Enabled { get; init; } = true;

    /// <summary><c>true</c> when the account was found, but the scan account may not read its state (userAccountControl).</summary>
    public bool AccessDenied { get; init; }

    /// <summary>
    /// <c>true</c> for domain controllers (writable and read-only).
    /// </summary>
    public bool IsDomainController { get; init; }

    /// <summary>
    /// <c>true</c> for read-only domain controllers (partial secrets account).
    /// </summary>
    public bool IsReadOnlyDomainController { get; init; }

    public DateTimeOffset? LastLogon { get; init; }

    public DateTimeOffset? PasswordLastSet { get; init; }

    public DateTimeOffset? WhenCreated { get; init; }

    public string? DistinguishedName { get; init; }

    /// <summary>objectSid of the account; empty when it was not collected. A GPO that is filtered to a single computer names this SID.</summary>
    public string Sid { get; init; } = string.Empty;

    /// <summary>
    /// <c>operatingSystemVersion</c>, for example "10.0 (17763)".
    /// </summary>
    public string? OperatingSystemVersion { get; init; }

    /// <summary>
    /// <c>true</c> when the account allows reversible password encryption (ENCRYPTED_TEXT_PWD_ALLOWED).
    /// </summary>
    public bool PasswordReversibleEncryption { get; init; }

    public bool TrustedForDelegation { get; init; }

    public bool TrustedToAuthForDelegation { get; init; }

    public int SupportedEncryptionTypes { get; init; }

    /// <summary>
    /// <c>true</c> when the computer has a LAPS (legacy or Windows LAPS) password expiration time set.
    /// </summary>
    public bool HasLapsPassword { get; init; }

    public IReadOnlyCollection<string> SidHistory { get; init; } = Array.Empty<string>();

    /// <summary>
    /// PASSWD_NOTREQD (0x20): the account may have an empty password. A computer account that was pre-created with the "Assign this computer
    /// account as a pre-Windows 2000 computer" option has it, and its initial password is the computer name in lower case.
    /// </summary>
    public bool PasswordNotRequired { get; init; }

    /// <summary>msDS-AllowedToDelegateTo: the services this computer may delegate to (constrained delegation).</summary>
    public IReadOnlyCollection<string> DelegationTargets { get; init; } = Array.Empty<string>();

    /// <summary>msDS-AllowedToActOnBehalfOfOtherIdentity is set: other accounts may delegate to this computer (resource-based).</summary>
    public bool HasResourceBasedDelegation { get; init; }

    /// <summary>primaryGroupID (515 Domain Computers, 516 Domain Controllers, 521 Read-only Domain Controllers); 0 when not collected.</summary>
    public int PrimaryGroupId { get; init; }

    public string? DnsHostName { get; init; }

    public IReadOnlyCollection<string> ServicePrincipalNames { get; init; } = Array.Empty<string>();

    /// <summary>
    /// <c>true</c> when the object is a replication conflict ("CNF:" in its name) that lost against another object.
    /// </summary>
    public bool IsReplicationConflict => Name.Contains("CNF:", StringComparison.OrdinalIgnoreCase);
}
