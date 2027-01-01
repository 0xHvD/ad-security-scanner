namespace ADSecurityScanner.Core.Models;

/// <summary>Kind of a managed service account.</summary>
public enum ManagedServiceAccountKind
{
    /// <summary>Group managed service account (msDS-GroupManagedServiceAccount); the password is computed by the domain controllers.</summary>
    Group,

    /// <summary>Delegated managed service account (msDS-DelegatedManagedServiceAccount, Windows Server 2025); takes over a legacy account.</summary>
    Delegated
}

/// <summary>A principal that may retrieve the password of a managed service account.</summary>
public sealed record ManagedPasswordReader(string Name, string Sid);

/// <summary>A group or delegated managed service account.</summary>
public sealed record ManagedServiceAccountInfo
{
    public string Name { get; init; } = string.Empty;

    public ManagedServiceAccountKind Kind { get; init; }

    public string DistinguishedName { get; init; } = string.Empty;

    public bool Enabled { get; init; } = true;

    /// <summary>The privileged groups the account is a direct member of (well-known names).</summary>
    public IReadOnlyList<string> PrivilegedGroups { get; init; } = Array.Empty<string>();

    /// <summary>msDS-GroupMSAMembership: who may retrieve the password. Empty when it could not be read.</summary>
    public IReadOnlyList<ManagedPasswordReader> PasswordReaders { get; init; } = Array.Empty<ManagedPasswordReader>();

    /// <summary>The access control list of msDS-GroupMSAMembership could be read.</summary>
    public bool PasswordReadersCollected { get; init; }

    /// <summary>msDS-ManagedAccountPrecededByLink of a delegated account: the account it took over (distinguished name).</summary>
    public string? PrecededByDn { get; init; }

    /// <summary>The predecessor is a member of a privileged group (its well-known names).</summary>
    public IReadOnlyList<string> PredecessorPrivilegedGroups { get; init; } = Array.Empty<string>();

    /// <summary>msDS-DelegatedMSAState: 0 not linked, 1 in migration, 2 migration complete.</summary>
    public int? MigrationState { get; init; }
}

/// <summary>Result of the managed service account collection.</summary>
public sealed record ManagedServiceAccountScan
{
    /// <summary>False when the accounts could not be collected.</summary>
    public bool HasData { get; init; }

    public string Detail { get; init; } = string.Empty;

    public IReadOnlyList<ManagedServiceAccountInfo> Accounts { get; init; } = Array.Empty<ManagedServiceAccountInfo>();
}
