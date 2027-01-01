namespace ADSecurityScanner.Core.Models;

/// <summary>
/// One of the accounts every domain creates by default, identified by its well-known RID
/// (500 Administrator, 501 Guest, 502 krbtgt, 503 DefaultAccount).
/// </summary>
public sealed record WellKnownAccountInfo
{
    public int Rid { get; init; }

    /// <summary>
    /// Default role of the account, for example "Built-in Administrator".
    /// </summary>
    public string Role { get; init; } = string.Empty;

    /// <summary>
    /// Current sAMAccountName (the account may have been renamed).
    /// </summary>
    public string SamAccountName { get; init; } = string.Empty;

    public bool Enabled { get; init; } = true;

    public DateTimeOffset? LastLogon { get; init; }

    public DateTimeOffset? PasswordLastSet { get; init; }

    public DateTimeOffset? WhenCreated { get; init; }

    public bool PasswordNeverExpires { get; init; }

    public bool SmartCardRequired { get; init; }

    /// <summary>
    /// <c>true</c> unless the account is flagged "Account is sensitive and cannot be delegated".
    /// </summary>
    public bool CanBeDelegated { get; init; } = true;

    public bool IsProtectedUser { get; init; }

    public string? DistinguishedName { get; init; }
}
