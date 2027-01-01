namespace ADSecurityScanner.Core.Models;

/// <summary>
/// A Group Policy Preferences item that carries an encrypted password (cpassword attribute). The encrypted value itself is
/// deliberately never stored: it can be decrypted with a key that Microsoft published, so it is a clear-text password.
/// </summary>
public sealed record GppCredentialFinding
{
    public Guid GpoId { get; init; }

    public string GpoName { get; init; } = string.Empty;

    /// <summary>File path relative to the GPO folder, for example "Machine\Preferences\Groups\Groups.xml".</summary>
    public string File { get; init; } = string.Empty;

    /// <summary>Kind of preference item, for example "User", "Service" or "Task".</summary>
    public string ItemType { get; init; } = string.Empty;

    public string ItemName { get; init; } = string.Empty;

    /// <summary>Account the stored password belongs to (userName / runAs / accountName).</summary>
    public string UserName { get; init; } = string.Empty;
}

/// <summary>
/// Result of the SYSVOL scan for Group Policy Preferences passwords.
/// </summary>
public sealed record GppScanResult
{
    /// <summary>False when SYSVOL could not be scanned.</summary>
    public bool HasData { get; init; }

    public string Detail { get; init; } = string.Empty;

    public int FilesScanned { get; init; }

    public IReadOnlyList<GppCredentialFinding> Findings { get; init; } = Array.Empty<GppCredentialFinding>();
}
