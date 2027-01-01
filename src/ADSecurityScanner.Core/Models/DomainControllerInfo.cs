namespace ADSecurityScanner.Core.Models;

/// <summary>
/// A domain controller with the facts shown in the "Domain controllers" section of the report.
/// </summary>
public sealed record DomainControllerInfo
{
    public string Name { get; init; } = string.Empty;

    public string? DnsHostName { get; init; }

    public string? OperatingSystem { get; init; }

    public string? OperatingSystemVersion { get; init; }

    public string? SiteName { get; init; }

    /// <summary>
    /// <c>true</c> for read-only domain controllers.
    /// </summary>
    public bool IsReadOnly { get; init; }

    public bool IsGlobalCatalog { get; init; }

    /// <summary>
    /// FSMO roles held by this controller, for example "PDC emulator" or "Schema master".
    /// </summary>
    public IReadOnlyList<string> FsmoRoles { get; init; } = Array.Empty<string>();

    public DateTimeOffset? WhenCreated { get; init; }

    public DateTimeOffset? LastLogon { get; init; }

    public DateTimeOffset? PasswordLastSet { get; init; }

    /// <summary>
    /// Owner of the computer object (for example "LAB\Domain Admins"); <c>null</c> when it could not be read.
    /// </summary>
    public string? Owner { get; init; }

    /// <summary>
    /// SID of the owner; <c>null</c> when it could not be read. Used instead of the (localized) name for assessments.
    /// </summary>
    public string? OwnerSid { get; init; }

    /// <summary>
    /// <c>true</c> when the computer account is enabled.
    /// </summary>
    public bool Enabled { get; init; } = true;

    public string? DistinguishedName { get; init; }
}
