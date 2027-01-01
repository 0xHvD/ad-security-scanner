namespace ADSecurityScanner.Core.Models;

/// <summary>Services that register themselves in the directory: DHCP, Exchange, Configuration Manager, AD FS and Microsoft Entra Connect.</summary>
public sealed record DomainServicesInfo
{
    public const string ForestPart = "forest";
    public const string DhcpPart = "dhcp";
    public const string ExchangePart = "exchange";
    public const string ConfigurationManagerPart = "sccm";
    public const string FederationPart = "adfs";
    public const string EntraPart = "entra";

    public IReadOnlyList<string> UpnSuffixes { get; init; } = Array.Empty<string>();

    /// <summary>The DHCP servers that are authorized in the forest.</summary>
    public IReadOnlyList<RegisteredServer> DhcpServers { get; init; } = Array.Empty<RegisteredServer>();

    public string? ExchangeOrganization { get; init; }

    public DateTimeOffset? ExchangeOrganizationCreated { get; init; }

    /// <summary>objectVersion of the organization; 0 when it is not known.</summary>
    public int ExchangeOrganizationVersion { get; init; }

    /// <summary>rangeUpper of ms-Exch-Schema-Version-Pt; 0 when the schema has no Exchange classes.</summary>
    public int ExchangeSchemaVersion { get; init; }

    /// <summary><see cref="RegisteredServer.Version"/> is the serialNumber, for example "Version 15.2 (Build 31748.10)".</summary>
    public IReadOnlyList<RegisteredServer> ExchangeServers { get; init; } = Array.Empty<RegisteredServer>();

    /// <summary>The sites of Configuration Manager that are published in the directory.</summary>
    public IReadOnlyList<RegisteredServer> ConfigurationManagerSites { get; init; } = Array.Empty<RegisteredServer>();

    public IReadOnlyList<RegisteredServer> ManagementPoints { get; init; } = Array.Empty<RegisteredServer>();

    /// <summary>The key containers (DKM) of the AD FS farms.</summary>
    public IReadOnlyList<RegisteredServer> FederationFarms { get; init; } = Array.Empty<RegisteredServer>();

    /// <summary>Tenant of the service connection point for hybrid join.</summary>
    public string? EntraTenantName { get; init; }

    public string? EntraTenantId { get; init; }

    public IReadOnlyList<EntraSyncObject> EntraObjects { get; init; } = Array.Empty<EntraSyncObject>();

    /// <summary>The parts that could not be read: "not found" must not be said about them.</summary>
    public IReadOnlyList<string> Unreadable { get; init; } = Array.Empty<string>();
}

/// <summary>A server or object that a service has registered in the directory.</summary>
public sealed record RegisteredServer
{
    public string Name { get; init; } = string.Empty;
    public string? Version { get; init; }
    public string? SiteCode { get; init; }
    public DateTimeOffset? WhenCreated { get; init; }
}

/// <summary>An account of Microsoft Entra Connect (MSOL_, Sync_), of seamless single sign-on or of Entra Kerberos.</summary>
public sealed record EntraSyncObject
{
    public string Name { get; init; } = string.Empty;
    public string? Description { get; init; }
    public DateTimeOffset? WhenCreated { get; init; }
    public DateTimeOffset? PasswordLastSet { get; init; }
}
