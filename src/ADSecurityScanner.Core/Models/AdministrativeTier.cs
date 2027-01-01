namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Simplified tier classification aligned to Microsoft's privileged access model.
/// </summary>
public enum AdministrativeTier
{
    Unknown = 0,
    Tier0 = 1,
    Tier1 = 2,
    Tier2 = 3
}

