namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Permission categories used to evaluate GPO write surfaces.
/// </summary>
public enum GpoPermissionType
{
    Unknown = 0,
    Read = 1,
    Apply = 2,
    EditSettings = 3,
    EditSecurity = 4,
    Custom = 5
}

