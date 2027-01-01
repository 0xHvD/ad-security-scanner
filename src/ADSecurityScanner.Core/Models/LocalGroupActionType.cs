namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents how a GPO manipulates local group membership.
/// </summary>
public enum LocalGroupActionType
{
    Unknown = 0,
    Add = 1,
    Update = 2,
    Replace = 3,
    Remove = 4
}

